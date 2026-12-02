// Fold causal and forecast denies into Unified Validation Envelope walls.
// Wall_forecast uses live anomaly_score only. Cached snapshot score is not a wall verdict.
// Non-finite or negative scores and thresholds close forecast.anomaly (DENY on miss).
// Causal sequence rejects zero, negative and exact-replay (<= last) numbers partitioned by session and agent.

use crate::session_rate_key;
use crate::AdmitWall;
use crate::EnvelopeAction;
use crate::Snapshot;

fn wall(id: &str, family: &str, open: bool, reason: &str) -> AdmitWall {
    AdmitWall::verdict(id, family, open, reason)
}

/// Partition key for causal sequence tracking. Isolates sessions and maps empty agent to "unbound".
pub fn causal_seq_key(session_id: &str, agent_id: &str) -> String {
    session_rate_key(session_id, agent_id)
}

fn last_sequence_for(action: &EnvelopeAction, snap: &Snapshot) -> Option<i64> {
    let partitioned = causal_seq_key(&snap.session_id, &action.agent_id);
    let part_last = snap.last_seq_by_agent.get(&partitioned).copied();
    let legacy_last = if snap.session_id.is_empty() && !action.agent_id.is_empty() {
        snap.last_seq_by_agent.get(&action.agent_id).copied()
    } else {
        None
    };
    match (part_last, legacy_last) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

pub fn wall_causal(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if action.sequence_number == 0 {
        return wall("causal.sequence", "causal", false, "no sequence bound");
    }
    if action.sequence_number < 0 {
        return wall(
            "causal.sequence",
            "causal",
            false,
            "negative sequence number",
        );
    }
    match last_sequence_for(action, snap) {
        Some(last) if action.sequence_number <= last => wall(
            "causal.sequence",
            "causal",
            false,
            "agent clock regression or replay",
        ),
        _ => wall("causal.sequence", "causal", true, "causal open"),
    }
}

pub fn wall_forecast(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    let score = action.anomaly_score;
    if !score.is_finite() || score < 0.0 {
        return wall(
            "forecast.anomaly",
            "forecast",
            false,
            "non-finite or negative anomaly score",
        );
    }
    let threshold = snap.forecast_anomaly_threshold;
    if !threshold.is_finite() || threshold <= 0.0 {
        return wall(
            "forecast.anomaly",
            "forecast",
            false,
            "invalid anomaly threshold",
        );
    }
    if !snap.forecast_require_approval {
        return wall(
            "forecast.anomaly",
            "forecast",
            true,
            "approval not required",
        );
    }
    if score >= threshold && score > 0.0 {
        wall(
            "forecast.anomaly",
            "forecast",
            false,
            "anomaly requires approval",
        )
    } else {
        wall("forecast.anomaly", "forecast", true, "forecast open")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_causal_rejects_negative_and_zero_sequence_numbers() {
        let snap = Snapshot::default();
        for bad_seq in [0, -1, i64::MIN] {
            let action = EnvelopeAction {
                agent_id: String::from("ag-neg"),
                sequence_number: bad_seq,
                ..Default::default()
            };
            let verdict = wall_causal(&action, &snap);
            assert!(
                verdict.closed,
                "sequence_number={bad_seq} must close causal.sequence"
            );
        }
    }

    #[test]
    fn wall_causal_rejects_exact_replay_and_partitions_sessions() {
        let mut snap = Snapshot {
            session_id: String::from("sess-1"),
            ..Default::default()
        };
        let key = causal_seq_key("sess-1", "ag-1");
        snap.last_seq_by_agent.insert(key, 5);

        let replay = EnvelopeAction {
            agent_id: String::from("ag-1"),
            sequence_number: 5,
            ..Default::default()
        };
        assert!(wall_causal(&replay, &snap).closed);

        let next = EnvelopeAction {
            agent_id: String::from("ag-1"),
            sequence_number: 6,
            ..Default::default()
        };
        assert!(wall_causal(&next, &snap).is_open());

        snap.session_id = String::from("sess-2");
        assert!(wall_causal(&replay, &snap).is_open());
    }

    #[test]
    fn wall_forecast_closes_on_non_finite_and_negative_inputs() {
        let snap = Snapshot {
            forecast_require_approval: false,
            ..Default::default()
        };
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1] {
            let action = EnvelopeAction {
                anomaly_score: bad,
                ..Default::default()
            };
            let verdict = wall_forecast(&action, &snap);
            assert!(
                verdict.closed,
                "anomaly_score={bad} must close forecast.anomaly even when approval flag is off"
            );
        }
        for bad_t in [f64::NAN, f64::INFINITY, 0.0, -1.0] {
            let bad_snap = Snapshot {
                forecast_anomaly_threshold: bad_t,
                ..Default::default()
            };
            let ok_act = EnvelopeAction {
                anomaly_score: 0.0,
                ..Default::default()
            };
            assert!(wall_forecast(&ok_act, &bad_snap).closed);
        }
    }
}
