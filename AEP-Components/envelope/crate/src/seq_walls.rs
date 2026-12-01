// Fold causal and forecast denies into envelope walls.
// Wall_forecast uses live anomaly_score only. Cached snapshot score is not a wall verdict.
use crate::AdmitWall;
use crate::EnvelopeAction;
use crate::Snapshot;
fn wall(id: &str, family: &str, open: bool, reason: &str) -> AdmitWall {
    AdmitWall::verdict(id, family, open, reason)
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
    match snap.last_seq_by_agent.get(&action.agent_id) {
        Some(last) if action.sequence_number < *last => {
            wall("causal.sequence", "causal", false, "agent clock regression")
        }
        _ => wall("causal.sequence", "causal", true, "causal open"),
    }
}
pub fn wall_forecast(action: &EnvelopeAction, snap: &Snapshot) -> AdmitWall {
    if !snap.forecast_require_approval {
        return wall(
            "forecast.anomaly",
            "forecast",
            true,
            "approval not required",
        );
    }
    let score = action.anomaly_score;
    if score >= snap.forecast_anomaly_threshold && score > 0.0 {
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
}
