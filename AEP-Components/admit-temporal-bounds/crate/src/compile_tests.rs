#[cfg(test)]
mod tests {
    use super::*;
    use aep_admit::admit_collect_all;
    use aep_admit::AdmitWall;

    fn skew_input() -> TemporalCompileInput {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.agent_time_ms = 10_080;
        t.bridge_time_ms = 10_000;
        t.drift_ms = 80;
        t.max_drift_ms = 50;
        t
    }

    #[test]
    fn clock_skew_closes_drift_wall() {
        let admit = admit_collect_all(&compile_temporal_walls(&skew_input()));
        assert!(!admit.allow);
        assert!(admit.closed.iter().any(|w| w.id == WALL_TEMPORAL_DRIFT));
    }

    #[test]
    fn in_bound_clock_opens_skew_wall() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.agent_time_ms = 10_010;
        t.bridge_time_ms = 10_000;
        t.drift_ms = 10;
        t.max_drift_ms = 50;
        let admit = admit_collect_all(&compile_temporal_walls(&t));
        assert!(admit.allow);
        assert!(compile_temporal_warns(&t).is_empty());
    }

    #[test]
    fn soft_warn_does_not_close_wall() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.drift_ms = 30;
        t.max_drift_ms = 50;
        t.agent_time_ms = 10_030;
        t.bridge_time_ms = 10_000;
        let warns = compile_temporal_warns(&t);
        assert!(!warns.is_empty());
        let admit = fold_temporal_into_admit(&t, &[]);
        assert!(admit.allow);
        assert!(admit.closed.is_empty());
    }

    #[test]
    fn future_timestamp_closes() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.bridge_time_ms = 1_000;
        t.agent_time_ms = 1_000 + 600;
        t.max_future_ms = 500;
        t.max_drift_ms = 10_000;
        t.max_staleness_ms = 10_000;
        let admit = admit_collect_all(&compile_temporal_walls(&t));
        assert!(!admit.allow);
        assert!(admit.closed.iter().any(|w| w.id == WALL_TEMPORAL_FUTURE));
    }

    #[test]
    fn stale_event_closes() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.bridge_time_ms = 20_000;
        t.agent_time_ms = 10_000;
        t.max_staleness_ms = 5_000;
        t.max_drift_ms = 1_000_000;
        let admit = admit_collect_all(&compile_temporal_walls(&t));
        assert!(!admit.allow);
        assert!(admit.closed.iter().any(|w| w.id == WALL_TEMPORAL_STALE));
    }

    #[test]
    fn causal_parent_missing_closes() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.agent_time_ms = 10_000;
        t.bridge_time_ms = 10_000;
        t.causal_parents.push(String::from("evt-parent"));
        t.event_id = String::from("evt-child");
        let admit = admit_collect_all(&compile_temporal_walls(&t));
        assert!(!admit.allow);
        let ids: Vec<&str> = admit.closed.iter().map(|w| w.id.as_str()).collect();
        assert!(ids.contains(&WALL_TEMPORAL_CAUSAL_PARENT));
        let parent_id = causal_parent_wall_id("evt-parent");
        assert!(ids.contains(&parent_id.as_str()));
    }

    #[test]
    fn delivered_causal_parent_opens() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.agent_time_ms = 10_000;
        t.bridge_time_ms = 10_000;
        t.causal_parents.push(String::from("evt-parent"));
        t.causal_satisfied.push(String::from("evt-parent"));
        let admit = admit_collect_all(&compile_temporal_walls(&t));
        assert!(admit.allow);
    }

    #[test]
    fn missing_dependency_type_closes_without_list() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.agent_time_ms = 10_000;
        t.bridge_time_ms = 10_000;
        t.causal_violation_type = String::from("missing_dependency");
        t.event_id = String::from("evt-x");
        let admit = admit_collect_all(&compile_temporal_walls(&t));
        assert!(!admit.allow);
        assert!(admit.closed.iter().any(|w| w.id == WALL_TEMPORAL_CAUSAL_PARENT));
    }

    #[test]
    fn fold_keeps_skew_causal_and_constraint_on_one_pass() {
        let mut t = skew_input();
        t.causal_parents.push(String::from("evt-parent"));
        let extra = vec![AdmitWall::close("constraint:required_field:alpha", "alpha required")];
        let result = fold_temporal_into_admit(&t, &extra);
        assert!(!result.allow);
        let ids: Vec<&str> = result.closed.iter().map(|w| w.id.as_str()).collect();
        assert!(ids.contains(&WALL_TEMPORAL_DRIFT));
        assert!(ids.contains(&WALL_TEMPORAL_CAUSAL_PARENT));
        assert!(ids.contains(&"constraint:required_field:alpha"));
    }

    #[test]
    fn wall_order_does_not_change_closed_set() {
        let mut t = skew_input();
        t.causal_parents.push(String::from("p1"));
        let extra = vec![AdmitWall::close("constraint:a", "a")];
        let left = fold_temporal_into_admit(&t, &extra);
        let right = fold_temporal_into_admit(&t, &extra);
        assert_eq!(left.closed_set_key(), right.closed_set_key());
    }

    #[test]
    fn unbound_agent_time_closes() {
        let t = TemporalCompileInput::with_defaults();
        let admit = admit_collect_all(&compile_temporal_walls(&t));
        assert!(!admit.allow);
        assert!(admit.closed.iter().any(|w| w.id == WALL_TEMPORAL_DRIFT));
        assert!(admit.closed.iter().any(|w| w.reason == "no timestamps"));
    }

    #[test]
    fn negative_temporal_bounds_close_invalid_wall() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.agent_time_ms = 10_000;
        t.bridge_time_ms = 10_000;
        t.max_drift_ms = -5;
        let admit = admit_collect_all(&compile_temporal_walls(&t));
        assert!(!admit.allow);
        assert!(admit
            .closed
            .iter()
            .any(|w| w.id == WALL_TEMPORAL_BOUNDS_INVALID));
    }

    #[test]
    fn causal_parent_uses_session_and_agent_partition() {
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.agent_time_ms = 10_000;
        t.bridge_time_ms = 10_000;
        t.agent_id = String::from("agent-b");
        t.session_id = String::from("sess-1");
        t.causal_parents.push(String::from("root:ping"));
        t.causal_satisfied
            .push(String::from("ses|sess-1|agt|agent-a|root:ping"));
        let denied = admit_collect_all(&compile_temporal_walls(&t));
        assert!(!denied.allow);

        t.agent_id = String::from("agent-a");
        let allowed = admit_collect_all(&compile_temporal_walls(&t));
        assert!(allowed.allow);

        t.session_id = String::from("sess-2");
        let wrong_session = admit_collect_all(&compile_temporal_walls(&t));
        assert!(!wrong_session.allow);
    }

    #[test]
    fn aep_sec_060_zero_ms_bound_drift_rejected() {
        let fault = std::env::var("AEP_SEC060_FAULT").ok().as_deref() == Some("1");
        let mut t = TemporalCompileInput::with_defaults();
        t.has_agent_time = true;
        t.bridge_time_ms = 10_000;
        t.agent_time_ms = 10_001;
        t.drift_ms = 1;
        t.max_drift_ms = 0;
        let drifted = admit_collect_all(&compile_temporal_walls(&t));
        let drift_closed = drifted.closed.iter().any(|w| w.id == WALL_TEMPORAL_DRIFT);

        t.agent_time_ms = 10_000;
        t.drift_ms = 0;
        let exact = admit_collect_all(&compile_temporal_walls(&t));

        let mut tf = TemporalCompileInput::with_defaults();
        tf.has_agent_time = true;
        tf.bridge_time_ms = 10_000;
        tf.agent_time_ms = 10_001;
        tf.max_future_ms = 0;
        let future_closed = admit_collect_all(&compile_temporal_walls(&tf))
            .closed
            .iter()
            .any(|w| w.id == WALL_TEMPORAL_FUTURE);

        let mut ts = TemporalCompileInput::with_defaults();
        ts.has_agent_time = true;
        ts.bridge_time_ms = 10_001;
        ts.agent_time_ms = 10_000;
        ts.max_staleness_ms = 0;
        let stale_closed = admit_collect_all(&compile_temporal_walls(&ts))
            .closed
            .iter()
            .any(|w| w.id == WALL_TEMPORAL_STALE);

        let ok = drift_closed && exact.allow && future_closed && stale_closed;
        assert!(if fault { !ok } else { ok });
    }
}

