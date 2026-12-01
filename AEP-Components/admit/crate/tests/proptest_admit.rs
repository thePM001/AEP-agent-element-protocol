//! Property-based tests for `aep-admit` (`VER-03`):
//! proves order independence (commutativity), collect-all completeness and
//! monotonicity of `admit_collect_all` matching `AdmitConjunction.tla`.

use aep_admit::{admit_collect_all, AdmitResult, AdmitWall};
use proptest::prelude::*;
use std::collections::BTreeSet;

fn closed_set(res: &AdmitResult) -> BTreeSet<String> {
    res.closed.iter().map(|c| c.id.clone()).collect()
}

proptest! {
    #[test]
    fn admit_collect_all_is_order_independent(bits in prop::collection::vec(any::<bool>(), 1..16)) {
        let walls: Vec<AdmitWall> = bits
            .iter()
            .enumerate()
            .map(|(idx, &open)| {
                let name = format!("wall-{idx}");
                if open {
                    AdmitWall::open(name)
                } else {
                    AdmitWall::close(name, "closed")
                }
            })
            .collect();
        let mut reversed = walls.clone();
        reversed.reverse();

        let r_fwd = admit_collect_all(&walls);
        let r_rev = admit_collect_all(&reversed);

        prop_assert_eq!(r_fwd.allow, r_rev.allow);
        prop_assert_eq!(closed_set(&r_fwd), closed_set(&r_rev));

        let expected_closed: BTreeSet<String> = bits
            .iter()
            .enumerate()
            .filter(|(_, &open)| !open)
            .map(|(idx, _)| format!("wall-{idx}"))
            .collect();
        prop_assert_eq!(r_fwd.allow, expected_closed.is_empty());
        prop_assert_eq!(closed_set(&r_fwd), expected_closed);
    }

    #[test]
    fn adding_closed_wall_never_turns_deny_into_allow(bits in prop::collection::vec(any::<bool>(), 0..12)) {
        let mut walls: Vec<AdmitWall> = bits
            .iter()
            .enumerate()
            .map(|(idx, &open)| {
                if open {
                    AdmitWall::open(format!("w-{idx}"))
                } else {
                    AdmitWall::close(format!("w-{idx}"), "closed")
                }
            })
            .collect();
        walls.push(AdmitWall::close("extra-closed", "added deny"));
        let res = admit_collect_all(&walls);
        prop_assert!(!res.allow);
        prop_assert!(closed_set(&res).contains("extra-closed"));
    }
}
