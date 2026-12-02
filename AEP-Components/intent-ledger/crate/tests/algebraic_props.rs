//! Algebraic property proofs for the Dual-Galois Intent Ledger geometry engine.
//!
//! Proves across randomized finite lattices, dependency graphs, formal contexts and
//! repository paths:
//! 1. Morpho-Logic Galois adjunction: `delta_B(X) <= Y  <=>  X <= epsilon_B(Y)`
//! 2. Closing extensivity (`X <= phi_B(X)`), monotonicity and idempotence (`phi(phi(X)) == phi(X)`)
//! 3. Opening anti-extensivity (`gamma_B(X) <= X`), monotonicity and idempotence (`gamma(gamma(X)) == gamma(X)`)
//! 4. FCA antitone Galois duality: `A <= B^down  <=>  B <= A^up` and closure axioms
//! 5. Ultrametric strong triangle inequality: `d(x, z) <= max(d(x, y), d(y, z))`

use aep_intent_ledger::fca::FormalContext;
use aep_intent_ledger::morpho::StructuringElement;
use aep_intent_ledger::path_metric::ultrametric_distance;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const UNIVERSE_LEN: usize = 6;

fn bitmask_to_set(mask: u8) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    for i in 0..UNIVERSE_LEN {
        if (mask & (1u8 << i)) != 0 {
            s.insert(format!("n{i}"));
        }
    }
    s
}

fn build_se(rows: [u8; UNIVERSE_LEN]) -> StructuringElement {
    let mut universe = BTreeSet::new();
    let mut relation = BTreeMap::new();
    for (i, &row) in rows.iter().enumerate() {
        let name = format!("n{i}");
        universe.insert(name.clone());
        relation.insert(name, bitmask_to_set(row));
    }
    StructuringElement::new(universe, relation)
}

fn path_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(vec!["a", "b", "c", "d"]), 1..=5)
        .prop_map(|segs| segs.join("/"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn morpho_galois_adjunction_holds_for_arbitrary_relations(
        rows in prop::array::uniform6(0u8..64u8),
        x_mask in 0u8..64u8,
        y_mask in 0u8..64u8,
    ) {
        let se = build_se(rows);
        let x = bitmask_to_set(x_mask);
        let y = bitmask_to_set(y_mask);
        let lhs = se.dilate(&x).is_subset(&y);
        let rhs = x.is_subset(&se.erode(&y));
        prop_assert_eq!(lhs, rhs);
    }

    #[test]
    fn morpho_closing_and_opening_are_monotone_extensive_anti_extensive_and_idempotent(
        rows in prop::array::uniform6(0u8..64u8),
        x_mask in 0u8..64u8,
        y_mask in 0u8..64u8,
    ) {
        let se = build_se(rows);
        let x = bitmask_to_set(x_mask);
        let y = bitmask_to_set(x_mask | y_mask); // guarantees x <= y

        // Monotonicity
        prop_assert!(se.dilate(&x).is_subset(&se.dilate(&y)));
        prop_assert!(se.erode(&x).is_subset(&se.erode(&y)));
        prop_assert!(se.close(&x).is_subset(&se.close(&y)));
        prop_assert!(se.open(&x).is_subset(&se.open(&y)));

        // Extensivity of closing and anti-extensivity of opening
        let cl = se.close(&x);
        let op = se.open(&x);
        prop_assert!(x.is_subset(&cl));
        prop_assert!(op.is_subset(&x));

        // Idempotence
        prop_assert_eq!(se.close(&cl), cl);
        prop_assert_eq!(se.open(&op), op);
    }

    #[test]
    fn fca_galois_duality_and_closure_axioms_hold(
        obj_rows in prop::collection::vec(0u8..32u8, 1..=6),
        a_mask in 0u8..64u8,
        b_mask in 0u8..32u8,
    ) {
        let mut ctx = FormalContext::with_window(32);
        for (idx, row) in obj_rows.iter().enumerate() {
            let mut attrs = BTreeSet::new();
            for bit in 0..5 {
                if (row & (1u8 << bit)) != 0 {
                    attrs.insert(format!("m{bit}"));
                }
            }
            ctx.add_object(format!("INT-{idx}"), attrs);
        }
        let n_objs = obj_rows.len();
        let mut a = BTreeSet::new();
        for i in 0..n_objs {
            if (a_mask & (1u8 << i)) != 0 {
                a.insert(i);
            }
        }
        let mut b = BTreeSet::new();
        for bit in 0..5 {
            if (b_mask & (1u8 << bit)) != 0 {
                let name = format!("m{bit}");
                if ctx.attributes().contains(&name) {
                    b.insert(name);
                }
            }
        }

        // Antitone Galois duality: A <= B^down  <=>  B <= A^up
        let lhs = a.is_subset(&ctx.extent_indices(&b));
        let rhs = b.is_subset(&ctx.intent_of_indices(&a));
        prop_assert_eq!(lhs, rhs);

        // Closure axioms on attributes: B <= cl(B) and cl(cl(B)) == cl(B)
        let cl_b = ctx.close_attributes(&b);
        prop_assert!(b.is_subset(&cl_b));
        prop_assert_eq!(ctx.close_attributes(&cl_b), cl_b);

        // Closure axioms on objects: A <= cl(A) and cl(cl(A)) == cl(A)
        let cl_a = ctx.close_object_indices(&a);
        prop_assert!(a.is_subset(&cl_a));
        prop_assert_eq!(ctx.close_object_indices(&cl_a), cl_a);
    }

    #[test]
    fn ultrametric_satisfies_strong_triangle_inequality(
        x in path_strategy(),
        y in path_strategy(),
        z in path_strategy(),
    ) {
        let dxy = ultrametric_distance(&x, &y);
        let dyz = ultrametric_distance(&y, &z);
        let dxz = ultrametric_distance(&x, &z);
        prop_assert_eq!(ultrametric_distance(&x, &x), 0.0);
        prop_assert_eq!(dxy, ultrametric_distance(&y, &x));
        prop_assert!(dxz <= dxy.max(dyz));
    }
}
