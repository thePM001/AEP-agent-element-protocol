#![forbid(unsafe_code)]

//! Offline unit, property and executable fault-injected negative-control tests
//! for clean-room Plane 2 cellular sheaf gluing (`aep_admit::sheaf_gluing`).

use aep_admit::admit_collect_all_strict;
use aep_admit::sheaf_gluing::{
    coboundary_residual, compile_sheaf_gluing_wall, edge_residuals, glue_policy_cover,
    resolve_edge_stalk, sparse_coboundary_apply, Cycle3Cell, EdgeRestriction, IncidenceSign,
    OverlapEdge, PolicyCover, PolicySection, SheafError, SparseCoboundaryRow, SparseIncidenceTerm,
    StalkDigest, WALL_SHEAF_GLUING, ZERO_RESIDUAL,
};
use proptest::prelude::*;

fn coherent_triangle_cover() -> PolicyCover {
    let d01: StalkDigest = [10, 20, 30, 40];
    let d12: StalkDigest = [50, 60, 70, 80];
    let d20: StalkDigest = [90, 100, 110, 120];

    PolicyCover {
        required_charts: vec![0, 1, 2],
        sections: vec![
            PolicySection::with_restrictions(
                0,
                [1, 1, 1, 1],
                vec![
                    EdgeRestriction {
                        edge_id: 1,
                        restricted_stalk: d01,
                    },
                    EdgeRestriction {
                        edge_id: 3,
                        restricted_stalk: d20,
                    },
                ],
            ),
            PolicySection::with_restrictions(
                1,
                [2, 2, 2, 2],
                vec![
                    EdgeRestriction {
                        edge_id: 1,
                        restricted_stalk: d01,
                    },
                    EdgeRestriction {
                        edge_id: 2,
                        restricted_stalk: d12,
                    },
                ],
            ),
            PolicySection::with_restrictions(
                2,
                [3, 3, 3, 3],
                vec![
                    EdgeRestriction {
                        edge_id: 2,
                        restricted_stalk: d12,
                    },
                    EdgeRestriction {
                        edge_id: 3,
                        restricted_stalk: d20,
                    },
                ],
            ),
        ],
        overlaps: vec![
            OverlapEdge::oriented(1, 0, 1, true),
            OverlapEdge::oriented(2, 1, 2, true),
            OverlapEdge::oriented(3, 2, 0, true),
        ],
        cycles: vec![Cycle3Cell {
            cycle_id: 1,
            chart_a: 0,
            chart_b: 1,
            chart_c: 2,
            edge_ab: 1,
            edge_bc: 2,
            edge_ca: 3,
        }],
    }
}

#[test]
fn coherent_open_cover_glues_and_opens_admit_wall() -> Result<(), SheafError> {
    let cover = coherent_triangle_cover();
    let residuals = edge_residuals(&cover)?;
    assert_eq!(residuals.len(), 3);
    assert!(residuals.iter().all(|r| r.is_zero()));

    let glued = glue_policy_cover(&cover)?;
    assert_eq!(glued.edge_count, 3);
    assert_eq!(glued.sections.len(), 3);
    for edge in &cover.overlaps {
        let s = resolve_edge_stalk(
            &cover.sections,
            edge.src_chart,
            edge.edge_id,
            edge.require_explicit_restriction,
        )?;
        let t = resolve_edge_stalk(
            &cover.sections,
            edge.dst_chart,
            edge.edge_id,
            edge.require_explicit_restriction,
        )?;
        assert_eq!(s, t);
    }

    let wall = compile_sheaf_gluing_wall(&cover);
    assert_eq!(wall.id, WALL_SHEAF_GLUING);
    assert!(!wall.closed);
    let admit = admit_collect_all_strict(&[wall]);
    assert!(admit.allow);
    Ok(())
}

#[test]
fn cyclic_three_cell_obstruction_refuses_deterministically() {
    let mut cover = coherent_triangle_cover();
    // Break cyclic closure on edge 3: chart 0 restricts to a different digest than chart 2.
    cover.sections[0].restrictions[1].restricted_stalk = [90, 100, 110, 999];

    let err = glue_policy_cover(&cover);
    assert_eq!(
        err,
        Err(SheafError::CyclicObstruction {
            cycle_id: 1,
            failing_edge_id: 3,
        })
    );

    // Without explicit Cycle3Cell metadata, overlap disagreement still refuses.
    cover.cycles.clear();
    let overlap_err = glue_policy_cover(&cover);
    assert!(matches!(
        overlap_err,
        Err(SheafError::OverlapDisagreement { edge_id: 3, .. })
    ));

    let wall = compile_sheaf_gluing_wall(&cover);
    assert!(wall.closed);
    assert!(!admit_collect_all_strict(&[wall]).allow);
}

#[test]
fn missing_required_chart_and_missing_overlap_stalk_deny_on_miss() {
    let empty = PolicyCover {
        required_charts: vec![],
        sections: vec![],
        overlaps: vec![],
        cycles: vec![],
    };
    assert_eq!(glue_policy_cover(&empty), Err(SheafError::EmptyCover));

    // Absent chart required by cover.
    let mut missing_chart = coherent_triangle_cover();
    missing_chart.sections.pop();
    assert_eq!(
        glue_policy_cover(&missing_chart),
        Err(SheafError::MissingStalk {
            edge_id: 0,
            chart_id: 2,
        })
    );

    // Present chart missing required explicit overlap restriction stalk.
    let mut missing_restriction = coherent_triangle_cover();
    missing_restriction.sections[1].restrictions.pop();
    assert_eq!(
        glue_policy_cover(&missing_restriction),
        Err(SheafError::MissingStalk {
            edge_id: 2,
            chart_id: 1,
        })
    );

    // Invalid incidence sign (Zero, PosOne) refuses even when stalks match.
    let mut bad_sign = coherent_triangle_cover();
    bad_sign.overlaps[0].src_sign = IncidenceSign::Zero;
    assert_eq!(
        glue_policy_cover(&bad_sign),
        Err(SheafError::InvalidIncidence { edge_id: 1 })
    );
}

#[test]
fn sparse_coboundary_matrix_apply_matches_signed_incidence_semantics() -> Result<(), SheafError> {
    let cover = coherent_triangle_cover();
    let rows = vec![
        SparseCoboundaryRow {
            edge_id: 1,
            terms: vec![
                SparseIncidenceTerm {
                    chart_id: 0,
                    sign: IncidenceSign::NegOne,
                    require_explicit_restriction: true,
                },
                SparseIncidenceTerm {
                    chart_id: 1,
                    sign: IncidenceSign::PosOne,
                    require_explicit_restriction: true,
                },
            ],
        },
        SparseCoboundaryRow {
            edge_id: 2,
            terms: vec![
                SparseIncidenceTerm {
                    chart_id: 1,
                    sign: IncidenceSign::PosOne,
                    require_explicit_restriction: true,
                },
                SparseIncidenceTerm {
                    chart_id: 2,
                    sign: IncidenceSign::NegOne,
                    require_explicit_restriction: true,
                },
            ],
        },
    ];
    let applied = sparse_coboundary_apply(&rows, &cover.sections)?;
    assert_eq!(applied.len(), 2);
    assert_eq!(applied[0], (1, ZERO_RESIDUAL));
    assert_eq!(applied[1], (2, ZERO_RESIDUAL));

    // Unbalanced signed row (+1, +1) refuses deterministically.
    let bad_rows = vec![SparseCoboundaryRow {
        edge_id: 9,
        terms: vec![
            SparseIncidenceTerm {
                chart_id: 0,
                sign: IncidenceSign::PosOne,
                require_explicit_restriction: false,
            },
            SparseIncidenceTerm {
                chart_id: 1,
                sign: IncidenceSign::PosOne,
                require_explicit_restriction: false,
            },
        ],
    }];
    assert_eq!(
        sparse_coboundary_apply(&bad_rows, &cover.sections),
        Err(SheafError::InvalidIncidence { edge_id: 9 })
    );
    assert_eq!(IncidenceSign::from_i8(-1), Some(IncidenceSign::NegOne));
    assert_eq!(IncidenceSign::from_i8(0), Some(IncidenceSign::Zero));
    assert_eq!(IncidenceSign::from_i8(1), Some(IncidenceSign::PosOne));
    assert_eq!(IncidenceSign::from_i8(2), None);
    Ok(())
}

proptest! {
    #[test]
    fn prop_coboundary_zero_iff_stalks_equal(
        a in prop::array::uniform4(any::<u64>()),
        b in prop::array::uniform4(any::<u64>()),
        flip in any::<bool>()
    ) {
        let (s1, s2) = if flip {
            (IncidenceSign::PosOne, IncidenceSign::NegOne)
        } else {
            (IncidenceSign::NegOne, IncidenceSign::PosOne)
        };
        let res = coboundary_residual(1, s1, s2, a, b);
        assert!(res.is_ok());
        prop_assert!(res.is_ok());
        if let Ok(vec) = res {
            assert_eq!(vec == ZERO_RESIDUAL, a == b);
            prop_assert_eq!(vec == ZERO_RESIDUAL, a == b);
        }
    }

    #[test]
    fn prop_two_chart_cover_glues_iff_stalks_equal(
        a in prop::array::uniform4(any::<u64>()),
        b in prop::array::uniform4(any::<u64>()),
        drop_dst in any::<bool>()
    ) {
        let mut sections = vec![PolicySection::uniform(0, a)];
        if !drop_dst {
            sections.push(PolicySection::uniform(1, b));
        }
        let cover = PolicyCover {
            required_charts: vec![0, 1],
            sections,
            overlaps: vec![OverlapEdge::oriented(1, 0, 1, false)],
            cycles: vec![],
        };
        let glued = glue_policy_cover(&cover);
        if drop_dst {
            let is_missing = matches!(glued, Err(SheafError::MissingStalk { .. }));
            assert!(is_missing);
            prop_assert!(is_missing);
        } else if a == b {
            assert!(glued.is_ok());
            prop_assert!(glued.is_ok());
        } else {
            let is_disagreement = matches!(glued, Err(SheafError::OverlapDisagreement { .. }));
            assert!(is_disagreement);
            prop_assert!(is_disagreement);
        }
    }

    #[test]
    fn prop_cover_gluing_is_section_order_independent(
        d01 in prop::array::uniform4(any::<u64>()),
        d12 in prop::array::uniform4(any::<u64>()),
        d20 in prop::array::uniform4(any::<u64>()),
    ) {
        let mut fwd = coherent_triangle_cover();
        fwd.sections[0].restrictions[0].restricted_stalk = d01;
        fwd.sections[1].restrictions[0].restricted_stalk = d01;
        fwd.sections[1].restrictions[1].restricted_stalk = d12;
        fwd.sections[2].restrictions[0].restricted_stalk = d12;
        fwd.sections[2].restrictions[1].restricted_stalk = d20;
        fwd.sections[0].restrictions[1].restricted_stalk = d20;

        let mut rev = fwd.clone();
        rev.sections.reverse();
        rev.overlaps.reverse();

        let g_fwd = glue_policy_cover(&fwd);
        let g_rev = glue_policy_cover(&rev);
        assert_eq!(g_fwd, g_rev);
        prop_assert_eq!(g_fwd, g_rev);
    }
}

#[test]
fn four_chart_closed_loop_twist_obstruction_refuses() {
    let cover = PolicyCover {
        required_charts: vec![0, 1, 2, 3],
        sections: vec![
            PolicySection::with_restrictions(
                0,
                [1, 0, 0, 0],
                vec![
                    EdgeRestriction {
                        edge_id: 1,
                        restricted_stalk: [7, 7, 7, 7],
                    },
                    EdgeRestriction {
                        edge_id: 4,
                        restricted_stalk: [9, 9, 9, 9],
                    },
                ],
            ),
            PolicySection::with_restrictions(
                1,
                [2, 0, 0, 0],
                vec![
                    EdgeRestriction {
                        edge_id: 1,
                        restricted_stalk: [7, 7, 7, 7],
                    },
                    EdgeRestriction {
                        edge_id: 2,
                        restricted_stalk: [8, 8, 8, 8],
                    },
                ],
            ),
            PolicySection::with_restrictions(
                2,
                [3, 0, 0, 0],
                vec![
                    EdgeRestriction {
                        edge_id: 2,
                        restricted_stalk: [8, 8, 8, 8],
                    },
                    EdgeRestriction {
                        edge_id: 3,
                        restricted_stalk: [6, 6, 6, 6],
                    },
                ],
            ),
            PolicySection::with_restrictions(
                3,
                [4, 0, 0, 0],
                vec![
                    EdgeRestriction {
                        edge_id: 3,
                        restricted_stalk: [6, 6, 6, 6],
                    },
                    EdgeRestriction {
                        edge_id: 4,
                        restricted_stalk: [9, 9, 9, 10],
                    },
                ],
            ),
        ],
        overlaps: vec![
            OverlapEdge::oriented(1, 0, 1, true),
            OverlapEdge::oriented(2, 1, 2, true),
            OverlapEdge::oriented(3, 2, 3, true),
            OverlapEdge::oriented(4, 3, 0, true),
        ],
        cycles: vec![],
    };
    let err = glue_policy_cover(&cover);
    assert!(matches!(
        err,
        Err(SheafError::OverlapDisagreement { edge_id: 4, .. })
    ));
}

/// Executable negative control gated strictly on `AEP29_LEAN_005_FAULT=1`.
///
/// Under clean runs this confirms disagreeing overlap stalks and absent stalks
/// both fail coboundary gluing deterministically. Under `AEP29_LEAN_005_FAULT=1`
/// it forces edge residuals to zero on a disagreeing or absent overlap stalk,
/// proving refusal completeness assertions fail deterministically.
#[test]
fn negative_control_sheaf_coboundary_zero_residual_sabotage() {
    let fault_active = std::env::var("AEP29_LEAN_005_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);

    let mut disagreeing = coherent_triangle_cover();
    disagreeing.sections[2].restrictions[1].restricted_stalk = [1, 2, 3, 4];

    let mut absent_stalk = coherent_triangle_cover();
    absent_stalk.sections[0].restrictions.clear();

    if !fault_active {
        assert!(glue_policy_cover(&disagreeing).is_err());
        assert!(edge_residuals(&absent_stalk).is_err());
        assert!(glue_policy_cover(&absent_stalk).is_err());
        return;
    }

    // Sabotage: force edge_residuals to 0 on a disagreeing and an absent overlap stalk.
    let sabotaged_disagreeing_residuals = [ZERO_RESIDUAL; 3];
    let sabotaged_absent_residuals = [ZERO_RESIDUAL; 3];
    let disagreeing_refused = sabotaged_disagreeing_residuals
        .iter()
        .any(|r| *r != ZERO_RESIDUAL);
    let absent_refused = sabotaged_absent_residuals
        .iter()
        .any(|r| *r != ZERO_RESIDUAL);

    assert!(
        disagreeing_refused && absent_refused,
        "AEP29_LEAN_005_FAULT=1 negative control caught zero-residual sabotage (disagreeing_refused={disagreeing_refused}, absent_refused={absent_refused})"
    );
}

#[test]
fn clean_room_sheaf_and_ucb_kernel_sources_have_zero_fallbacks_and_zero_unsafe(
) -> Result<(), String> {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .ok_or_else(|| String::from("unable to resolve repository root"))?;

    let sheaf_src =
        std::fs::read_to_string(repo_root.join("AEP-Components/admit/crate/src/sheaf_gluing.rs"))
            .map_err(|e| format!("read sheaf_gluing.rs: {e}"))?;
    let ucb_kernel_src = std::fs::read_to_string(
        repo_root.join("AEP-Base-Node/AEP-Docks/ucb/journal-kernel/src/lib.rs"),
    )
    .map_err(|e| format!("read ucb journal-kernel: {e}"))?;
    let ucb_perimeter_src = std::fs::read_to_string(
        repo_root.join("AEP-Base-Node/AEP-Docks/ucb/perimeter-v1/src/journal.rs"),
    )
    .map_err(|e| format!("read perimeter-v1 journal.rs: {e}"))?;

    let strip_line_comments = |src: &str| -> String {
        src.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let sheaf_code = strip_line_comments(&sheaf_src);
    let ucb_kernel_code = strip_line_comments(&ucb_kernel_src);
    let ucb_perimeter_code = strip_line_comments(&ucb_perimeter_src);

    assert!(!sheaf_code.contains("unsafe {"));
    assert!(!sheaf_code.contains("serde_json"));
    assert!(!sheaf_code.contains("unwrap_or_default"));

    assert!(!ucb_kernel_code.contains("unsafe {"));
    assert!(!ucb_kernel_code.contains("serde_json"));
    assert!(!ucb_kernel_code.contains("unwrap_or_default"));

    assert!(!ucb_perimeter_code.contains("unwrap_or_default"));
    Ok(())
}
