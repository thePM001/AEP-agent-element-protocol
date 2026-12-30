/- Apache-2.0
   Axiom audit entry point for AepKernels and Aep29 theorems.
   Run with: lake env lean AepKernels/AxiomAudit.lean -/

import AepKernels

#print axioms AepKernels.Smoke.smoke_admit_total
#print axioms AepKernels.Smoke.smoke_admit_commutative
#print axioms AepKernels.Smoke.smoke_admit_deny_on_miss
#print axioms AepKernels.Smoke.smoke_admit_closed_dominates
#print axioms Aep29.AdmitKernel.eval_admit_total
#print axioms Aep29.AdmitKernel.eval_admit_perm_commutative
#print axioms Aep29.AdmitKernel.eval_admit_deny_on_miss
#print axioms Aep29.AdmitKernel.eval_admit_empty_denies
#print axioms Aep29.AdmitKernel.eval_admit_allow_iff
#print axioms Aep29.DispatchGate.write_ahead_any_cap_invariant
#print axioms Aep29.DispatchGate.write_ahead_dock_cap_requires_prior_commit
#print axioms Aep29.DispatchGate.write_ahead_caw_cap_requires_prior_commit
#print axioms Aep29.DispatchGate.deny_never_commits_or_mints
#print axioms Aep29.DispatchGate.digest_mismatch_never_mints
#print axioms Aep29.DispatchGate.cross_target_cap_forbidden
#print axioms Aep29.GapCanon.canonical_serialization_determinism
#print axioms Aep29.GapCanon.canonicalize_ast_idempotent
#print axioms Aep29.GapCanon.canonical_roundtrip_injectivity
#print axioms Aep29.GapCanon.encode_canonical_injective
#print axioms Aep29.GapCanon.compose_policies_monotonic
#print axioms Aep29.GapCanon.compose_policies_allow_iff
#print axioms Aep29.GapCanon.compose_policies_assoc
#print axioms Aep29.GapCanon.compose_policies_comm
#print axioms Aep29.GapCanon.compose_policies_idempotent
#print axioms Aep29.GapCanon.canonical_serialization_perm_determinism
#print axioms Aep29.GapCanon.compose_policies_canonical_bytes_comm
#print axioms Aep29.UcbSheaf.rollback_named_append_ok
#print axioms Aep29.UcbSheaf.rollback_non_tail_refused
#print axioms Aep29.UcbSheaf.ucb_rollback_append_restores_exact_state
#print axioms Aep29.UcbSheaf.ucb_rollback_empty_refused
#print axioms Aep29.UcbSheaf.ucb_rollback_preserves_valid_chain
#print axioms Aep29.UcbSheaf.ucb_append_preserves_valid_chain
#print axioms Aep29.UcbSheaf.ucb_prefix_recovery_always_valid
#print axioms Aep29.UcbSheaf.ucb_prefix_recovery_length_bounded
#print axioms Aep29.UcbSheaf.ucb_prefix_recovery_lossless_on_valid_chain
#print axioms Aep29.UcbSheaf.ucb_prefix_recovery_exact_on_corrupt_tail
#print axioms Aep29.UcbSheaf.ucb_rollback_batch_refuses_empty_and_multi
#print axioms Aep29.UcbSheaf.ucb_prefix_recovery_idempotent
#print axioms Aep29.UcbSheaf.coboundary_zero_iff_stalks_eq
#print axioms Aep29.UcbSheaf.sheaf_gluing_total
#print axioms Aep29.UcbSheaf.sheaf_gluing_soundness
#print axioms Aep29.UcbSheaf.sheaf_refusal_on_disagreeing_overlap
#print axioms Aep29.UcbSheaf.sheaf_refusal_on_missing_stalk
#print axioms Aep29.UcbSheaf.sheaf_refusal_on_missing_required_chart
#print axioms Aep29.UcbSheaf.sheaf_refusal_on_empty_cover
#print axioms Aep29.UcbSheaf.sheaf_refusal_on_cyclic_obstruction
#print axioms Aep29.UcbSheaf.sheaf_refusal_on_invalid_incidence
