// Apache-2.0

//! Clean-room Plane 2 finite cellular sheaf gluing gate over discrete
//! open-cover policy sections.
//!
//! Evaluates sparse signed `{-1, 0, +1}` integer coboundary residuals over
//! `[u64; 4]` stalk digests in exact overflow-free `i128` arithmetic.
//! Enforces strict DENY on miss whenever required charts are empty or absent,
//! required overlap restriction stalks are missing, incidence signs are
//! invalid, overlap stalks disagree or a cyclic 3-cell carries an obstruction.
//!
//! Extracted to Lean 4 under `AEP-Components/lean/Aep29/UcbSheaf/` to prove
//! sheaf-gluing soundness and deterministic refusal completeness with zero
//! `sorry` placeholders and strictly standard Lean 4 core axioms.

use std::fmt;

/// Canonical Admit Gate wall identifier for Plane 2 cellular sheaf gluing.
pub const WALL_SHEAF_GLUING: &str = "admit.sheaf_gluing";

/// Discrete open-cover chart identifier (0-cell index).
pub type ChartId = u32;

/// Discrete overlap edge identifier (1-cell index).
pub type EdgeId = u32;

/// 256-bit stalk digest represented as four 64-bit unsigned words.
pub type StalkDigest = [u64; 4];

/// Exact signed coboundary residual across the four 64-bit stalk words.
pub type ResidualVec = [i128; 4];

/// Zero coboundary residual vector denoting exact agreement on an overlap.
pub const ZERO_RESIDUAL: ResidualVec = [0, 0, 0, 0];

/// Sparse coboundary incidence coefficient restricted to `{-1, 0, +1}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IncidenceSign {
    NegOne,
    Zero,
    PosOne,
}

impl IncidenceSign {
    /// Convert to exact signed integer in `{-1, 0, +1}`.
    #[must_use]
    pub const fn as_i8(self) -> i8 {
        match self {
            Self::NegOne => -1,
            Self::Zero => 0,
            Self::PosOne => 1,
        }
    }

    /// Parse a raw integer into a restricted incidence sign (`DENY on miss`).
    #[must_use]
    pub const fn from_i8(raw: i8) -> Option<Self> {
        match raw {
            -1 => Some(Self::NegOne),
            0 => Some(Self::Zero),
            1 => Some(Self::PosOne),
            _ => None,
        }
    }

    /// True strictly when `(self, other)` is `(-1, +1)` or `(+1, -1)`.
    #[must_use]
    pub const fn is_opposite_unit(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::NegOne, Self::PosOne) | (Self::PosOne, Self::NegOne)
        )
    }
}

/// Explicit restriction map value `rho_{chart -> edge}(s_chart)` for one overlap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeRestriction {
    pub edge_id: EdgeId,
    pub restricted_stalk: StalkDigest,
}

/// Local policy section attached to one open-cover chart (0-cell).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySection {
    pub chart_id: ChartId,
    pub stalk: StalkDigest,
    pub restrictions: Vec<EdgeRestriction>,
}

impl PolicySection {
    /// Build a chart section with no per-edge restriction overrides.
    #[must_use]
    pub fn uniform(chart_id: ChartId, stalk: StalkDigest) -> Self {
        Self {
            chart_id,
            stalk,
            restrictions: Vec::new(),
        }
    }

    /// Build a chart section carrying explicit per-edge restriction stalks.
    #[must_use]
    pub fn with_restrictions(
        chart_id: ChartId,
        stalk: StalkDigest,
        restrictions: Vec<EdgeRestriction>,
    ) -> Self {
        Self {
            chart_id,
            stalk,
            restrictions,
        }
    }
}

/// Oriented 1-cell overlap between two policy charts in a discrete open cover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlapEdge {
    pub edge_id: EdgeId,
    pub src_chart: ChartId,
    pub dst_chart: ChartId,
    pub src_sign: IncidenceSign,
    pub dst_sign: IncidenceSign,
    pub require_explicit_restriction: bool,
}

impl OverlapEdge {
    /// Standard oriented overlap edge with incidence signs `(-1, +1)`.
    #[must_use]
    pub const fn oriented(
        edge_id: EdgeId,
        src_chart: ChartId,
        dst_chart: ChartId,
        require_explicit_restriction: bool,
    ) -> Self {
        Self {
            edge_id,
            src_chart,
            dst_chart,
            src_sign: IncidenceSign::NegOne,
            dst_sign: IncidenceSign::PosOne,
            require_explicit_restriction,
        }
    }
}

/// Closed 3-cell cyclic face over three charts and three overlap edges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cycle3Cell {
    pub cycle_id: u32,
    pub chart_a: ChartId,
    pub chart_b: ChartId,
    pub chart_c: ChartId,
    pub edge_ab: EdgeId,
    pub edge_bc: EdgeId,
    pub edge_ca: EdgeId,
}

/// Complete discrete open-cover policy sheaf instance evaluated by the gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCover {
    pub required_charts: Vec<ChartId>,
    pub sections: Vec<PolicySection>,
    pub overlaps: Vec<OverlapEdge>,
    pub cycles: Vec<Cycle3Cell>,
}

/// Single sparse entry in a general coboundary row over `{-1, 0, +1}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparseIncidenceTerm {
    pub chart_id: ChartId,
    pub sign: IncidenceSign,
    pub require_explicit_restriction: bool,
}

/// General sparse coboundary row evaluating signed sum across chart stalks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparseCoboundaryRow {
    pub edge_id: EdgeId,
    pub terms: Vec<SparseIncidenceTerm>,
}

/// Evaluated coboundary residual for one overlap edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EdgeResidual {
    pub edge_id: EdgeId,
    pub src_chart: ChartId,
    pub dst_chart: ChartId,
    pub residual: ResidualVec,
}

impl EdgeResidual {
    /// True strictly when all four signed residual words equal zero.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.residual[0] == 0
            && self.residual[1] == 0
            && self.residual[2] == 0
            && self.residual[3] == 0
    }
}

/// Coherent assembled policy section emitted strictly when every coboundary
/// residual vanishes across the cover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GluedPolicySection {
    pub sections: Vec<PolicySection>,
    pub edge_count: usize,
    pub cover_digest: StalkDigest,
}

/// Deterministic refusal reasons emitted by the cellular sheaf gluing gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SheafError {
    /// Cover declared zero required charts (DENY on miss).
    EmptyCover,
    /// Required chart or overlap restriction stalk is absent (DENY on miss).
    MissingStalk { edge_id: EdgeId, chart_id: ChartId },
    /// Duplicate chart identifier found in local sections.
    DuplicateChart { chart_id: ChartId },
    /// Duplicate overlap edge restriction found on one chart.
    DuplicateRestriction { chart_id: ChartId, edge_id: EdgeId },
    /// Overlap edge carried invalid coboundary incidence signs.
    InvalidIncidence { edge_id: EdgeId },
    /// Two overlapping charts disagreed on their restricted stalk digests.
    OverlapDisagreement {
        edge_id: EdgeId,
        src_chart: ChartId,
        dst_chart: ChartId,
        residual: ResidualVec,
    },
    /// Closed 3-cell cycle carried a nonzero coboundary obstruction.
    CyclicObstruction {
        cycle_id: u32,
        failing_edge_id: EdgeId,
    },
    /// Closed 3-cell referenced missing or disconnected overlap edges.
    InvalidCycle { cycle_id: u32 },
}

impl SheafError {
    /// Stable machine-readable reason code for Admit Gate wall reporting.
    #[must_use]
    pub fn reason_code(&self) -> String {
        match self {
            Self::EmptyCover => String::from("sheaf.empty_cover"),
            Self::MissingStalk { edge_id, chart_id } => {
                format!("sheaf.missing_stalk:edge={edge_id}:chart={chart_id}")
            }
            Self::DuplicateChart { chart_id } => {
                format!("sheaf.duplicate_chart:chart={chart_id}")
            }
            Self::DuplicateRestriction { chart_id, edge_id } => {
                format!("sheaf.duplicate_restriction:chart={chart_id}:edge={edge_id}")
            }
            Self::InvalidIncidence { edge_id } => {
                format!("sheaf.invalid_incidence:edge={edge_id}")
            }
            Self::OverlapDisagreement { edge_id, .. } => {
                format!("sheaf.overlap_disagreement:edge={edge_id}")
            }
            Self::CyclicObstruction {
                cycle_id,
                failing_edge_id,
            } => format!("sheaf.cyclic_obstruction:cycle={cycle_id}:edge={failing_edge_id}"),
            Self::InvalidCycle { cycle_id } => format!("sheaf.invalid_cycle:cycle={cycle_id}"),
        }
    }
}

impl fmt::Display for SheafError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason_code())
    }
}

impl std::error::Error for SheafError {}

/// Compute exact signed integer coboundary residual over `[u64; 4]` stalks.
///
/// Requires opposite unit incidence signs `(-1, +1)` or `(+1, -1)` so zero
/// residual is algebraically equivalent to exact stalk equality (`a == b`).
pub fn coboundary_residual(
    edge_id: EdgeId,
    src_sign: IncidenceSign,
    dst_sign: IncidenceSign,
    src_stalk: StalkDigest,
    dst_stalk: StalkDigest,
) -> Result<ResidualVec, SheafError> {
    if !src_sign.is_opposite_unit(dst_sign) {
        return Err(SheafError::InvalidIncidence { edge_id });
    }
    let c_src = i128::from(src_sign.as_i8());
    let c_dst = i128::from(dst_sign.as_i8());
    Ok([
        c_src * i128::from(src_stalk[0]) + c_dst * i128::from(dst_stalk[0]),
        c_src * i128::from(src_stalk[1]) + c_dst * i128::from(dst_stalk[1]),
        c_src * i128::from(src_stalk[2]) + c_dst * i128::from(dst_stalk[2]),
        c_src * i128::from(src_stalk[3]) + c_dst * i128::from(dst_stalk[3]),
    ])
}

fn find_section(sections: &[PolicySection], chart_id: ChartId) -> Option<&PolicySection> {
    sections.iter().find(|s| s.chart_id == chart_id)
}

fn find_restriction(restrictions: &[EdgeRestriction], edge_id: EdgeId) -> Option<StalkDigest> {
    restrictions
        .iter()
        .find(|r| r.edge_id == edge_id)
        .map(|r| r.restricted_stalk)
}

/// Resolve the restricted stalk of `chart_id` along overlap `edge_id`.
///
/// Enforces DENY on miss whenever `chart_id` is absent or when
/// `require_explicit_restriction` is true and no restriction entry exists.
pub fn resolve_edge_stalk(
    sections: &[PolicySection],
    chart_id: ChartId,
    edge_id: EdgeId,
    require_explicit_restriction: bool,
) -> Result<StalkDigest, SheafError> {
    let Some(section) = find_section(sections, chart_id) else {
        return Err(SheafError::MissingStalk { edge_id, chart_id });
    };
    if let Some(restricted) = find_restriction(&section.restrictions, edge_id) {
        return Ok(restricted);
    }
    if require_explicit_restriction {
        return Err(SheafError::MissingStalk { edge_id, chart_id });
    }
    Ok(section.stalk)
}

fn check_unique_sections(sections: &[PolicySection]) -> Result<(), SheafError> {
    for (idx, sec) in sections.iter().enumerate() {
        for later in &sections[idx + 1..] {
            if later.chart_id == sec.chart_id {
                return Err(SheafError::DuplicateChart {
                    chart_id: sec.chart_id,
                });
            }
        }
        for (r_idx, r) in sec.restrictions.iter().enumerate() {
            for r_later in &sec.restrictions[r_idx + 1..] {
                if r_later.edge_id == r.edge_id {
                    return Err(SheafError::DuplicateRestriction {
                        chart_id: sec.chart_id,
                        edge_id: r.edge_id,
                    });
                }
            }
        }
    }
    Ok(())
}

fn check_required_charts(
    sections: &[PolicySection],
    required_charts: &[ChartId],
) -> Result<(), SheafError> {
    for &chart_id in required_charts {
        if find_section(sections, chart_id).is_none() {
            return Err(SheafError::MissingStalk {
                edge_id: 0,
                chart_id,
            });
        }
    }
    Ok(())
}

/// Evaluate the coboundary residual for a single overlap edge.
pub fn eval_overlap_residual(
    sections: &[PolicySection],
    edge: &OverlapEdge,
) -> Result<EdgeResidual, SheafError> {
    let src_stalk = resolve_edge_stalk(
        sections,
        edge.src_chart,
        edge.edge_id,
        edge.require_explicit_restriction,
    )?;
    let dst_stalk = resolve_edge_stalk(
        sections,
        edge.dst_chart,
        edge.edge_id,
        edge.require_explicit_restriction,
    )?;
    let residual = coboundary_residual(
        edge.edge_id,
        edge.src_sign,
        edge.dst_sign,
        src_stalk,
        dst_stalk,
    )?;
    Ok(EdgeResidual {
        edge_id: edge.edge_id,
        src_chart: edge.src_chart,
        dst_chart: edge.dst_chart,
        residual,
    })
}

/// Evaluate all coboundary edge residuals across a discrete policy open cover.
///
/// Refuses immediately on empty covers, duplicate charts or restrictions,
/// missing required stalks or invalid incidence signs.
pub fn edge_residuals(cover: &PolicyCover) -> Result<Vec<EdgeResidual>, SheafError> {
    if cover.required_charts.is_empty() {
        return Err(SheafError::EmptyCover);
    }
    check_unique_sections(&cover.sections)?;
    check_required_charts(&cover.sections, &cover.required_charts)?;

    let mut out = Vec::with_capacity(cover.overlaps.len());
    for edge in &cover.overlaps {
        out.push(eval_overlap_residual(&cover.sections, edge)?);
    }
    Ok(out)
}

/// Evaluate a general sparse signed `{-1, 0, +1}` coboundary matrix over `[u64; 4]` stalks.
///
/// Every row must carry at least two nonzero signed terms whose integer
/// coefficients sum to zero; absent charts or restrictions refuse deterministically.
pub fn sparse_coboundary_apply(
    rows: &[SparseCoboundaryRow],
    sections: &[PolicySection],
) -> Result<Vec<(EdgeId, ResidualVec)>, SheafError> {
    check_unique_sections(sections)?;
    let mut results = Vec::with_capacity(rows.len());
    for row in rows {
        let mut nonzero_count = 0usize;
        let mut coeff_sum: i32 = 0;
        let mut acc = ZERO_RESIDUAL;
        for term in &row.terms {
            let stalk = resolve_edge_stalk(
                sections,
                term.chart_id,
                row.edge_id,
                term.require_explicit_restriction,
            )?;
            let sign = term.sign.as_i8();
            if sign != 0 {
                nonzero_count += 1;
            }
            coeff_sum += i32::from(sign);
            let c = i128::from(sign);
            acc[0] += c * i128::from(stalk[0]);
            acc[1] += c * i128::from(stalk[1]);
            acc[2] += c * i128::from(stalk[2]);
            acc[3] += c * i128::from(stalk[3]);
        }
        if nonzero_count < 2 || coeff_sum != 0 {
            return Err(SheafError::InvalidIncidence {
                edge_id: row.edge_id,
            });
        }
        results.push((row.edge_id, acc));
    }
    Ok(results)
}

fn edge_connects_pair(edge: &OverlapEdge, u: ChartId, v: ChartId) -> bool {
    (edge.src_chart == u && edge.dst_chart == v) || (edge.src_chart == v && edge.dst_chart == u)
}

fn check_cycle_cell(
    overlaps: &[OverlapEdge],
    residuals: &[EdgeResidual],
    cycle: &Cycle3Cell,
) -> Result<(), SheafError> {
    let legs = [
        (cycle.edge_ab, cycle.chart_a, cycle.chart_b),
        (cycle.edge_bc, cycle.chart_b, cycle.chart_c),
        (cycle.edge_ca, cycle.chart_c, cycle.chart_a),
    ];
    for (edge_id, u, v) in legs {
        let Some(edge) = overlaps.iter().find(|e| e.edge_id == edge_id) else {
            return Err(SheafError::InvalidCycle {
                cycle_id: cycle.cycle_id,
            });
        };
        if !edge_connects_pair(edge, u, v) {
            return Err(SheafError::InvalidCycle {
                cycle_id: cycle.cycle_id,
            });
        }
        let Some(res) = residuals.iter().find(|r| r.edge_id == edge_id) else {
            return Err(SheafError::InvalidCycle {
                cycle_id: cycle.cycle_id,
            });
        };
        if !res.is_zero() {
            return Err(SheafError::CyclicObstruction {
                cycle_id: cycle.cycle_id,
                failing_edge_id: edge_id,
            });
        }
    }
    Ok(())
}

fn fold_cover_digest(sorted_sections: &[PolicySection]) -> StalkDigest {
    let mut acc: StalkDigest = [
        0x243f_6a88_85a3_08d3,
        0x1319_8a2e_0370_7344,
        0xa409_3822_299f_31d0,
        0x082e_fa98_ec4e_6c89,
    ];
    for sec in sorted_sections {
        let cid = u64::from(sec.chart_id);
        for (i, word) in sec.stalk.iter().enumerate() {
            let mixed = word
                .wrapping_add(cid.wrapping_mul(0x9e37_79b9_7f4a_7c15))
                .rotate_left(((i as u32) * 13) + 7);
            acc[i] = acc[i].wrapping_mul(0x0100_0000_01b3) ^ mixed;
        }
    }
    acc
}

/// Evaluate cellular sheaf coherence and glue a discrete open-cover policy section.
///
/// Succeeds strictly when every required chart is present, every overlap carries
/// valid opposite unit incidence signs, every declared 3-cell cycle is free of
/// obstructions and every edge coboundary residual equals `[0, 0, 0, 0]`.
pub fn glue_policy_cover(cover: &PolicyCover) -> Result<GluedPolicySection, SheafError> {
    let residuals = edge_residuals(cover)?;
    for cycle in &cover.cycles {
        check_cycle_cell(&cover.overlaps, &residuals, cycle)?;
    }
    for res in &residuals {
        if !res.is_zero() {
            return Err(SheafError::OverlapDisagreement {
                edge_id: res.edge_id,
                src_chart: res.src_chart,
                dst_chart: res.dst_chart,
                residual: res.residual,
            });
        }
    }
    let mut sorted_sections = cover.sections.clone();
    sorted_sections.sort_by_key(|s| s.chart_id);
    let cover_digest = fold_cover_digest(&sorted_sections);
    Ok(GluedPolicySection {
        sections: sorted_sections,
        edge_count: cover.overlaps.len(),
        cover_digest,
    })
}

/// Compile a Plane 2 cellular sheaf cover check into an Admit Gate wall.
///
/// Returns an open wall strictly when `glue_policy_cover` succeeds and a closed
/// wall carrying the refusal reason code otherwise (`DENY on miss`).
#[must_use]
pub fn compile_sheaf_gluing_wall(cover: &PolicyCover) -> crate::AdmitWall {
    match glue_policy_cover(cover) {
        Ok(_) => crate::AdmitWall {
            id: String::from(WALL_SHEAF_GLUING),
            family: String::from("sheaf"),
            closed: false,
            reason: String::new(),
        },
        Err(err) => crate::AdmitWall {
            id: String::from(WALL_SHEAF_GLUING),
            family: String::from("sheaf"),
            closed: true,
            reason: err.reason_code(),
        },
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn coboundary_residual_vanishes_only_on_equal_stalks() -> Result<(), SheafError> {
        let a: StalkDigest = [1, 2, 3, u64::MAX];
        let b: StalkDigest = [1, 2, 3, u64::MAX - 1];
        assert_eq!(
            coboundary_residual(1, IncidenceSign::NegOne, IncidenceSign::PosOne, a, a)?,
            ZERO_RESIDUAL
        );
        assert_eq!(
            coboundary_residual(1, IncidenceSign::PosOne, IncidenceSign::NegOne, a, a)?,
            ZERO_RESIDUAL
        );
        let diff = coboundary_residual(1, IncidenceSign::NegOne, IncidenceSign::PosOne, a, b)?;
        assert_eq!(diff, [0, 0, 0, -1]);
        assert_eq!(
            coboundary_residual(9, IncidenceSign::Zero, IncidenceSign::PosOne, a, a),
            Err(SheafError::InvalidIncidence { edge_id: 9 })
        );
        Ok(())
    }
}
