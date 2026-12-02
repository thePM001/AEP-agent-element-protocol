//! Observational dynAEP 2.0 trajectory coupling into Lattice Memory (`dynaep.trajectory`).
//!
//! Records accepted and rejected `LatticeEvent` evaluations with Hybrid Logical Clock (`hlc`),
//! IETF TIM clock confidence (`tim_state`, `tim_conf`) and Lamport Vector Clock (`vc_sha256`)
//! causal stamps, plus bounded Formal Concept Analysis (Galois lattice) denial-wall co-closures.
//!
//! Strictly observational: route hints and FCA concept closures never alter or bypass `admit`.

use crate::causal::{sha256_hex, VectorClock};
use crate::clock::{ClockConfidenceClass, HlcTimestamp, TimSyncState};
use crate::LatticeEvent;
use aep_lattice_memory_core::fca::{
    extract_structural_attrs, ConceptImplication, FormalConcept, FormalContext,
    DEFAULT_MAX_CONCEPTS, MAX_FCA_OBJECTS,
};
use aep_lattice_memory_core::{
    CausalStamp, CoreConfig, CoreError, Fingerprint, FrameContext, MemoryCore, Observation, Plan,
    ProposalShape, RouteHint, SimHash,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};

pub const DYNAEP_TRAJECTORY_DOMAIN: &str = "dynaep.trajectory";

/// Parsed AEP 2.9 `lattice_memory` section from `dynaep-config.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynAepMemoryConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_capacity")]
    pub capacity_per_domain: usize,
    #[serde(default = "default_min_score")]
    pub simhash_min_score: i32,
    #[serde(default)]
    pub durable_fsync: bool,
    #[serde(default = "default_segment_records")]
    pub max_segment_records: u64,
    #[serde(default = "default_retain_segments")]
    pub retain_sealed_segments: usize,
    #[serde(default = "default_true")]
    pub hlc_authority: bool,
}

fn default_true() -> bool {
    true
}
fn default_capacity() -> usize {
    100_000
}
fn default_min_score() -> i32 {
    230
}
fn default_segment_records() -> u64 {
    50_000
}
fn default_retain_segments() -> usize {
    4
}

impl Default for DynAepMemoryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            capacity_per_domain: default_capacity(),
            simhash_min_score: default_min_score(),
            durable_fsync: false,
            max_segment_records: default_segment_records(),
            retain_sealed_segments: default_retain_segments(),
            hlc_authority: true,
        }
    }
}

impl DynAepMemoryConfig {
    pub fn to_core_config(&self) -> CoreConfig {
        CoreConfig {
            capacity_per_domain: self.capacity_per_domain,
            simhash_min_score: self.simhash_min_score,
            ..CoreConfig::default()
        }
    }
}

/// Build a [`CausalStamp`] from dynAEP 2.0 HLC, TIM state/confidence and optional VectorClock.
pub fn stamp_from_dynaep(
    hlc: &HlcTimestamp,
    tim_state: TimSyncState,
    tim_conf: ClockConfidenceClass,
    vc: Option<&VectorClock>,
    parent_digest: Option<&str>,
) -> CausalStamp {
    let vc_digest = match vc {
        Some(clock) => {
            let text = serde_json::to_string(&clock.entries).unwrap_or_default();
            sha256_hex(text.as_bytes())
        }
        None => String::new(),
    };
    let state_str = match tim_state {
        TimSyncState::Locked => "locked",
        TimSyncState::Holdover => "holdover",
        TimSyncState::Freewheel => "freewheel",
    };
    let conf_str = match tim_conf {
        ClockConfidenceClass::A => "A",
        ClockConfidenceClass::B => "B",
        ClockConfidenceClass::C => "C",
        ClockConfidenceClass::D => "D",
        ClockConfidenceClass::E => "E",
        ClockConfidenceClass::F => "F",
    };
    CausalStamp {
        hlc_wall_ms: hlc.physical_ms,
        hlc_logical: hlc.logical,
        hlc_node_id: hlc.node_id.clone(),
        tim_state: String::from(state_str),
        tim_confidence: String::from(conf_str),
        vector_clock_digest: vc_digest,
        parent_digest: parent_digest.unwrap_or("").to_string(),
    }
}

/// Convert a [`LatticeEvent`] into its canonical [`ProposalShape`] for `dynaep.trajectory`.
pub fn shape_of_lattice_event(event: &LatticeEvent, contract_id: &str) -> ProposalShape {
    let ev_json = json!({
        "type": "DYNAEP_ACTION",
        "action_path": event.action_path,
        "payload": event.payload,
    });
    ProposalShape::from_event(
        &ev_json,
        &FrameContext {
            agent_id: &event.agent_id,
            docking_port: "validation_engine",
            contract_id,
        },
    )
}

/// Bounded in-process observational trajectory tracker coupling dynAEP 2.0 verdicts to
/// `aep-lattice-memory-core` attractors and FCA denial co-closures.
pub struct DynAepTrajectoryMemory {
    config: DynAepMemoryConfig,
    core: MemoryCore,
    next_attractor_key: i64,
    recent_observations: VecDeque<(String, u64, Vec<String>)>,
}

impl DynAepTrajectoryMemory {
    pub fn new(config: DynAepMemoryConfig) -> Result<Self, CoreError> {
        let core = MemoryCore::new(config.to_core_config())?;
        Ok(Self {
            config,
            core,
            next_attractor_key: 1,
            recent_observations: VecDeque::with_capacity(MAX_FCA_OBJECTS),
        })
    }

    pub fn config(&self) -> &DynAepMemoryConfig {
        &self.config
    }

    /// Observational route hint for `event` (`Hot` when an accepted near-duplicate exists).
    /// Never grants permission or skips Admit evaluation.
    pub fn observe_hint(&self, event: &LatticeEvent, contract_id: &str) -> RouteHint {
        if !self.config.enabled {
            return RouteHint::Cold;
        }
        let shape = shape_of_lattice_event(event, contract_id);
        let fp = Fingerprint::SimHash(SimHash::of_shape(&shape));
        self.core
            .route_hint(DYNAEP_TRAJECTORY_DOMAIN, &fp, &shape.digest())
    }

    /// Record a completed dynAEP verdict with optional [`CausalStamp`] and closed wall IDs.
    #[allow(clippy::too_many_arguments)]
    pub fn record_trajectory(
        &mut self,
        entry_id: &str,
        event: &LatticeEvent,
        contract_id: &str,
        accepted: bool,
        closed_walls: &[String],
        stamp: Option<&CausalStamp>,
        at_unix: i64,
    ) -> Result<(Plan, BTreeMap<String, String>), CoreError> {
        let mut labels = BTreeMap::new();
        labels.insert(
            String::from("verdict"),
            String::from(if accepted { "allow" } else { "deny" }),
        );
        if !closed_walls.is_empty() {
            labels.insert(String::from("closed"), closed_walls.join(","));
        }
        if self.config.hlc_authority {
            if let Some(s) = stamp {
                s.write_into_labels(&mut labels);
            }
        }
        if !self.config.enabled {
            return Ok((Plan::LogOnly, labels));
        }

        let shape = shape_of_lattice_event(event, contract_id);
        let digest = shape.digest();
        let fp = Fingerprint::SimHash(SimHash::of_shape(&shape));
        let obs = Observation {
            domain: DYNAEP_TRAJECTORY_DOMAIN,
            fingerprint: &fp,
            shape_digest: &digest,
            accepted,
            at_unix,
        };
        let plan = self.core.plan(&obs)?;
        match plan {
            Plan::LogOnly => {}
            Plan::Reinforce { key, .. } => {
                self.core
                    .apply_reinforce(DYNAEP_TRAJECTORY_DOMAIN, key, at_unix);
            }
            Plan::Form { evict } => {
                let key = self.next_attractor_key;
                self.next_attractor_key += 1;
                self.core.apply_form(&obs, key, evict)?;
            }
        }

        let attrs = extract_structural_attrs(
            DYNAEP_TRAJECTORY_DOMAIN,
            &event.agent_id,
            accepted,
            &labels,
            Some(shape.as_value()),
        );
        if self.recent_observations.len() >= MAX_FCA_OBJECTS {
            self.recent_observations.pop_front();
        }
        self.recent_observations
            .push_back((entry_id.to_string(), 1, attrs));

        Ok((plan, labels))
    }

    /// Compute FCA formal concepts and implication rules over the bounded trajectory window.
    pub fn fca_summary(&self, min_support: u32) -> (Vec<FormalConcept>, Vec<ConceptImplication>) {
        let items: Vec<(String, u64, Vec<String>)> =
            self.recent_observations.iter().cloned().collect();
        let ctx = FormalContext::from_observations(&items);
        (
            ctx.concepts(DEFAULT_MAX_CONCEPTS),
            ctx.implications(min_support.max(1)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Perception;

    #[test]
    fn dynaep_config_yaml_parses_aep29_lattice_memory_section() {
        let raw = include_str!("../../dynaep-config.yaml");
        let doc: serde_yaml::Value = serde_yaml::from_str(raw).unwrap();
        let section = doc.get("lattice_memory").expect("lattice_memory section");
        let cfg: DynAepMemoryConfig = serde_yaml::from_value(section.clone()).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.capacity_per_domain, 100_000);
        assert_eq!(cfg.simhash_min_score, 230);
        assert!(!cfg.durable_fsync);
        assert_eq!(cfg.max_segment_records, 50_000);
        assert_eq!(cfg.retain_sealed_segments, 4);
        assert!(cfg.hlc_authority);
    }

    #[test]
    fn causal_stamps_and_fca_implications_couple_without_bypassing_admit() {
        let mut tracker = DynAepTrajectoryMemory::new(DynAepMemoryConfig::default()).unwrap();
        let ev = LatticeEvent {
            source: String::from("agent"),
            action_path: String::from("agent:email:classify"),
            agent_id: String::from("agent-a"),
            payload: json!({"note": "classify incoming supplier invoice"}),
            agent_ts_ms: 10_000,
            sender_clock_offset_ms: Some(0),
            perception: Perception::default(),
            causal: None,
        };
        let mut vc = VectorClock::new();
        vc.entries.insert(String::from("agent-a"), 3);
        let hlc = HlcTimestamp {
            physical_ms: 10_005,
            logical: 1,
            node_id: String::from("bridge-1"),
        };
        let stamp = stamp_from_dynaep(
            &hlc,
            TimSyncState::Locked,
            ClockConfidenceClass::A,
            Some(&vc),
            Some("parent-abc"),
        );

        assert_eq!(
            tracker.observe_hint(&ev, "dynaep-action-lattice"),
            RouteHint::Cold
        );
        let (plan_allow, labels_allow) = tracker
            .record_trajectory(
                "traj-1",
                &ev,
                "dynaep-action-lattice",
                true,
                &[],
                Some(&stamp),
                1_795_000_000,
            )
            .unwrap();
        assert_eq!(plan_allow, Plan::Form { evict: None });
        let parsed = CausalStamp::from_labels(&labels_allow).expect("round-trip stamp");
        assert_eq!(parsed, stamp);
        assert!(tracker.observe_hint(&ev, "dynaep-action-lattice").is_hot());

        // Denied events never form attractors and surface coupled wall co-closures via FCA.
        for idx in 2..=4 {
            let (plan_deny, _) = tracker
                .record_trajectory(
                    &format!("traj-{idx}"),
                    &ev,
                    "dynaep-action-lattice",
                    false,
                    &[
                        String::from("mtl.within_ms_of_parent"),
                        String::from("system1.gliner2_risk"),
                    ],
                    Some(&stamp),
                    1_795_000_000 + idx,
                )
                .unwrap();
            assert_eq!(plan_deny, Plan::LogOnly);
        }
        let (_concepts, implications) = tracker.fca_summary(2);
        assert!(implications.iter().any(|imp| {
            imp.premise == vec![String::from("wall:mtl.within_ms_of_parent")]
                && imp
                    .conclusion
                    .contains(&String::from("wall:system1.gliner2_risk"))
        }));
    }
}
