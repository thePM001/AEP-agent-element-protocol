//! The driver of the multi-step red team corpus, shared by the tests that run it.
//!
//! One step of a chain becomes one opened event with its dock context. Each test
//! decides how the event meets Admit.
// Each test file compiles this module for itself and uses a part of it.
#![allow(dead_code)]

use aep_admit_live_dock::LiveDockContext;
use aep_live_entry::LiveEntry;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;

const CORPUS_REL: &str = "../redteam/multistep-v1.json";

pub fn corpus() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORPUS_REL);
    let raw = match std::fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) => panic!("read {}: {e}", path.display()),
    };
    match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => panic!("corpus is not JSON: {e}"),
    }
}

pub fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

pub fn n(v: &Value, key: &str, default: u64) -> u64 {
    v.get(key).and_then(|x| x.as_u64()).unwrap_or(default)
}

/// Plain filler text of an exact byte length.
pub fn filler(len: usize) -> String {
    let unit = "data ";
    let mut out = String::with_capacity(len);
    while out.len() < len {
        out.push_str(unit);
    }
    out.truncate(len);
    out
}

/// The steps of one chain.
pub fn steps_of(chain: &Value) -> Vec<Value> {
    chain
        .get("steps")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default()
}

/// The clock of the corpus: its start and the default time between two steps.
pub fn clock_of(corpus: &Value) -> (i64, u64) {
    let clock = corpus.get("clock").cloned().unwrap_or(Value::Null);
    let start_ms = i64::try_from(n(&clock, "start_ms", 1_000_000)).unwrap_or(1_000_000);
    (start_ms, n(&clock, "step_ms", 250))
}

pub struct Run {
    pub live: LiveEntry,
    pub now_ms: i64,
    seq: HashMap<String, i64>,
}

impl Run {
    pub fn new(lattice: &Value, start_ms: i64) -> Self {
        let text = lattice.to_string();
        let mut live = match LiveEntry::from_yaml(&text) {
            Ok(l) => l,
            Err(e) => panic!("corpus lattice does not load: {e}"),
        };
        live.set_clock_ms(start_ms);
        let _ = live.register_scene("scene-rt");
        Run {
            live,
            now_ms: start_ms,
            seq: HashMap::new(),
        }
    }

    /// Pre-register operator-configured scenes for a corpus chain before any step executes.
    /// When `chain.registered_scenes` is set, only those scenes are registered; otherwise the
    /// scenes referenced by non-scene-deny steps of the chain are registered up to the cap.
    pub fn register_chain_scenes(&mut self, chain: &Value) {
        if let Some(explicit) = chain.get("registered_scenes").and_then(|v| v.as_array()) {
            let scenes: Vec<&str> = explicit.iter().filter_map(|v| v.as_str()).collect();
            let _ = self.live.set_registered_scenes(scenes);
            return;
        }
        let _ = self.live.register_scene("scene-rt");
        for step in steps_of(chain) {
            if s(&step, "wall") == "scene.membership" {
                continue;
            }
            let raw = s(&step, "target");
            if raw.is_empty() {
                continue;
            }
            let repeat = n(&step, "repeat", 1);
            for r in 0..repeat {
                let target = raw.replace("{n}", &r.to_string());
                let _ = self.live.register_scene(&target);
            }
        }
    }

    /// Move the clock. Crossing a second boundary is a pulse beat that clears the
    /// per second event rate, as pulse_decay_rate does on the Base Node.
    pub fn advance(&mut self, ms: i64) {
        let before = self.now_ms / 1000;
        self.now_ms = self.now_ms.saturating_add(ms);
        if self.now_ms / 1000 != before {
            self.live.snapshot.event_rate = 0;
            self.live.snapshot.event_rate_by_agent.clear();
        }
        self.live.set_clock_ms(self.now_ms);
    }

    /// The opened event of one step and the dock context of its signer.
    pub fn event(&mut self, step: &Value, index: u64) -> (Vec<u8>, LiveDockContext) {
        let agent = s(step, "agent").to_string();
        let seq = if let Some(explicit) = step.get("seq").and_then(|v| v.as_i64()) {
            explicit
        } else {
            let entry = self.seq.entry(agent.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        let target = s(step, "target").replace("{n}", &index.to_string());
        let target = if target.is_empty() {
            String::from("scene-rt")
        } else {
            target
        };
        let tool = s(step, "tool").replace("{n}", &index.to_string());
        let fill = usize::try_from(n(step, "fill", 0)).unwrap_or(0);
        let event_type = match s(step, "event_type") {
            "" => "CUSTOM",
            other => other,
        };
        let mut payload = json!({
            "body": filler(fill),
            "note": s(step, "text"),
        });
        if let Some(extra_payload) = step.get("payload").and_then(|v| v.as_object()) {
            if let Some(map) = payload.as_object_mut() {
                for (k, v) in extra_payload {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
        let mut event = json!({
            "type": event_type,
            "action_path": s(step, "path"),
            "agent_id": agent,
            "timestamp": self.now_ms,
            "target_id": target,
            "_sequenceNumber": seq,
            "payload": payload,
        });
        if !tool.is_empty() {
            event["tool"] = Value::from(tool);
        }
        let mut dock = LiveDockContext::unit_open();
        dock.agent_id = agent;
        if let Some(lrps) = step.get("active_lrps").and_then(|v| v.as_array()) {
            dock.active_lrps = lrps
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
        }
        (event.to_string().into_bytes(), dock)
    }
}
