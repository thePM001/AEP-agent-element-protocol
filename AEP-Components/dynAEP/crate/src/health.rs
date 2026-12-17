//! Lattice health figures and Evidence Ledger health records.
//!
//! Tracks parent wait, buffer fill ratio, expirations, drops/spills,
//! forecast anomalies and evaluation latency.

use crate::causal::{canonical_json, sha256_hex};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LatticeHealthFigures {
    pub events_processed: u64,
    pub events_admitted: u64,
    pub events_denied: u64,
    pub events_buffered: u64,
    pub parent_wait_count: u64,
    pub parent_wait_avg_ms: f64,
    pub buffer_depth: usize,
    pub buffer_capacity: usize,
    pub buffer_fill_ratio: f64,
    pub buffer_expirations: u64,
    pub buffer_drops: u64,
    pub buffer_spills: u64,
    pub forecast_anomalies: u64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LatticeHealthLedgerRecord {
    pub kind: String,
    pub node_id: String,
    pub session_id: String,
    pub figures: LatticeHealthFigures,
    pub recorded_at_ms: i64,
    pub entry_sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct LatticeHealthTracker {
    events_processed: u64,
    events_admitted: u64,
    events_denied: u64,
    events_buffered: u64,
    parent_wait_count: u64,
    parent_wait_total_ms: f64,
    buffer_depth: usize,
    buffer_capacity: usize,
    buffer_expirations: u64,
    buffer_drops: u64,
    buffer_spills: u64,
    forecast_anomalies: u64,
    updated_at_ms: i64,
    pub ledger_records: Vec<LatticeHealthLedgerRecord>,
}

impl LatticeHealthTracker {
    pub fn new(buffer_capacity: usize) -> Self {
        Self {
            buffer_capacity: buffer_capacity.max(1),
            ..Default::default()
        }
    }

    pub fn record_outcome(
        &mut self,
        admitted: bool,
        buffered: bool,
        now_ms: i64,
        parent_wait_ms: Option<f64>,
        forecast_anomalous: bool,
    ) {
        self.events_processed = self.events_processed.saturating_add(1);
        if buffered {
            self.events_buffered = self.events_buffered.saturating_add(1);
        } else if admitted {
            self.events_admitted = self.events_admitted.saturating_add(1);
        } else {
            self.events_denied = self.events_denied.saturating_add(1);
        }
        if let Some(wait_ms) = parent_wait_ms {
            if wait_ms >= 0.0 && wait_ms.is_finite() {
                self.parent_wait_count = self.parent_wait_count.saturating_add(1);
                self.parent_wait_total_ms += wait_ms;
            }
        }
        if forecast_anomalous {
            self.forecast_anomalies = self.forecast_anomalies.saturating_add(1);
        }
        self.updated_at_ms = now_ms;
    }

    pub fn sync_buffer(
        &mut self,
        depth: usize,
        capacity: usize,
        expirations: u64,
        drops: u64,
        spills: u64,
        now_ms: i64,
    ) {
        self.buffer_depth = depth;
        self.buffer_capacity = capacity.max(1);
        self.buffer_expirations = expirations;
        self.buffer_drops = drops;
        self.buffer_spills = spills;
        self.updated_at_ms = now_ms;
    }

    pub fn snapshot(&self) -> LatticeHealthFigures {
        let cap = self.buffer_capacity.max(1);
        let fill = self.buffer_depth as f64 / cap as f64;
        let avg_wait = if self.parent_wait_count > 0 {
            self.parent_wait_total_ms / self.parent_wait_count as f64
        } else {
            0.0
        };
        LatticeHealthFigures {
            events_processed: self.events_processed,
            events_admitted: self.events_admitted,
            events_denied: self.events_denied,
            events_buffered: self.events_buffered,
            parent_wait_count: self.parent_wait_count,
            parent_wait_avg_ms: avg_wait,
            buffer_depth: self.buffer_depth,
            buffer_capacity: cap,
            buffer_fill_ratio: fill,
            buffer_expirations: self.buffer_expirations,
            buffer_drops: self.buffer_drops,
            buffer_spills: self.buffer_spills,
            forecast_anomalies: self.forecast_anomalies,
            updated_at_ms: self.updated_at_ms,
        }
    }

    /// Emit a sealed Evidence Ledger health record and store it in `ledger_records`.
    pub fn flush_to_ledger(
        &mut self,
        node_id: &str,
        session_id: &str,
        now_ms: i64,
    ) -> LatticeHealthLedgerRecord {
        let figures = self.snapshot();
        let body = serde_json::json!({
            "kind": "dynaep:lattice_health",
            "node_id": node_id,
            "session_id": session_id,
            "figures": figures,
            "recorded_at_ms": now_ms,
        });
        let entry_sha256 = sha256_hex(canonical_json(&body).as_bytes());
        let rec = LatticeHealthLedgerRecord {
            kind: String::from("dynaep:lattice_health"),
            node_id: node_id.to_string(),
            session_id: session_id.to_string(),
            figures,
            recorded_at_ms: now_ms,
            entry_sha256,
        };
        const MAX_LEDGER_RECORDS: usize = 10_000;
        if self.ledger_records.len() >= MAX_LEDGER_RECORDS {
            let drop_n = self.ledger_records.len() + 1 - MAX_LEDGER_RECORDS;
            self.ledger_records.drain(..drop_n);
        }
        self.ledger_records.push(rec.clone());
        rec
    }
}
