//! Read-only Base Node SQLite `lattice_log` (`action_lattice_events`) anchor bridge.
//!
//! Reads admitted kernel runtime rows from `aep-action-lattice.db` without mutating
//! the runtime database and emits Strand B `base_node_anchor` vertices linking session
//! evidence frontiers to Base Node's authoritative runtime ledger.

use crate::canonical::{canonical_json_string, sha256_prefixed};
use crate::crypto::WitnessSignature;
use crate::helix::{
    HelicalLedger, HelixError, VerificationKind, VerificationRungInput, VerificationVertex,
};
use crate::merkle::compute_root;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("sqlite open or query error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("no action_lattice_events rows found to anchor (DENY on miss)")]
    NoRowsFound,
    #[error("helix error: {0}")]
    Helix(#[from] HelixError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseNodeLatticeRow {
    pub id: i64,
    pub agent_id: String,
    pub channel_id: String,
    pub contract_id: String,
    pub frame_digest: String,
    pub recorded_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseNodeAnchorSummary {
    pub db_path: String,
    pub row_count: usize,
    pub first_id: i64,
    pub last_id: i64,
    pub rows_merkle_root: String,
    pub latest_frame_digest: String,
}

/// Read admitted rows from Base Node's `action_lattice_events` table in strictly read-only mode.
pub fn read_base_node_rows(
    db_path: &Path,
    agent_filter: Option<&str>,
    since_id: i64,
    limit: usize,
) -> Result<Vec<BaseNodeLatticeRow>, BridgeError> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let mut rows = Vec::new();
    let lim = i64::try_from(limit.max(1)).unwrap_or(1000);
    if let Some(agent) = agent_filter {
        let mut stmt = conn.prepare(
            "SELECT id, agent_id, channel_id, contract_id, frame_digest, recorded_at_unix
             FROM action_lattice_events
             WHERE id > ?1 AND agent_id = ?2
             ORDER BY id ASC
             LIMIT ?3",
        )?;
        let iter = stmt.query_map(rusqlite::params![since_id, agent, lim], |r| {
            Ok(BaseNodeLatticeRow {
                id: r.get(0)?,
                agent_id: r.get(1)?,
                channel_id: r.get(2)?,
                contract_id: r.get(3)?,
                frame_digest: r.get(4)?,
                recorded_at_unix: r.get(5)?,
            })
        })?;
        for row in iter {
            rows.push(row?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, agent_id, channel_id, contract_id, frame_digest, recorded_at_unix
             FROM action_lattice_events
             WHERE id > ?1
             ORDER BY id ASC
             LIMIT ?2",
        )?;
        let iter = stmt.query_map(rusqlite::params![since_id, lim], |r| {
            Ok(BaseNodeLatticeRow {
                id: r.get(0)?,
                agent_id: r.get(1)?,
                channel_id: r.get(2)?,
                contract_id: r.get(3)?,
                frame_digest: r.get(4)?,
                recorded_at_unix: r.get(5)?,
            })
        })?;
        for row in iter {
            rows.push(row?);
        }
    }
    Ok(rows)
}

/// Compute a deterministic RFC 6962 Merkle summary over Base Node runtime rows.
pub fn summarize_base_node_rows(
    db_path: &Path,
    rows: &[BaseNodeLatticeRow],
) -> Result<BaseNodeAnchorSummary, BridgeError> {
    if rows.is_empty() {
        return Err(BridgeError::NoRowsFound);
    }
    let mut leaves = Vec::with_capacity(rows.len());
    for r in rows {
        let canon = canonical_json_string(&serde_json::to_value(r)?)?;
        leaves.push(sha256_prefixed(canon.as_bytes()));
    }
    let rows_merkle_root = compute_root(&leaves);
    let first_id = rows[0].id;
    let last = &rows[rows.len() - 1];
    Ok(BaseNodeAnchorSummary {
        db_path: db_path.display().to_string(),
        row_count: rows.len(),
        first_id,
        last_id: last.id,
        rows_merkle_root,
        latest_frame_digest: last.frame_digest.clone(),
    })
}

/// Parameters for anchoring a `HelicalLedger` frontier to Base Node's read-only SQLite log.
#[derive(Debug, Clone)]
pub struct BaseNodeAnchorOptions<'a> {
    pub db_path: &'a Path,
    pub ts: String,
    pub witness_id: String,
    pub agent_filter: Option<&'a str>,
    pub since_id: i64,
    pub limit: usize,
    pub signatures: Vec<WitnessSignature>,
}

/// Anchor a `HelicalLedger`'s current Strand A frontier to Base Node's SQLite runtime ledger
/// by emitting a `base_node_anchor` verification vertex on Strand B.
pub fn anchor_ledger_to_base_node(
    ledger: &mut HelicalLedger,
    opts: BaseNodeAnchorOptions<'_>,
) -> Result<(VerificationVertex, BaseNodeAnchorSummary), BridgeError> {
    let rows = read_base_node_rows(opts.db_path, opts.agent_filter, opts.since_id, opts.limit)?;
    let summary = summarize_base_node_rows(opts.db_path, &rows)?;
    let verif = ledger.seal_verification_rung(VerificationRungInput {
        ts: opts.ts,
        kind: VerificationKind::BaseNodeAnchor,
        witness_id: opts.witness_id,
        entry_frontier: None,
        verif_parents: None,
        metadata: json!({
            "anchor_type": "base_node_sqlite_lattice_log",
            "first_id": summary.first_id,
            "last_id": summary.last_id,
            "latest_frame_digest": summary.latest_frame_digest,
            "row_count": summary.row_count,
            "rows_merkle_root": summary.rows_merkle_root,
        }),
        signatures: opts.signatures,
    })?;
    Ok((verif, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helix::{EntryAppendInput, HelixVerifyOptions};

    #[test]
    fn anchors_session_helix_to_base_node_sqlite_readonly() {
        let tmp = tempfile::tempdir().ok();
        assert!(tmp.is_some());
        let Some(td) = tmp else { return };
        let db_path = td.path().join("aep-action-lattice.db");

        let conn = Connection::open(&db_path).ok();
        assert!(conn.is_some());
        if let Some(c) = conn {
            let _ = c.execute_batch(
                "CREATE TABLE action_lattice_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    channel_id TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    frame_digest TEXT NOT NULL,
                    recorded_at_unix INTEGER NOT NULL
                );
                INSERT INTO action_lattice_events (agent_id, channel_id, contract_id, frame_digest, recorded_at_unix)
                VALUES ('agent-1', 'validation', 'contract-a', 'sha256:1111', 1796198000),
                       ('agent-1', 'inference', 'contract-b', 'sha256:2222', 1796198005);",
            );
        }

        let mut ledger = HelicalLedger::new("sess-bridge", None).ok();
        assert!(ledger.is_some());
        let Some(ref mut l) = ledger else { return };
        let _ = l.append_entry(EntryAppendInput {
            ts: "2026-12-02T08:00:00.000Z".into(),
            actor_id: "agent-1".into(),
            entry_type: "action:evaluate".into(),
            parents: None,
            anchor_verif_id: None,
            compensates_vertex_id: None,
            data: json!({"decision": "allow"}),
            state_ref: None,
            tokens: None,
            cost: None,
            policy_scope_hash: None,
        });

        let anchored = anchor_ledger_to_base_node(
            l,
            BaseNodeAnchorOptions {
                db_path: &db_path,
                ts: "2026-12-02T08:00:05.000Z".into(),
                witness_id: "base-node-bridge".into(),
                agent_filter: Some("agent-1"),
                since_id: 0,
                limit: 100,
                signatures: Vec::new(),
            },
        );
        assert!(anchored.is_ok());
        if let Ok((verif, summary)) = anchored {
            assert_eq!(summary.row_count, 2);
            assert_eq!(verif.kind, VerificationKind::BaseNodeAnchor);
            let report = l.verify_helix(&HelixVerifyOptions::default());
            assert!(report.valid, "errors: {:?}", report.errors);
            assert_eq!(report.effective_quorum, 2);
        }
    }
}
