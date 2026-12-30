//! Sealed write-ahead dispatch typestate bridge for [`crate::LiveEntry`].
//!
//! Enforces `ProposedFrame -> AdmittedFrame (allow == true) -> CommittedLatticeEvidence -> DockDispatchCap`
//! around the single collect-all Admit pass (`process_event_recorded`) so callers receive a
//! linear [`DockDispatchCap`] strictly after durable lattice-log evidence commit and before Apply.

use crate::{LiveEntry, ProcessOut, Rejection};
use aep_dispatch_gate_kernel::{
    admit_frame, commit_lattice_evidence, mint_dock_dispatch_cap, propose_frame, AdmittedFrame,
    CommitReceipt, DispatchTarget, DockDispatchCap,
};
use aep_envelope::AdmitWall;
use serde_json::Value;

impl LiveEntry {
    /// Run single-pass collect-all Admit, invoke `commit_ledger` strictly with a sealed
    /// [`AdmittedFrame`] (`allow == true`), commit matching lattice evidence, mint a linear
    /// [`DockDispatchCap`] and only then run Apply.
    pub fn process_event_with_dispatch_cap<F>(
        &mut self,
        event: Value,
        payload_digest: &str,
        commit_ledger: F,
    ) -> Result<(Value, DockDispatchCap), Rejection>
    where
        F: FnOnce(&AdmittedFrame) -> Result<CommitReceipt, AdmitWall>,
    {
        let action_path = event
            .get("action_path")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let digest = payload_digest.to_string();
        let mut commit_opt = Some(commit_ledger);
        let mut minted_cap: Option<DockDispatchCap> = None;

        let out = self.process_event_recorded(event, &mut || {
            let proposed = propose_frame(digest.clone(), action_path.clone(), DispatchTarget::Dock)
                .map_err(|e| AdmitWall::close("dispatch.gate", e.to_string()))?;
            let admitted = admit_frame(proposed, true)
                .map_err(|e| AdmitWall::close("dispatch.gate", e.to_string()))?;
            let commit_fn = commit_opt.take().ok_or_else(|| {
                AdmitWall::close("dispatch.gate", "commit closure already consumed")
            })?;
            let receipt = commit_fn(&admitted)?;
            let evidence = commit_lattice_evidence(admitted, &receipt)
                .map_err(|e| AdmitWall::close("dispatch.gate", e.to_string()))?;
            let cap = mint_dock_dispatch_cap(evidence, receipt.event_id, &digest)
                .map_err(|e| AdmitWall::close("dispatch.gate", e.to_string()))?;
            minted_cap = Some(cap);
            Ok(())
        });

        match out {
            ProcessOut::Event(ev) => match minted_cap {
                Some(cap) => Ok((ev, cap)),
                None => Err(Rejection {
                    target_id: action_path,
                    error: String::from(
                        "Admit collect-all walls then Apply: dispatch capability missing after record",
                    ),
                    closed: vec![AdmitWall::close(
                        "dispatch.gate",
                        "dispatch capability missing after record",
                    )],
                }),
            },
            ProcessOut::Reject(rej) => Err(rej),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Element;

    fn test_yaml() -> &'static str {
        "actions:\n  root:ping:\n    category: system_event\n    parents: []\n    children: []\n    agent_permission: [\"*\"]\n"
    }

    fn delta_event() -> Value {
        serde_json::json!({
            "type": "STATE_DELTA",
            "action_path": "root:ping",
            "agent_id": "agent-a",
            "payload": { "ok": true },
            "timestamp": 1_000_000,
            "target_id": "scene-a",
            "dest_dock": "inference_engine",
            "_sequenceNumber": 1,
            "delta": [{ "op": "replace", "path": "/elements/CP-00001/z", "value": 21 }]
        })
    }

    fn seeded_entry() -> LiveEntry {
        let mut le = match LiveEntry::from_yaml(test_yaml()) {
            Ok(v) => v,
            Err(_) => std::process::abort(),
        };
        le.set_clock_ms(1_000_000);
        le.bind_opened_frame("scene-a", "inference_engine");
        le.seed_shell();
        le.live.insert(
            String::from("CP-00001"),
            Element {
                id: String::from("CP-00001"),
                kind: String::from("component"),
                z: 20,
                parent: Some(String::from("SH-00001")),
                children: Vec::new(),
                visible: true,
                layout: Value::Object(serde_json::Map::new()),
            },
        );
        le
    }

    #[test]
    fn mismatched_or_zero_commit_receipt_refuses_without_mutating_live_entry() {
        let mut le = seeded_entry();
        let err = le
            .process_event_with_dispatch_cap(delta_event(), "sha256:expected", |_admitted| {
                Ok(CommitReceipt::new(11, "sha256:wrong", 11))
            })
            .err();
        assert!(err.is_some());
        assert_eq!(le.live.get("CP-00001").map(|e| e.z), Some(20));

        let mut le_zero = seeded_entry();
        let err_zero = le_zero
            .process_event_with_dispatch_cap(delta_event(), "sha256:expected", |admitted| {
                Ok(CommitReceipt::new(
                    0,
                    admitted.payload_digest().to_string(),
                    1,
                ))
            })
            .err();
        assert!(err_zero.is_some());
        assert_eq!(le_zero.live.get("CP-00001").map(|e| e.z), Some(20));
    }

    #[test]
    fn matching_commit_receipt_mints_verified_dock_dispatch_cap_and_applies() {
        let mut le = seeded_entry();
        let res = le.process_event_with_dispatch_cap(delta_event(), "sha256:good", |admitted| {
            assert!(admitted.is_allowed());
            assert_eq!(admitted.payload_digest(), "sha256:good");
            Ok(CommitReceipt::new(
                42,
                admitted.payload_digest().to_string(),
                42,
            ))
        });
        assert!(res.is_ok());
        if let Ok((_ev, cap)) = res {
            assert_eq!(cap.event_id(), 42);
            assert_eq!(cap.payload_digest(), "sha256:good");
            assert!(cap.verify_binding(42, "sha256:good").is_ok());
        }
        assert_eq!(le.live.get("CP-00001").map(|e| e.z), Some(21));
    }
}
