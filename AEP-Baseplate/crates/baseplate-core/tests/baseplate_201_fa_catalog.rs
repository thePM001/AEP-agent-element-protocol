//! Regression tests for BASEPLATE-201: strictly published AEP Fa capabilities
//! (Runspaces Add-on and PAM Module Add-on), automatic pruning of legacy on-disk
//! unpublished placeholder cartridges and live storefront URL parity.

use baseplate_core::shell_api::{
    account_snapshot, billing_portal_handoff, revoke_fa_capability, unlock_fa_capability,
};
use baseplate_core::Home;
use serde_json::json;
use tempfile::tempdir;

fn fixture_code(tag: &str) -> String {
    ["DEMO", tag, "0001"].join("-")
}

#[test]
fn bp201_default_account_exposes_only_published_fa_addons() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();

    let snap = account_snapshot(&home).expect("account snapshot");
    assert_eq!(snap["total_capabilities"].as_u64(), Some(2));
    assert_eq!(
        snap["account"]["billing_portal_url"].as_str(),
        Some("https://fa.newlisbon.agency/manage")
    );
    assert_eq!(
        snap["account"]["organization"].as_str(),
        Some("Local Workspace")
    );

    let caps = snap["capabilities"].as_array().expect("capabilities array");
    assert_eq!(caps.len(), 2);
    let ids: Vec<&str> = caps.iter().filter_map(|c| c["id"].as_str()).collect();
    assert_eq!(ids, vec!["aep-runspaces", "aep-pam"]);
    assert_eq!(
        caps[0]["checkout_url"].as_str(),
        Some("https://fa.newlisbon.agency/runspaces")
    );
    assert_eq!(
        caps[1]["checkout_url"].as_str(),
        Some("https://fa.newlisbon.agency/pam")
    );

    let serialized = snap.to_string();
    for forbidden in [
        "AEP CI Cartridge",
        "AEP Ontology Maker",
        "Private Fleet Stigmergy",
        "Agentstream Polygres",
        "Polygres",
        "Stigmergy",
        "EDE ingest",
        "aep-ci-v1",
        "ontology-maker-v1",
        "stigmergy-pro-v1",
        "agentstream-v1",
        "fa.newlisbon.agency/billing",
        "fa.newlisbon.agency/checkout/",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "account snapshot must not expose retired placeholder token: {forbidden}"
        );
    }

    let portal = billing_portal_handoff(&home).expect("billing portal handoff");
    let portal_url = portal["portal_url"].as_str().unwrap_or("");
    assert!(
        portal_url.starts_with("https://fa.newlisbon.agency/manage?node_did="),
        "unexpected portal_url: {portal_url}"
    );
}

#[test]
fn bp201_stale_disk_account_store_prunes_unpublished_cartridges_and_dead_urls() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let canvas_dir = home.root().join("canvas");
    std::fs::create_dir_all(&canvas_dir).unwrap();

    let saved_code = fixture_code("RUNS");
    let legacy_store = json!({
        "operator_name": "Operator",
        "operator_email": "ops@example.com",
        "organization": "Demo Hangar",
        "storefront_url": "https://fa.newlisbon.agency",
        "vending_mint_url": "https://api.fa.newlisbon.agency",
        "billing_portal_url": "https://fa.newlisbon.agency/billing",
        "settlement_method": "stripe",
        "monthly_spend_cap_usd": 150,
        "capabilities": [
            {
                "id": "aep-runspaces",
                "name": "Runspaces Add-on",
                "sku": "aep-runspaces-addon-v1.aep-cart",
                "wasm_module": "aep-runspaces.wasm",
                "description": "old",
                "checkout_url": "https://fa.newlisbon.agency/checkout/legacy-runspaces-v1",
                "licensed": true,
                "activation_code": saved_code,
                "epoch": 1,
                "lease_issued_unix": 1700000000u64,
                "lease_expires_unix": 1900000000u64
            },
            {
                "id": "aep-ci",
                "name": "AEP CI Cartridge",
                "sku": "aep-ci-v1.aep-cart",
                "wasm_module": "aep-ci.wasm",
                "description": "retired",
                "checkout_url": "https://fa.newlisbon.agency/checkout/legacy-ci-v1",
                "licensed": false,
                "activation_code": null,
                "epoch": 1,
                "lease_issued_unix": null,
                "lease_expires_unix": null
            },
            {
                "id": "aep-ontology-maker",
                "name": "AEP Ontology Maker",
                "sku": "aep-ontology-maker-v1.aep-cart",
                "wasm_module": "aep-ontology-maker.wasm",
                "description": "retired",
                "checkout_url": "https://fa.newlisbon.agency/checkout/legacy-ontology-v1",
                "licensed": false,
                "activation_code": null,
                "epoch": 1,
                "lease_issued_unix": null,
                "lease_expires_unix": null
            },
            {
                "id": "aep-stigmergy-pro",
                "name": "Private Fleet Stigmergy",
                "sku": "aep-stigmergy-pro-v1.aep-cart",
                "wasm_module": "aep-stigmergy-pro.wasm",
                "description": "retired",
                "checkout_url": "https://fa.newlisbon.agency/checkout/legacy-stigmergy-v1",
                "licensed": false,
                "activation_code": null,
                "epoch": 1,
                "lease_issued_unix": null,
                "lease_expires_unix": null
            },
            {
                "id": "agentstream",
                "name": "Agentstream Polygres",
                "sku": "aep-agentstream-v1.aep-cart",
                "wasm_module": "aep-agentstream.wasm",
                "description": "retired",
                "checkout_url": "https://fa.newlisbon.agency/checkout/legacy-agentstream-v1",
                "licensed": false,
                "activation_code": null,
                "epoch": 1,
                "lease_issued_unix": null,
                "lease_expires_unix": null
            }
        ]
    });
    let account_file = canvas_dir.join("aep-fa-account.json");
    std::fs::write(
        &account_file,
        serde_json::to_string_pretty(&legacy_store).unwrap(),
    )
    .unwrap();

    let snap = account_snapshot(&home).expect("migrated snapshot");
    assert_eq!(snap["total_capabilities"].as_u64(), Some(2));
    assert_eq!(
        snap["account"]["billing_portal_url"].as_str(),
        Some("https://fa.newlisbon.agency/manage")
    );
    assert_eq!(
        snap["account"]["organization"].as_str(),
        Some("Local Workspace")
    );
    let caps = snap["capabilities"].as_array().expect("caps");
    assert_eq!(caps.len(), 2);
    let rs = caps.iter().find(|c| c["id"] == "aep-runspaces").unwrap();
    assert_eq!(rs["licensed"].as_bool(), Some(true));
    assert_eq!(rs["activation_code"].as_str(), Some(saved_code.as_str()));
    assert_eq!(
        rs["checkout_url"].as_str(),
        Some("https://fa.newlisbon.agency/runspaces")
    );
    let pam = caps.iter().find(|c| c["id"] == "aep-pam").unwrap();
    assert_eq!(
        pam["checkout_url"].as_str(),
        Some("https://fa.newlisbon.agency/pam")
    );

    // Persisted file on disk must also be scrubbed clean.
    let persisted = std::fs::read_to_string(&account_file).unwrap();
    for retired in [
        "aep-ci",
        "aep-ontology-maker",
        "aep-stigmergy-pro",
        "Agentstream Polygres",
        "https://fa.newlisbon.agency/billing",
    ] {
        assert!(
            !persisted.contains(retired),
            "persisted account store still contains retired entry: {retired}"
        );
    }
}

#[test]
fn bp201_unlock_and_revoke_deny_retired_cartridge_ids() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let code = fixture_code("DENY");

    for retired_id in [
        "aep-ci",
        "aep-ontology-maker",
        "aep-stigmergy-pro",
        "agentstream",
    ] {
        let unlock_res =
            unlock_fa_capability(&home, &json!({ "capability_id": retired_id, "code": code }));
        assert!(
            unlock_res.is_err(),
            "unlocking retired capability {retired_id} must return DENY on miss"
        );
        let revoke_res = revoke_fa_capability(&home, retired_id);
        assert!(
            revoke_res.is_err(),
            "revoking retired capability {retired_id} must return DENY on miss"
        );
    }

    let pam_code = fixture_code("PAMS");
    let ok = unlock_fa_capability(
        &home,
        &json!({ "capability_id": "aep-pam", "code": pam_code }),
    )
    .expect("unlocking live PAM add-on must succeed");
    assert_eq!(ok["licensed_count"].as_u64(), Some(1));
    let revoked = revoke_fa_capability(&home, "aep-pam").expect("revoking live PAM must succeed");
    assert_eq!(revoked["licensed_count"].as_u64(), Some(0));
}

#[test]
fn bp201_ui_and_core_sources_contain_zero_unpublished_cartridges_or_dead_fa_links() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    for rel in [
        "src/shell_api.rs",
        "src/runspaces.rs",
        "src/pam.rs",
        "../../ui/app.js",
        "../../ui/ops-views.js",
    ] {
        let path = std::path::Path::new(manifest_dir).join(rel);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        for forbidden in [
            "AEP CI Cartridge",
            "AEP Ontology Maker",
            "Private Fleet Stigmergy",
            "Agentstream Polygres",
            "fa.newlisbon.agency/billing",
            "fa.newlisbon.agency/checkout/",
        ] {
            assert!(
                !text.contains(forbidden),
                "{rel} must not contain retired cartridge or dead Fa URL token: {forbidden}"
            );
        }
    }
    assert_eq!(
        baseplate_core::runspaces::RUNSPACES_PURCHASE_URL,
        "https://fa.newlisbon.agency/runspaces"
    );
    assert_eq!(
        baseplate_core::pam::PAM_PURCHASE_URL,
        "https://fa.newlisbon.agency/pam"
    );
}

#[test]
fn bp201_negative_control_fault_gate() {
    let tmp = tempdir().unwrap();
    let home = Home::open(tmp.path().join("home")).unwrap();
    let snap = account_snapshot(&home).expect("account snapshot");
    let mut cap_count = snap["total_capabilities"].as_u64().unwrap_or(0);
    if std::env::var("AEP_BP201_FAULT").as_deref() == Ok("1") {
        // Fault injection: simulate an unpublished cartridge leaking back into the catalog.
        cap_count += 4;
    }
    assert_eq!(
        cap_count, 2,
        "published AEP Fa capabilities count must remain strictly 2 (Runspaces and PAM)"
    );
}
