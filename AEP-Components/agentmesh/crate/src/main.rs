//! Standalone `aep-agentmesh` Rust CLI for CA lifecycle, client issuance, CRL revocation,
//! signed W3C `did:aep` documents, certificate verification and SPIFFE Workload API probing.

use aep_agentmesh::did::{
    build_did_document, deactivate_did_ed25519, generate_ed25519_keypair, rotate_did_key_ed25519,
    sign_did_ed25519, DidRegistry, DidTrustAnchors,
};
use aep_agentmesh::revocation::{
    export_crl_pem, load_revocation_store, revoke_certificate, verify_crl_pem,
};
use aep_agentmesh::spiffe_workload;
use aep_agentmesh::tls::{
    ca_path_len_constraint, certificate_validity, ensure_mesh_ca, issue_client_identity,
    load_ca_bundle, now_unix, presented_certificate, rotate_mesh_ca, verify_client_cert_pem,
    CLIENT_IDENTITY_LIFETIME_SECS,
};
use aep_agentmesh::Validity;
use clap::{Parser, Subcommand};
use rustls::pki_types::pem::PemObject;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "aep-agentmesh",
    version,
    about = "AEP 2.9 AgentMesh pure-Rust CLI for CA, mTLS, CRL, did:aep and SPIFFE"
)]
struct Cli {
    /// Data directory storing `agentmesh/` state (defaults to AEP_DATA or ./aep-data).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage the local Mesh CA and dual-root ca-bundle.pem.
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },
    /// Issue a client-only X.509 mTLS identity (refuses aep-dock-server).
    Issue {
        #[arg(long)]
        agent_id: String,
        #[arg(long, default_value_t = CLIENT_IDENTITY_LIFETIME_SECS)]
        ttl_secs: u64,
        /// Optional output directory for `<agent_id>.cert.pem` and `<agent_id>.key.pem`.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Print private key PEM in JSON output (disabled by default for secret hygiene).
        #[arg(long, default_value_t = false)]
        include_key_stdout: bool,
    },
    /// Revoke an issued certificate by serial hex and/or DER SHA-256 fingerprint.
    Revoke {
        #[arg(long, default_value = "")]
        serial: String,
        #[arg(long, default_value = "")]
        fingerprint: String,
        #[arg(long, default_value = "")]
        agent_id: String,
        #[arg(long, default_value = "key_compromise")]
        reason: String,
    },
    /// Export or verify a signed X.509 CRL.
    Crl {
        #[command(subcommand)]
        action: CrlAction,
    },
    /// Create, verify, rotate or deactivate signed W3C did:aep documents.
    Did {
        #[command(subcommand)]
        action: DidAction,
    },
    /// Verify a client certificate against a CA bundle, optional CRL and expected SPIFFE URI.
    VerifyCert {
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        ca_bundle: PathBuf,
        #[arg(long)]
        crl: Option<PathBuf>,
        #[arg(long)]
        expect_spiffe: Option<String>,
    },
    /// Probe the SPIFFE Workload API UDS endpoint (`SPIFFE_ENDPOINT_SOCKET`).
    Spiffe {
        #[command(subcommand)]
        action: SpiffeAction,
    },
}

#[derive(Subcommand)]
enum CaAction {
    Init,
    Status,
    Rotate,
    Bundle,
}

#[derive(Subcommand)]
enum CrlAction {
    Export,
    Verify {
        #[arg(long)]
        ca_bundle: PathBuf,
        #[arg(long)]
        crl: PathBuf,
    },
}

#[derive(Subcommand)]
enum DidAction {
    Create {
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        capability: Vec<String>,
        #[arg(long)]
        mtls_fingerprint: Option<String>,
    },
    Verify {
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        pinned_pubkey_hex: String,
    },
    Rotate {
        #[arg(long)]
        agent_id: String,
    },
    Deactivate {
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        key_file: PathBuf,
    },
}

#[derive(Subcommand)]
enum SpiffeAction {
    Probe {
        #[arg(long)]
        socket: Option<String>,
    },
}

fn write_mode_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn run(cli: Cli) -> Result<String, String> {
    let now = now_unix();
    let data_dir = cli.data_dir.unwrap_or_else(|| {
        std::env::var("AEP_DATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./aep-data"))
    });
    match cli.cmd {
        Command::Ca { action } => match action {
            CaAction::Init => {
                let (ca_pem, _) = ensure_mesh_ca(&data_dir, now).map_err(|e| e.to_string())?;
                let validity = certificate_validity(&ca_pem).map_err(|e| e.to_string())?;
                let path_len = ca_path_len_constraint(&ca_pem).map_err(|e| e.to_string())?;
                let out = serde_json::json!({
                    "ok": true,
                    "path_len_constraint": path_len,
                    "not_before_unix": validity.not_before_unix,
                    "not_after_unix": validity.not_after_unix,
                });
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
            }
            CaAction::Status => {
                let (ca_pem, _) = ensure_mesh_ca(&data_dir, now).map_err(|e| e.to_string())?;
                let bundle = load_ca_bundle(&data_dir, now).map_err(|e| e.to_string())?;
                let validity = certificate_validity(&ca_pem).map_err(|e| e.to_string())?;
                let revocations = load_revocation_store(&data_dir).map_err(|e| e.to_string())?;
                let out = serde_json::json!({
                    "ok": true,
                    "active_ca_valid": validity.contains(now),
                    "not_before_unix": validity.not_before_unix,
                    "not_after_unix": validity.not_after_unix,
                    "bundle_root_count": aep_agentmesh::tls::split_pem_certs(&bundle).len(),
                    "revoked_count": revocations.entries.len(),
                    "spiffe_enforced": aep_agentmesh::spiffe_cryptographically_enforced(),
                });
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
            }
            CaAction::Rotate => {
                let (ca_pem, _, bundle_pem) =
                    rotate_mesh_ca(&data_dir, now).map_err(|e| e.to_string())?;
                let validity = certificate_validity(&ca_pem).map_err(|e| e.to_string())?;
                let out = serde_json::json!({
                    "ok": true,
                    "rotated": true,
                    "not_before_unix": validity.not_before_unix,
                    "not_after_unix": validity.not_after_unix,
                    "bundle_root_count": aep_agentmesh::tls::split_pem_certs(&bundle_pem).len(),
                });
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
            }
            CaAction::Bundle => load_ca_bundle(&data_dir, now).map_err(|e| e.to_string()),
        },
        Command::Issue {
            agent_id,
            ttl_secs,
            out_dir,
            include_key_stdout,
        } => {
            let (ca_pem, ca_key) = ensure_mesh_ca(&data_dir, now).map_err(|e| e.to_string())?;
            let id = issue_client_identity(
                &ca_pem,
                &ca_key,
                &agent_id,
                Validity::starting(now, ttl_secs),
            )
            .map_err(|e| e.to_string())?;
            let target_dir = out_dir.unwrap_or_else(|| data_dir.join("agentmesh").join("clients"));
            let cert_path = target_dir.join(format!("{agent_id}.cert.pem"));
            let key_path = target_dir.join(format!("{agent_id}.key.pem"));
            write_mode_0600(&cert_path, id.cert_pem.as_bytes())?;
            write_mode_0600(&key_path, id.key_pem.as_bytes())?;
            let der = rustls::pki_types::CertificateDer::pem_slice_iter(id.cert_pem.as_bytes())
                .next()
                .ok_or_else(|| String::from("issued cert missing PEM block"))?
                .map_err(|e| e.to_string())?;
            let presented = presented_certificate(der.as_ref()).map_err(|e| e.to_string())?;
            let mut out = serde_json::json!({
                "ok": true,
                "agent_id": agent_id,
                "cert_path": cert_path.display().to_string(),
                "key_path": key_path.display().to_string(),
                "cert_fingerprint": id.cert_fingerprint,
                "serial_hex": presented.serial_hex,
                "spiffe_uri": presented.spiffe_uri,
                "not_before_unix": id.validity.not_before_unix,
                "not_after_unix": id.validity.not_after_unix,
            });
            if include_key_stdout {
                if let Some(map) = out.as_object_mut() {
                    map.insert(
                        "key_pem".into(),
                        serde_json::Value::String(id.key_pem.clone()),
                    );
                }
            }
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
        }
        Command::Revoke {
            serial,
            fingerprint,
            agent_id,
            reason,
        } => {
            let store =
                revoke_certificate(&data_dir, &serial, &fingerprint, &agent_id, &reason, now)
                    .map_err(|e| e.to_string())?;
            let out = serde_json::json!({
                "ok": true,
                "crl_number": store.crl_number,
                "revoked_count": store.entries.len(),
            });
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
        }
        Command::Crl { action } => match action {
            CrlAction::Export => export_crl_pem(&data_dir, now).map_err(|e| e.to_string()),
            CrlAction::Verify { ca_bundle, crl } => {
                let ca_pem = fs::read_to_string(&ca_bundle).map_err(|e| e.to_string())?;
                let crl_pem = fs::read_to_string(&crl).map_err(|e| e.to_string())?;
                let serials = verify_crl_pem(&ca_pem, &crl_pem).map_err(|e| e.to_string())?;
                let out = serde_json::json!({
                    "ok": true,
                    "revoked_serials": serials,
                });
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
            }
        },
        Command::Did { action } => {
            let reg = DidRegistry::in_data_dir(&data_dir);
            match action {
                DidAction::Create {
                    agent_id,
                    capability,
                    mtls_fingerprint,
                } => {
                    let (sk, pk) = generate_ed25519_keypair().map_err(|e| e.to_string())?;
                    let mut doc = build_did_document(
                        &agent_id,
                        &pk,
                        "Ed25519VerificationKey2020",
                        capability,
                        vec![],
                        mtls_fingerprint,
                        now,
                    );
                    sign_did_ed25519(&mut doc, &sk, None, now).map_err(|e| e.to_string())?;
                    let doc_path = reg.save(&doc).map_err(|e| e.to_string())?;
                    let key_path = data_dir
                        .join("agentmesh")
                        .join("dids")
                        .join(format!("{agent_id}.ed25519.pkcs8.der"));
                    write_mode_0600(&key_path, &sk)?;
                    let out = serde_json::json!({
                        "ok": true,
                        "did": doc.id,
                        "public_key_hex": doc.verification_key_hex,
                        "did_path": doc_path.display().to_string(),
                        "key_path": key_path.display().to_string(),
                    });
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
                }
                DidAction::Verify {
                    agent_id,
                    pinned_pubkey_hex,
                } => {
                    let pk = hex::decode(pinned_pubkey_hex.trim()).map_err(|e| e.to_string())?;
                    let mut anchors = DidTrustAnchors::new();
                    anchors.pin_key(&agent_id, pk);
                    let doc = reg
                        .resolve_verified(&agent_id, &anchors, now)
                        .map_err(|e| e.to_string())?;
                    let out = serde_json::json!({
                        "ok": true,
                        "did": doc.id,
                        "revoked": doc.revoked,
                        "verification_methods": doc.verification_method.len(),
                    });
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
                }
                DidAction::Rotate { agent_id } => {
                    let mut doc = reg.load(&agent_id).map_err(|e| e.to_string())?;
                    let (sk, _) = generate_ed25519_keypair().map_err(|e| e.to_string())?;
                    rotate_did_key_ed25519(&mut doc, &sk, None, now).map_err(|e| e.to_string())?;
                    reg.save(&doc).map_err(|e| e.to_string())?;
                    let key_path = data_dir
                        .join("agentmesh")
                        .join("dids")
                        .join(format!("{agent_id}.ed25519.pkcs8.der"));
                    write_mode_0600(&key_path, &sk)?;
                    let out = serde_json::json!({
                        "ok": true,
                        "did": doc.id,
                        "public_key_hex": doc.verification_key_hex,
                        "verification_methods": doc.verification_method.len(),
                    });
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
                }
                DidAction::Deactivate { agent_id, key_file } => {
                    let mut doc = reg.load(&agent_id).map_err(|e| e.to_string())?;
                    let sk = fs::read(&key_file).map_err(|e| e.to_string())?;
                    deactivate_did_ed25519(&mut doc, &sk, None, now).map_err(|e| e.to_string())?;
                    reg.save(&doc).map_err(|e| e.to_string())?;
                    let out = serde_json::json!({
                        "ok": true,
                        "did": doc.id,
                        "revoked": doc.revoked,
                    });
                    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
                }
            }
        }
        Command::VerifyCert {
            cert,
            ca_bundle,
            crl,
            expect_spiffe,
        } => {
            let cert_pem = fs::read_to_string(&cert).map_err(|e| e.to_string())?;
            let ca_pem = fs::read_to_string(&ca_bundle).map_err(|e| e.to_string())?;
            let mut store = aep_agentmesh::revocation::RevocationStore::default();
            if let Some(crl_path) = crl {
                let crl_pem = fs::read_to_string(&crl_path).map_err(|e| e.to_string())?;
                let serials = verify_crl_pem(&ca_pem, &crl_pem).map_err(|e| e.to_string())?;
                for s in serials {
                    store.add_entry(aep_agentmesh::revocation::RevocationEntry {
                        serial_hex: s,
                        cert_fingerprint: String::new(),
                        agent_id: String::new(),
                        revoked_at_unix: now,
                        reason: "crl".into(),
                    });
                }
            }
            let presented = verify_client_cert_pem(
                &ca_pem,
                &cert_pem,
                Some(&store),
                expect_spiffe.as_deref(),
                now,
            )
            .map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&presented).map_err(|e| e.to_string())
        }
        Command::Spiffe { action } => match action {
            SpiffeAction::Probe { socket } => {
                let raw = socket
                    .or_else(|| std::env::var("SPIFFE_ENDPOINT_SOCKET").ok())
                    .ok_or_else(|| {
                        String::from("SPIFFE_ENDPOINT_SOCKET unset and --socket not provided")
                    })?;
                let path = spiffe_workload::parse_spiffe_endpoint_socket(&raw)
                    .map_err(|e| e.to_string())?;
                let resp = spiffe_workload::fetch_x509_svid_from_socket(&path, now)
                    .map_err(|e| e.to_string())?;
                let out = serde_json::json!({
                    "ok": true,
                    "svid_count": resp.svids.len(),
                    "primary_spiffe_id": resp.svids.first().map(|s| s.spiffe_id.clone()),
                    "cert_fingerprint": resp.svids.first().map(|s| s.cert_fingerprint.clone()),
                });
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
            }
        },
    }
}

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    match run(cli) {
        Ok(text) => println!("{text}"),
        Err(err) => {
            eprintln!("aep-agentmesh error: {err}");
            std::process::exit(1);
        }
    }
}
