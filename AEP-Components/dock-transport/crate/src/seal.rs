//! In-process ML-KEM-768 + ML-DSA-65 + AES-256-GCM frame sealing for native dock
//! clients (AEP29-UCB-006), eliminating per-frame `aep-lattice-log` subprocess forks.

use aep_lattice_channel::{build_frame_for_dock, frame_digest, DockingPort, LatticeChannelFrame};
use aep_lattice_crypto::{KemKeypair, SignKeypair};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const DOCK_KEM_FILE: &str = "dock-kem.json";
const AGENT_SIGN_KEYS_FILE: &str = "agent-sign-keys.json";
const DOCK_SEAL_KEY_FILE: &str = "dock-seal.key";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEventInput {
    pub agent_id: String,
    pub channel_id: String,
    pub contract_id: String,
    pub event_type: String,
    pub action_path: String,
    pub session_id: String,
    pub docking_port: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedDockFrame {
    pub frame: LatticeChannelFrame,
    pub digest: String,
    pub signer_public_hex: String,
}

#[derive(Debug, Deserialize)]
struct KemKeyFile {
    public_hex: String,
    secret_hex: String,
}

#[derive(Debug, Deserialize)]
struct SignKeyFile {
    public_hex: String,
    secret_hex: String,
}

#[derive(Debug, Default, Deserialize)]
struct AgentSignKeysFile {
    keys: HashMap<String, SignKeyFile>,
}

#[derive(Debug, Deserialize)]
struct SealedEnvelope {
    v: u32,
    alg: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

/// Parse a docking port wire name into a strongly typed [`DockingPort`].
pub fn parse_docking_port(raw: &str) -> Result<DockingPort, String> {
    match raw.trim() {
        "inference_engine" => Ok(DockingPort::InferenceEngine),
        "validation_engine" => Ok(DockingPort::ValidationEngine),
        "future_features" => Ok(DockingPort::FutureFeatures),
        "regulation_module" => Ok(DockingPort::RegulationModule),
        other => Err(format!("invalid docking_port: {other}")),
    }
}

/// Reject relative `AEP_LATTICE_LOG_BIN` override paths so callers cannot resolve
/// an untrusted binary through `PATH` or working-directory traversal (AEP29-UCB-006).
pub fn validate_lattice_log_bin_path(path: &Path) -> Result<&Path, String> {
    if !path.is_absolute() {
        return Err(format!(
            "relative AEP_LATTICE_LOG_BIN path refused: {}",
            path.display()
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "parent traversal in AEP_LATTICE_LOG_BIN refused: {}",
            path.display()
        ));
    }
    Ok(path)
}

#[cfg(unix)]
fn secret_file_permissions_ok(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|meta| (meta.permissions().mode() & 0o077) == 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn secret_file_permissions_ok(_path: &Path) -> bool {
    true
}

fn load_seal_key(data_dir: &Path) -> Result<[u8; 32], String> {
    if let Ok(hex_key) = std::env::var("AEP_DOCK_SEAL_KEY") {
        let trimmed = hex_key.trim();
        if !trimmed.is_empty() {
            let bytes = hex::decode(trimmed)
                .map_err(|e| format!("AEP_DOCK_SEAL_KEY decode failed: {e}"))?;
            if bytes.len() != 32 {
                return Err(format!(
                    "AEP_DOCK_SEAL_KEY must be 32 bytes, got {}",
                    bytes.len()
                ));
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
    }
    let path = data_dir.join(DOCK_SEAL_KEY_FILE);
    if !path.exists() {
        return Err(format!("dock seal key missing at {}", path.display()));
    }
    if !secret_file_permissions_ok(&path) {
        return Err(format!(
            "dock seal key has group/world permissions at {}",
            path.display()
        ));
    }
    let raw = fs::read(&path).map_err(|e| format!("dock seal key read failed: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("dock seal key must be 32 bytes, got {}", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn open_sealed_or_plaintext(data_dir: &Path, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Ok(env) = serde_json::from_str::<SealedEnvelope>(trimmed) {
        if env.v != 2 || env.alg != "aes-256-gcm" {
            return Err(format!(
                "unsupported sealed key envelope v={} alg={}",
                env.v, env.alg
            ));
        }
        let key = load_seal_key(data_dir)?;
        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|e| format!("seal cipher init failed: {e}"))?;
        let nonce_bytes =
            hex::decode(&env.nonce_hex).map_err(|e| format!("seal nonce decode failed: {e}"))?;
        if nonce_bytes.len() != 12 {
            return Err(String::from("seal envelope nonce length invalid"));
        }
        let ct = hex::decode(&env.ciphertext_hex)
            .map_err(|e| format!("seal ciphertext decode failed: {e}"))?;
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ct.as_ref())
            .map_err(|_| String::from("sealed key envelope decrypt failed"))?;
        return String::from_utf8(pt).map_err(|e| format!("sealed key UTF-8 decode failed: {e}"));
    }
    Ok(trimmed.to_string())
}

fn load_dock_kem(data_dir: &Path) -> Result<KemKeypair, String> {
    let path = data_dir.join(DOCK_KEM_FILE);
    if !path.is_file() {
        return Err(format!("dock KEM file missing at {}", path.display()));
    }
    if !secret_file_permissions_ok(&path) {
        return Err(format!(
            "dock KEM file has group/world permissions at {}",
            path.display()
        ));
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("dock KEM read failed: {e}"))?;
    let plain = open_sealed_or_plaintext(data_dir, &raw)?;
    let parsed: KemKeyFile =
        serde_json::from_str(&plain).map_err(|e| format!("dock KEM JSON invalid: {e}"))?;
    let public =
        hex::decode(&parsed.public_hex).map_err(|e| format!("dock KEM public hex invalid: {e}"))?;
    let secret =
        hex::decode(&parsed.secret_hex).map_err(|e| format!("dock KEM secret hex invalid: {e}"))?;
    if public.is_empty() || secret.is_empty() {
        return Err(String::from("dock KEM key bytes empty"));
    }
    Ok(KemKeypair { public, secret })
}

fn load_agent_sign_key(data_dir: &Path, agent_id: &str) -> Result<SignKeypair, String> {
    let path = data_dir.join(AGENT_SIGN_KEYS_FILE);
    if !path.is_file() {
        return Err(format!("agent sign keys missing at {}", path.display()));
    }
    if !secret_file_permissions_ok(&path) {
        return Err(format!(
            "agent sign keys file has group/world permissions at {}",
            path.display()
        ));
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("agent sign keys read failed: {e}"))?;
    let plain = open_sealed_or_plaintext(data_dir, &raw)?;
    let parsed: AgentSignKeysFile =
        serde_json::from_str(&plain).map_err(|e| format!("agent sign keys JSON invalid: {e}"))?;
    let entry = parsed
        .keys
        .get(agent_id)
        .ok_or_else(|| format!("no signing key provisioned for agent {agent_id}"))?;
    let public = hex::decode(&entry.public_hex)
        .map_err(|e| format!("agent sign public hex invalid: {e}"))?;
    let secret = hex::decode(&entry.secret_hex)
        .map_err(|e| format!("agent sign secret hex invalid: {e}"))?;
    if public.is_empty() || secret.is_empty() {
        return Err(format!("agent sign key empty for {agent_id}"));
    }
    Ok(SignKeypair { public, secret })
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Seal `event` directly in-process into a PQ-authenticated `LatticeChannelFrame`
/// using the Base Node dock KEM and the provisioned ML-DSA-65 signing key of
/// `event.agent_id` in `data_dir` (zero `aep-lattice-log` subprocess forks).
pub fn seal_event_in_process(
    data_dir: &Path,
    event: &SealedEventInput,
) -> Result<SealedDockFrame, String> {
    let port = parse_docking_port(&event.docking_port)?;
    let dock_kem = load_dock_kem(data_dir)?;
    let sign = load_agent_sign_key(data_dir, &event.agent_id)?;
    let action_path = if !event.action_path.is_empty() {
        event.action_path.clone()
    } else {
        event
            .payload
            .get("action_path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let scene_id = event
        .payload
        .get("target_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let seq = event
        .payload
        .get("_sequenceNumber")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let ts_ms = now_unix_ms();
    let plaintext = serde_json::json!({
        "type": event.event_type,
        "event_type": event.event_type,
        "action_path": action_path,
        "agent_id": event.agent_id,
        "payload": event.payload,
        "timestamp": ts_ms,
        "target_id": scene_id,
        "_sequenceNumber": seq,
    });
    let plain_bytes =
        serde_json::to_vec(&plaintext).map_err(|e| format!("plaintext encode failed: {e}"))?;
    let session = if event.session_id.trim().is_empty() {
        "dynaep-local"
    } else {
        event.session_id.as_str()
    };
    let frame = build_frame_for_dock(
        &event.channel_id,
        &event.agent_id,
        session,
        port,
        &event.contract_id,
        &plain_bytes,
        &dock_kem.public,
        &sign,
        now_unix_secs(),
    )
    .map_err(|e| format!("in-process frame seal failed: {e}"))?;
    let digest = frame_digest(&frame).map_err(|e| format!("frame digest failed: {e}"))?;
    let signer_public_hex = hex::encode(&sign.public);
    Ok(SealedDockFrame {
        frame,
        digest,
        signer_public_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aep_lattice_channel::open_verified_capsule;
    use aep_lattice_crypto::{generate_kem_keypair, generate_sign_keypair};

    #[cfg(unix)]
    fn write_0600(path: &Path, content: &str) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        f.write_all(content.as_bytes()).unwrap();
    }

    #[cfg(not(unix))]
    fn write_0600(path: &Path, content: &str) {
        fs::write(path, content).unwrap();
    }

    #[test]
    fn in_process_seal_round_trips_through_lattice_channel_open() {
        let dir = tempfile::tempdir().unwrap();
        let kem = generate_kem_keypair();
        let sign = generate_sign_keypair();
        write_0600(
            &dir.path().join(DOCK_KEM_FILE),
            &serde_json::json!({
                "public_hex": hex::encode(&kem.public),
                "secret_hex": hex::encode(&kem.secret),
            })
            .to_string(),
        );
        write_0600(
            &dir.path().join(AGENT_SIGN_KEYS_FILE),
            &serde_json::json!({
                "keys": {
                    "agent-a": {
                        "public_hex": hex::encode(&sign.public),
                        "secret_hex": hex::encode(&sign.secret),
                    }
                }
            })
            .to_string(),
        );

        let ev = SealedEventInput {
            agent_id: "agent-a".into(),
            channel_id: "ch-1".into(),
            contract_id: "dynaep-action-lattice".into(),
            event_type: "UCB_INGEST".into(),
            action_path: "ucb:ingest".into(),
            session_id: "sess-1".into(),
            docking_port: "validation_engine".into(),
            payload: serde_json::json!({"target_id": "scene-1", "k": "v"}),
        };
        let sealed = seal_event_in_process(dir.path(), &ev).unwrap();
        assert_eq!(sealed.signer_public_hex, hex::encode(&sign.public));
        assert!(!sealed.digest.is_empty());

        let opened = open_verified_capsule(&sealed.frame, &kem, &sign.public).unwrap();
        let plain: Value = serde_json::from_slice(&opened).unwrap();
        assert_eq!(plain["action_path"], "ucb:ingest");
        assert_eq!(plain["event_type"], "UCB_INGEST");
        assert_eq!(plain["target_id"], "scene-1");
    }

    #[test]
    fn relative_lattice_log_bin_paths_are_rejected() {
        assert!(validate_lattice_log_bin_path(Path::new("aep-lattice-log")).is_err());
        assert!(validate_lattice_log_bin_path(Path::new("./aep-lattice-log")).is_err());
        assert!(validate_lattice_log_bin_path(Path::new("/usr/bin/../tmp/evil")).is_err());
        assert!(validate_lattice_log_bin_path(Path::new("/usr/local/bin/aep-lattice-log")).is_ok());
    }
}
