//! Tamper-evident canonical-JSON hash chain, Ed25519 signatures and atomic snapshots.
//!
//! Every `SolidifyRecord` is hashed over recursive key-sorted canonical JSON with
//! `record_hash` omitted and `prev_hash` bound. Writes acquire an exclusive lockfile
//! beside `intent-provenance.jsonl` and flush via `sync_all`. Optional Ed25519
//! signatures bind each record to a pinned agent public key (DENY on miss when
//! verification requires anchors).

use crate::error::IntentLedgerError;
use crate::fca::{FormalContext, DEFAULT_FCA_WINDOW};
use crate::path_metric::path_to_component;
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Validate an intent or session identifier against strict safe charset without traversal.
pub fn assert_safe_id<'a>(id: &'a str, label: &'static str) -> Result<&'a str, IntentLedgerError> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(IntentLedgerError::InvalidIdentifier {
            label,
            value: id.to_string(),
        });
    }
    Ok(id)
}

/// Recursively sort JSON object keys and normalize integral floats (JCS canonical number form)
/// for byte-identical Rust and TypeScript hashing.
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        Value::Object(map) => {
            let mut sorted: BTreeMap<&String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json(v));
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f.is_finite()
                    && f.fract() == 0.0
                    && f >= -(1i64 << 53) as f64
                    && f <= (1i64 << 53) as f64
                {
                    return Value::Number(serde_json::Number::from(f as i64));
                }
            }
            Value::Number(n.clone())
        }
        other => other.clone(),
    }
}

/// Deterministic canonical JSON string.
pub fn canonical_json_string(value: &Value) -> Result<String, IntentLedgerError> {
    let canon = canonicalize_json(value);
    Ok(serde_json::to_string(&canon)?)
}

/// Canonical SHA-256 hash of a solidify record with `record_hash` removed and `prev_hash` bound.
pub fn hash_record_canonical(record: &Value, prev_hash: &str) -> Result<String, IntentLedgerError> {
    let mut obj = record.as_object().cloned().unwrap_or_default();
    obj.remove("record_hash");
    obj.insert("prev_hash".into(), Value::String(prev_hash.to_string()));
    let body = canonical_json_string(&Value::Object(obj))?;
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

/// Generate a fresh Ed25519 keypair returning `(pkcs8_der, raw_32_byte_public_key)`.
pub fn generate_ed25519_keypair() -> Result<(Vec<u8>, Vec<u8>), IntentLedgerError> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| IntentLedgerError::SignatureInvalid("Ed25519 keygen failed".into()))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| IntentLedgerError::SignatureInvalid("Ed25519 parse failed".into()))?;
    Ok((pkcs8.as_ref().to_vec(), kp.public_key().as_ref().to_vec()))
}

/// Sign the canonical signing payload of a record (excluding `record_hash` and `signature`).
pub fn sign_record_ed25519(record: &Value, pkcs8_der: &[u8]) -> Result<String, IntentLedgerError> {
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8_der)
        .map_err(|_| IntentLedgerError::SignatureInvalid("invalid Ed25519 PKCS#8 key".into()))?;
    let mut obj = record.as_object().cloned().unwrap_or_default();
    obj.remove("record_hash");
    obj.remove("signature");
    let body = canonical_json_string(&Value::Object(obj))?;
    let sig = kp.sign(body.as_bytes());
    Ok(base64::engine::general_purpose::STANDARD.encode(sig.as_ref()))
}

/// Verify an Ed25519 signature over a record against a pinned raw 32-byte public key.
pub fn verify_record_ed25519(
    record: &Value,
    signature_b64: &str,
    public_key_bytes: &[u8],
) -> Result<(), IntentLedgerError> {
    let sig = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .map_err(|e| IntentLedgerError::SignatureInvalid(format!("invalid base64: {e}")))?;
    let mut obj = record.as_object().cloned().unwrap_or_default();
    obj.remove("record_hash");
    obj.remove("signature");
    let body = canonical_json_string(&Value::Object(obj))?;
    let pubkey = UnparsedPublicKey::new(&ED25519, public_key_bytes);
    pubkey
        .verify(body.as_bytes(), &sig)
        .map_err(|_| IntentLedgerError::SignatureInvalid("Ed25519 verification failed".into()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentDeclaration {
    pub intent_id: String,
    pub statement: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub declared_paths: Vec<String>,
    #[serde(default)]
    pub declared_components: Vec<String>,
    pub created_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusImpact {
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusReport {
    pub within_envelope: bool,
    pub impact: BlastRadiusImpact,
    #[serde(default)]
    pub dilated_envelope: Vec<String>,
    #[serde(default)]
    pub breached: Vec<String>,
    #[serde(default)]
    pub morphological_distance: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSincePropose {
    pub propose_commit: String,
    pub same_commit: bool,
    #[serde(default)]
    pub commits_since_propose: Vec<String>,
    #[serde(default)]
    pub files_changed_since_propose: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRefs {
    pub commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default)]
    pub dirty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_propose: Option<GitSincePropose>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLedgerRef {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_dir: Option<String>,
    pub last_seq: u64,
    pub last_hash: String,
    pub entry_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVerification {
    pub valid: bool,
    pub length: usize,
    pub broken_at: Option<usize>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentSnapshotSummary {
    pub intent_id: String,
    pub statement: Option<String>,
    pub components: Vec<String>,
}

/// File-backed append-only canonical Intent Ledger store.
#[derive(Debug, Clone)]
pub struct IntentLedgerStore {
    data_dir: PathBuf,
}

impl IntentLedgerStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn ledger_path(&self) -> PathBuf {
        self.data_dir.join("intent-provenance.jsonl")
    }

    pub fn intent_dir(&self, intent_id: &str) -> Result<PathBuf, IntentLedgerError> {
        let safe = assert_safe_id(intent_id, "intent_id")?;
        Ok(self.data_dir.join("intents").join(safe))
    }

    /// Crash-safe atomic JSON write (`temp -> sync_all -> rename`).
    fn atomic_write_json(&self, target: &Path, value: &Value) -> Result<(), IntentLedgerError> {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let pid = std::process::id();
        let nanos = now_nanos();
        let tmp_name = format!(
            ".{}.{}.{}.tmp",
            target
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("record"),
            pid,
            nanos
        );
        let tmp_path = target.with_file_name(tmp_name);
        let payload = serde_json::to_vec_pretty(value)?;
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&payload)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, target)?;
        Ok(())
    }

    /// Save intent declaration, blast radius and optional propose git refs atomically.
    pub fn save_snapshot(
        &self,
        intent_id: &str,
        declaration: Option<&IntentDeclaration>,
        blast_radius: Option<&BlastRadiusReport>,
        git_refs_propose: Option<&GitRefs>,
    ) -> Result<PathBuf, IntentLedgerError> {
        let dir = self.intent_dir(intent_id)?;
        fs::create_dir_all(&dir)?;
        if let Some(decl) = declaration {
            self.atomic_write_json(
                &dir.join("intent-declaration.json"),
                &serde_json::to_value(decl)?,
            )?;
        }
        if let Some(br) = blast_radius {
            self.atomic_write_json(&dir.join("blast-radius.json"), &serde_json::to_value(br)?)?;
        }
        if let Some(gr) = git_refs_propose {
            self.atomic_write_json(
                &dir.join("git-refs-propose.json"),
                &serde_json::to_value(gr)?,
            )?;
        }
        Ok(dir)
    }

    /// Load a previously saved `IntentDeclaration`.
    pub fn load_declaration(
        &self,
        intent_id: &str,
    ) -> Result<Option<IntentDeclaration>, IntentLedgerError> {
        let path = self.intent_dir(intent_id)?.join("intent-declaration.json");
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        Ok(Some(serde_json::from_str(&raw)?))
    }

    /// Load propose-time git refs if recorded.
    pub fn load_git_refs_propose(
        &self,
        intent_id: &str,
    ) -> Result<Option<GitRefs>, IntentLedgerError> {
        let path = self.intent_dir(intent_id)?.join("git-refs-propose.json");
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        Ok(Some(serde_json::from_str(&raw)?))
    }

    /// Read all solidify records currently in `intent-provenance.jsonl`.
    pub fn read_chain(&self) -> Result<Vec<Value>, IntentLedgerError> {
        let path = self.ledger_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&path)?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            out.push(serde_json::from_str::<Value>(trimmed)?);
        }
        Ok(out)
    }

    fn read_tail_record_hash(&self) -> Result<String, IntentLedgerError> {
        use std::io::{Read, Seek, SeekFrom};
        let path = self.ledger_path();
        let mut f = match OpenOptions::new().read(true).open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
            Err(e) => return Err(IntentLedgerError::from(e)),
        };
        let len = f.metadata()?.len();
        if len == 0 {
            return Ok(String::new());
        }
        let mut window: u64 = 8192;
        loop {
            let start = len.saturating_sub(window);
            f.seek(SeekFrom::Start(start))?;
            let mut buf = Vec::with_capacity((len - start) as usize);
            f.read_to_end(&mut buf)?;
            let trimmed_end = buf
                .iter()
                .rposition(|b| !b.is_ascii_whitespace())
                .map_or(0, |i| i + 1);
            if trimmed_end == 0 {
                if start == 0 {
                    return Ok(String::new());
                }
            } else if let Some(nl) = buf[..trimmed_end].iter().rposition(|&b| b == b'\n') {
                let slice = &buf[nl + 1..trimmed_end];
                let val = serde_json::from_slice::<Value>(slice)?;
                return Ok(val
                    .get("record_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string());
            } else if start == 0 {
                let val = serde_json::from_slice::<Value>(&buf[..trimmed_end])?;
                return Ok(val
                    .get("record_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string());
            }
            window = window.saturating_mul(4);
        }
    }

    /// Append one canonical hash-chained (and optionally Ed25519-signed) solidify record
    /// under an exclusive lockfile with `sync_all`.
    pub fn append_solidify(
        &self,
        mut record: Map<String, Value>,
        signer_pkcs8: Option<&[u8]>,
    ) -> Result<Value, IntentLedgerError> {
        let snapshot_dir = match record.get("intent_id").and_then(|v| v.as_str()) {
            Some(id) => Some(self.intent_dir(id)?),
            None => None,
        };
        fs::create_dir_all(&self.data_dir)?;

        let lock_path = self.data_dir.join(".intent-provenance.lock");
        let _lock = LockGuard::acquire(&lock_path)?;

        let prev_hash = self.read_tail_record_hash()?;

        record
            .entry("solidify_version".to_string())
            .or_insert_with(|| Value::String("1".into()));
        record.insert("prev_hash".to_string(), Value::String(prev_hash.clone()));
        record.insert(
            "recorded_at_unix".to_string(),
            Value::Number(now_unix().into()),
        );
        record.remove("record_hash");

        if let Some(pkcs8) = signer_pkcs8 {
            let sig = sign_record_ed25519(&Value::Object(record.clone()), pkcs8)?;
            record.insert("signature".to_string(), Value::String(sig));
        }

        let record_hash = hash_record_canonical(&Value::Object(record.clone()), &prev_hash)?;
        record.insert("record_hash".to_string(), Value::String(record_hash));
        let final_val = canonicalize_json(&Value::Object(record));
        let line = serde_json::to_string(&final_val)?;

        {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.ledger_path())?;
            writeln!(f, "{line}")?;
            f.sync_all()?;
        }

        if let Some(dir) = snapshot_dir {
            self.atomic_write_json(&dir.join("solidify-latest.json"), &final_val)?;
        }

        Ok(final_val)
    }

    /// Verify the full canonical hash chain and optional pinned agent Ed25519 signatures.
    /// When `pinned_pubkeys` is `Some`, every signed record (or every record if
    /// `require_signatures` is true) must verify under its agent's pinned key (DENY on miss).
    pub fn verify_chain(
        &self,
        pinned_pubkeys: Option<&BTreeMap<String, Vec<u8>>>,
        require_signatures: bool,
    ) -> Result<ChainVerification, IntentLedgerError> {
        let chain = self.read_chain()?;
        let mut expected_prev = String::new();
        for (idx, entry) in chain.iter().enumerate() {
            let entry_prev = entry
                .get("prev_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if entry_prev != expected_prev {
                return Ok(ChainVerification {
                    valid: false,
                    length: chain.len(),
                    broken_at: Some(idx),
                    reason: Some("prev_hash mismatch".into()),
                });
            }
            let expected_hash = hash_record_canonical(entry, entry_prev)?;
            let got_hash = entry
                .get("record_hash")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if got_hash != expected_hash {
                return Ok(ChainVerification {
                    valid: false,
                    length: chain.len(),
                    broken_at: Some(idx),
                    reason: Some("record_hash mismatch".into()),
                });
            }
            if let Some(anchors) = pinned_pubkeys {
                let sig_opt = entry.get("signature").and_then(|v| v.as_str());
                if require_signatures && sig_opt.is_none() {
                    return Ok(ChainVerification {
                        valid: false,
                        length: chain.len(),
                        broken_at: Some(idx),
                        reason: Some("missing required Ed25519 signature".into()),
                    });
                }
                if let Some(sig) = sig_opt {
                    let agent_id = entry.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
                    let Some(pk) = anchors.get(agent_id) else {
                        return Ok(ChainVerification {
                            valid: false,
                            length: chain.len(),
                            broken_at: Some(idx),
                            reason: Some(format!("unpinned signer agent_id '{agent_id}'")),
                        });
                    };
                    if let Err(e) = verify_record_ed25519(entry, sig, pk) {
                        return Ok(ChainVerification {
                            valid: false,
                            length: chain.len(),
                            broken_at: Some(idx),
                            reason: Some(e.to_string()),
                        });
                    }
                }
            }
            expected_prev = got_hash.to_string();
        }
        Ok(ChainVerification {
            valid: true,
            length: chain.len(),
            broken_at: None,
            reason: None,
        })
    }

    /// List recorded intent snapshots in deterministic order.
    pub fn list_snapshots(
        &self,
        limit: usize,
    ) -> Result<Vec<IntentSnapshotSummary>, IntentLedgerError> {
        let root = self.data_dir.join("intents");
        if !root.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let intent_id = entry.file_name().to_string_lossy().to_string();
            let dir = entry.path();
            let statement = fs::read_to_string(dir.join("intent-declaration.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| {
                    v.get("statement")
                        .and_then(|x| x.as_str())
                        .map(String::from)
                });
            let components = fs::read_to_string(dir.join("blast-radius.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| {
                    v.get("impact")
                        .and_then(|i| i.get("components"))
                        .and_then(|c| c.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(String::from))
                                .collect::<Vec<_>>()
                        })
                })
                .unwrap_or_default();
            out.push(IntentSnapshotSummary {
                intent_id,
                statement,
                components,
            });
        }
        out.sort_by(|a, b| a.intent_id.cmp(&b.intent_id));
        out.truncate(limit);
        Ok(out)
    }

    /// Build a bounded-window `FormalContext` over historical solidified intents in the chain.
    pub fn build_fca_context(&self, max_window: usize) -> Result<FormalContext, IntentLedgerError> {
        let chain = self.read_chain()?;
        let mut ctx = FormalContext::with_window(if max_window == 0 {
            DEFAULT_FCA_WINDOW
        } else {
            max_window
        });
        for (idx, entry) in chain.iter().enumerate() {
            let id = entry
                .get("intent_id")
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| format!("REC-{idx}"));
            let mut attrs = BTreeSet::new();
            if let Some(arr) = entry.get("touched_components").and_then(|v| v.as_array()) {
                for a in arr {
                    if let Some(s) = a.as_str() {
                        attrs.insert(s.to_string());
                    }
                }
            }
            if let Some(arr) = entry
                .get("git_refs")
                .and_then(|g| g.get("since_propose"))
                .and_then(|s| s.get("files_changed_since_propose"))
                .and_then(|f| f.as_array())
            {
                for f in arr {
                    if let Some(p) = f.as_str() {
                        attrs.insert(path_to_component(p));
                    }
                }
            }
            if !attrs.is_empty() {
                ctx.add_object(id, attrs);
            }
        }
        Ok(ctx)
    }

    /// Cross-verify an Evidence Ledger session file and build an `EvidenceLedgerRef`.
    pub fn build_evidence_ref(
        &self,
        ledger_dir: Option<&Path>,
        session_id: &str,
    ) -> Result<EvidenceLedgerRef, IntentLedgerError> {
        let safe = assert_safe_id(session_id, "session_id")?;
        let base_dir = ledger_dir
            .map(PathBuf::from)
            .unwrap_or_else(|| self.data_dir.join("ledgers"));
        let canonical_base = if base_dir.exists() {
            fs::canonicalize(&base_dir)?
        } else {
            base_dir.clone()
        };
        let target = base_dir.join(format!("{safe}.jsonl"));
        if !target.exists() {
            return Err(IntentLedgerError::PathContainmentDenied {
                path: target.display().to_string(),
                reason: "evidence session file not found".into(),
            });
        }
        let canonical_target = fs::canonicalize(&target)?;
        if !canonical_target.starts_with(&canonical_base) {
            return Err(IntentLedgerError::PathContainmentDenied {
                path: target.display().to_string(),
                reason: "evidence session file escapes ledger directory".into(),
            });
        }
        let raw = fs::read_to_string(&canonical_target)?;
        let entries: Vec<Value> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        let Some(last) = entries.last() else {
            return Err(IntentLedgerError::ChainIntegrityFailed {
                index: 0,
                reason: "evidence ledger session file is empty".into(),
            });
        };
        let last_seq = last.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
        let last_hash = last
            .get("hash")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok(EvidenceLedgerRef {
            session_id: safe.to_string(),
            ledger_dir: Some(canonical_base.display().to_string()),
            last_seq,
            last_hash,
            entry_count: entries.len() as u64,
        })
    }
}

/// Kernel-enforced advisory file lock; closing `_file` on drop releases the OS lock
/// without ever unlinking the lockfile path while another writer waits on the inode.
struct LockGuard {
    _file: fs::File,
}

impl LockGuard {
    fn acquire(lock_path: &Path) -> Result<Self, IntentLedgerError> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .mode(0o600);
        }
        let file = opts.open(lock_path)?;
        if !file.metadata()?.is_file() {
            return Err(IntentLedgerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "intent ledger lock path is not a regular file",
            )));
        }
        file.lock()?;
        Ok(Self { _file: file })
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_signed_chain_verifies_and_detects_tampering() {
        let dir = tempfile::tempdir().ok();
        let Some(dir) = dir else {
            panic!("tempdir");
        };
        let store = IntentLedgerStore::new(dir.path());
        let (sk, pk) = match generate_ed25519_keypair() {
            Ok(kp) => kp,
            Err(e) => panic!("keygen: {e}"),
        };
        let mut rec = Map::new();
        rec.insert("intent_id".into(), Value::String("INT-001".into()));
        rec.insert("agent_id".into(), Value::String("agent-a".into()));
        let appended = store.append_solidify(rec, Some(&sk));
        assert!(appended.is_ok());

        let mut anchors = BTreeMap::new();
        anchors.insert("agent-a".into(), pk);
        let ok = store.verify_chain(Some(&anchors), true);
        assert!(matches!(ok, Ok(v) if v.valid && v.length == 1));

        // Wrong anchor must DENY on miss.
        let (_, other_pk) = match generate_ed25519_keypair() {
            Ok(kp) => kp,
            Err(e) => panic!("keygen2: {e}"),
        };
        let mut bad_anchors = BTreeMap::new();
        bad_anchors.insert("agent-a".into(), other_pk);
        let denied = store.verify_chain(Some(&bad_anchors), true);
        assert!(matches!(denied, Ok(v) if !v.valid && v.broken_at == Some(0)));
    }

    #[cfg(unix)]
    #[test]
    fn aep_sec_060_lockguard_serializes_without_unlinking() {
        use std::os::unix::fs::MetadataExt;
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        use std::time::Duration;

        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let lock_path = dir.path().join(".intent-provenance.lock");
        let Ok(first) = LockGuard::acquire(&lock_path) else {
            panic!("first lock");
        };
        let Ok(ino_before) = fs::symlink_metadata(&lock_path).map(|m| m.ino()) else {
            panic!("lock stat");
        };
        let acquired = Arc::new(AtomicBool::new(false));
        let acquired_bg = Arc::clone(&acquired);
        let bg_path = lock_path.clone();
        let handle = std::thread::spawn(move || {
            let Ok(_second) = LockGuard::acquire(&bg_path) else {
                panic!("second lock");
            };
            acquired_bg.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(60));
        assert!(!acquired.load(Ordering::SeqCst));
        let Ok(ino_mid) = fs::symlink_metadata(&lock_path).map(|m| m.ino()) else {
            panic!("lock stat mid");
        };
        assert_eq!(ino_before, ino_mid);
        drop(first);
        assert!(handle.join().is_ok());
        assert!(acquired.load(Ordering::SeqCst));
        let Ok(ino_after) = fs::symlink_metadata(&lock_path).map(|m| m.ino()) else {
            panic!("lock stat after");
        };
        assert_eq!(ino_before, ino_after);
    }

    #[test]
    fn aep_perf_001_tail_record_hash_matches_chain() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let store = IntentLedgerStore::new(dir.path());
        assert!(matches!(store.read_tail_record_hash(), Ok(ref s) if s.is_empty()));
        let mut last_hash = String::new();
        for idx in 0..6 {
            let mut rec = Map::new();
            rec.insert("intent_id".into(), Value::String(format!("INT-{idx:03}")));
            rec.insert("agent_id".into(), Value::String("agent-perf".into()));
            rec.insert("statement".into(), Value::String("s".repeat(2500)));
            let Ok(appended) = store.append_solidify(rec, None) else {
                panic!("append_solidify failed");
            };
            last_hash = appended
                .get("record_hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            assert!(!last_hash.is_empty());
            let Ok(tail) = store.read_tail_record_hash() else {
                panic!("read_tail_record_hash failed");
            };
            assert_eq!(tail, last_hash, "tail hash mismatch at idx={idx}");
        }
        let Ok(verified) = store.verify_chain(None, false) else {
            panic!("verify_chain failed");
        };
        assert!(verified.valid && verified.length == 6);
        let Ok(chain) = store.read_chain() else {
            panic!("read_chain failed");
        };
        let chain_last = chain
            .last()
            .and_then(|v| v.get("record_hash"))
            .and_then(Value::as_str)
            .unwrap_or("");
        assert_eq!(chain_last, last_hash);
    }
}
