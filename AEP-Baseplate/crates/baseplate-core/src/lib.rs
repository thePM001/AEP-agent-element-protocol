//! NLA Baseplate core.
//!
//! The home folder holds everything of one computer:
//!
//! ```text
//! <home>/trusted/<key id>.pub        trusted publisher keys
//! <home>/apps/<name>/app.nlab        the bundle as added
//! <home>/apps/<name>/grants.toml     what the user granted
//! <home>/apps/<name>/folders/<f>/    the granted folders of the app
//! <home>/cache/<digest>.cwasm        ahead of time compiled components
//! <home>/logs/<name>.log             bounded rotated request/event log (plus .1..N)
//! ```
//!
//! Every start reads the bundle again and checks its signature, so a bundle that changed on
//! disk after it was added never runs.

pub mod aep;
pub mod bridge;
pub mod canvas;
pub mod catalog;
pub mod control;
mod http;
pub mod llm;
pub mod nodelet;
mod official_key;
pub mod pam;
pub mod runspaces;
pub mod shell_api;
pub mod vgraph;

mod runtime;
pub mod supervisor;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Mutex, OnceLock};

/// Default maximum size in bytes of each per-app audit log segment (10 MiB).
pub const DEFAULT_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Default number of rotated historical log segments kept per app (`.log.1` through `.log.5`).
pub const DEFAULT_LOG_MAX_ROTATED: usize = 5;
/// Default maximum bytes scanned backward from disk by [`Home::log_tail`] (2 MiB).
pub const DEFAULT_LOG_TAIL_MAX_BYTES: u64 = 2 * 1024 * 1024;

const LOG_MIN_MAX_BYTES: u64 = 64;
const LOG_LINE_MAX_BYTES: usize = 16 * 1024;
const LOG_TAIL_CHUNK_BYTES: usize = 16 * 1024;

/// Embedded official New Lisbon Agency ML-DSA-65 publisher public key (1,952 bytes).
/// Auto-seeded into `<home>/trusted/` on every Baseplate start so official New Lisbon Agency
/// `.nlab` bundles verify automatically without manual `.pub` key import (BASEPLATE-202).
pub use official_key::OFFICIAL_PUBLISHER_PUB;
/// Canonical 16-hex key ID of New Lisbon Agency's official ML-DSA-65 publisher key.
pub const OFFICIAL_PUBLISHER_KEY_ID: &str = "245e15386ed29f18";
/// Display publisher label for the built-in official New Lisbon Agency key.
pub const OFFICIAL_PUBLISHER_NAME: &str = "New Lisbon Agency (Official Built-In)";

/// Metadata for one trusted publisher key exposed to Settings and UI trust panels.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TrustedKeyDetail {
    pub key_id: String,
    pub publisher: String,
    pub builtin: bool,
}

/// Return true when `key_id` matches the embedded official New Lisbon Agency publisher key.
pub fn is_official_publisher_key_id(key_id: &str) -> bool {
    key_id.eq_ignore_ascii_case(OFFICIAL_PUBLISHER_KEY_ID)
}

/// Decode the embedded official New Lisbon Agency ML-DSA-65 public verification key.
pub fn official_publisher_key() -> TrustedKey {
    let key = TrustedKey::from_bytes(&OFFICIAL_PUBLISHER_PUB)
        .expect("embedded official New Lisbon Agency ML-DSA-65 public key must be valid");
    debug_assert_eq!(key.key_id(), OFFICIAL_PUBLISHER_KEY_ID);
    key
}

static LOG_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

use baseplate_bundle::{Access, Bundle, BundleError, Manifest, NodeletMetadata, TrustedKey};
use baseplate_caps::{AccessItem, Grants};

pub use http::{serve, serve_with_max_workers, ServeHandle};
pub use runtime::{
    AccessRequestHook, AppRuntime, AppStats, Header, Request, Response, StatsSnapshot,
};

/// Why an action of the core is refused.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error(transparent)]
    Bundle(#[from] BundleError),
    #[error("the app asks for access that was not granted: {}", list(.0))]
    AccessNotGranted(Vec<AccessItem>),
    #[error("an app named {0} is already added")]
    AlreadyAdded(String),
    #[error("no app named {0} is added")]
    NotAdded(String),
    #[error("the component does not run here: {0}")]
    Component(String),
    #[error("{0}")]
    Io(String),
}

fn list(items: &[AccessItem]) -> String {
    items
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

impl From<std::io::Error> for CoreError {
    fn from(e: std::io::Error) -> Self {
        CoreError::Io(e.to_string())
    }
}

/// An added app as `list` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub key_id: String,
    /// What the app asks for in its manifest.
    pub asked: Access,
    /// What the user granted. Never wider than `asked`.
    pub grants: Grants,
    /// Optional Base Nodelet metadata when the `.nlab` bundle declares `[nodelet]`.
    pub nodelet: Option<NodeletMetadata>,
}

/// The home folder of NLA Baseplate on one computer.
#[derive(Debug, Clone)]
pub struct Home {
    root: PathBuf,
    log_max_bytes: u64,
    log_max_rotated: usize,
}

impl Home {
    /// Resolve the home folder from environment variables.
    ///
    /// Order:
    /// 1. `BASEPLATE_HOME` (if set and non-empty).
    /// 2. On Windows: `%LOCALAPPDATA%\NLA Baseplate\home`, then `%USERPROFILE%\AppData\Local\NLA Baseplate\home`, then `HOME`.
    /// 3. On Unix: `$HOME/.local/share/aep-baseplate`.
    pub fn from_env() -> Result<Self, CoreError> {
        let dir = resolve_home_dir_with(
            cfg!(windows),
            std::env::var_os("BASEPLATE_HOME"),
            std::env::var_os("LOCALAPPDATA"),
            std::env::var_os("USERPROFILE"),
            std::env::var_os("HOME"),
        )?;
        Self::open(dir)
    }

    /// Open or create a home folder, ensuring New Lisbon Agency's official ML-DSA-65
    /// publisher key is trusted automatically on day zero (BASEPLATE-202).
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, CoreError> {
        let root = root.into();
        for dir in ["trusted", "apps", "cache", "logs"] {
            fs::create_dir_all(root.join(dir))?;
        }
        let home = Self {
            root,
            log_max_bytes: DEFAULT_LOG_MAX_BYTES,
            log_max_rotated: DEFAULT_LOG_MAX_ROTATED,
        };
        home.ensure_official_key_trusted()?;
        Ok(home)
    }

    /// Ensure the built-in official New Lisbon Agency ML-DSA-65 public key exists in `<home>/trusted/`.
    pub fn ensure_official_key_trusted(&self) -> Result<(), CoreError> {
        let key = official_publisher_key();
        let expected_bytes = key.to_bytes();
        let dest = self
            .root
            .join("trusted")
            .join(format!("{OFFICIAL_PUBLISHER_KEY_ID}.pub"));
        let already_matches = fs::read(&dest)
            .map(|existing| existing == expected_bytes)
            .unwrap_or(false);
        if !already_matches {
            write_atomic(&dest, &expected_bytes)?;
        }
        Ok(())
    }

    /// Override per-app log segment byte cap and retained rotated archive count.
    ///
    /// `max_bytes` is clamped to at least 64 bytes so every record fits with its trailing newline.
    pub fn with_log_limits(mut self, max_bytes: u64, max_rotated: usize) -> Self {
        self.log_max_bytes = max_bytes.max(LOG_MIN_MAX_BYTES);
        self.log_max_rotated = max_rotated;
        self
    }

    pub fn log_max_bytes(&self) -> u64 {
        self.log_max_bytes
    }

    pub fn log_max_rotated(&self) -> usize {
        self.log_max_rotated
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn app_dir(&self, name: &str) -> Result<PathBuf, CoreError> {
        if !is_safe_log_name(name) {
            return Err(CoreError::NotAdded(name.to_string()));
        }
        Ok(self.root.join("apps").join(name))
    }

    pub(crate) fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    pub(crate) fn log_path(&self, name: &str) -> PathBuf {
        self.root.join("logs").join(format!("{name}.log"))
    }

    fn rotated_log_path(&self, name: &str, idx: usize) -> PathBuf {
        self.root.join("logs").join(format!("{name}.log.{idx}"))
    }

    /// Trust a publisher key. Returns its key id.
    pub fn trust(&self, public_key: &[u8]) -> Result<String, CoreError> {
        let key = TrustedKey::from_bytes(public_key)?;
        let id = key.key_id();
        if !is_safe_log_name(&id) {
            return Err(CoreError::Io("invalid trusted key id".into()));
        }
        write_atomic(
            &self.root.join("trusted").join(format!("{id}.pub")),
            &key.to_bytes(),
        )?;
        Ok(id)
    }

    /// Every trusted publisher key.
    pub fn trusted(&self) -> Result<Vec<TrustedKey>, CoreError> {
        let mut keys = Vec::new();
        for entry in fs::read_dir(self.root.join("trusted"))? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("pub") {
                keys.push(TrustedKey::from_bytes(&fs::read(&path)?)?);
            }
        }
        keys.sort_by(|a, b| {
            let a_off = is_official_publisher_key_id(&a.key_id());
            let b_off = is_official_publisher_key_id(&b.key_id());
            b_off.cmp(&a_off).then_with(|| a.key_id().cmp(&b.key_id()))
        });
        Ok(keys)
    }

    /// Detailed metadata for every trusted publisher key, placing the built-in official key first.
    pub fn trusted_details(&self) -> Result<Vec<TrustedKeyDetail>, CoreError> {
        Ok(self
            .trusted()?
            .into_iter()
            .map(|k| {
                let id = k.key_id();
                let builtin = is_official_publisher_key_id(&id);
                TrustedKeyDetail {
                    key_id: id,
                    publisher: if builtin {
                        OFFICIAL_PUBLISHER_NAME.to_string()
                    } else {
                        "Custom Third-Party Publisher".to_string()
                    },
                    builtin,
                }
            })
            .collect())
    }

    /// Read and verify a bundle without adding it, for the Allow question.
    pub fn inspect(&self, bundle: &[u8]) -> Result<Manifest, CoreError> {
        let bundle = Bundle::read(bundle)?;
        bundle.verify(&self.trusted()?)?;
        Ok(bundle.manifest)
    }

    /// Add an app. The bundle must carry a valid signature of a trusted publisher and every
    /// access it asks for must be granted. The component is compiled ahead of time here, so the
    /// first start is fast.
    pub fn add(&self, bundle_bytes: &[u8], granted: &[AccessItem]) -> Result<AppEntry, CoreError> {
        let bundle = Bundle::read(bundle_bytes)?;
        bundle.verify(&self.trusted()?)?;
        let manifest = &bundle.manifest;
        let grants = Grants::from_items(granted).narrowed_to(&manifest.access);
        let missing = baseplate_caps::missing(&manifest.access, &grants);
        if !missing.is_empty() {
            return Err(CoreError::AccessNotGranted(missing));
        }
        let dir = self.app_dir(&manifest.name)?;
        if dir.join("app.nlab").exists() {
            return Err(CoreError::AlreadyAdded(manifest.name.clone()));
        }
        // Compile before anything is written, so a component that does not run is never added.
        runtime::CompiledBundle::load(self, &bundle)?;
        fs::create_dir_all(dir.join("folders"))?;
        for folder in &grants.folders {
            fs::create_dir_all(dir.join("folders").join(folder))?;
        }
        write_atomic(
            &dir.join("grants.toml"),
            toml::to_string(&grants)
                .expect("grants serialize")
                .as_bytes(),
        )?;
        write_atomic(&dir.join("app.nlab"), bundle_bytes)?;
        self.log(
            &manifest.name,
            &format!(
                "added {} {} from {}",
                manifest.name, manifest.version, manifest.publisher
            ),
        );
        Ok(AppEntry {
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            publisher: manifest.publisher.clone(),
            key_id: manifest.key_id.clone(),
            asked: manifest.access.clone(),
            grants,
            nodelet: manifest.nodelet.clone(),
        })
    }

    /// One added app.
    pub fn entry(&self, name: &str) -> Result<AppEntry, CoreError> {
        let dir = self.app_dir(name)?;
        let bytes =
            fs::read(dir.join("app.nlab")).map_err(|_| CoreError::NotAdded(name.to_string()))?;
        let manifest = Bundle::read(&bytes)?.manifest;
        let grants = self.grants(name)?;
        Ok(AppEntry {
            name: manifest.name,
            version: manifest.version,
            publisher: manifest.publisher,
            key_id: manifest.key_id,
            asked: manifest.access,
            grants,
            nodelet: manifest.nodelet,
        })
    }

    /// Change what an app may reach. Only items the app asks for can be granted. A running app
    /// sees the change at its next start.
    pub fn set_grants(&self, name: &str, granted: &[AccessItem]) -> Result<Grants, CoreError> {
        let entry = self.entry(name)?;
        let grants = Grants::from_items(granted).narrowed_to(&entry.asked);
        let dir = self.app_dir(name)?;
        for folder in &grants.folders {
            if !is_safe_log_name(folder) {
                return Err(CoreError::Io(format!("invalid grant folder name {folder}")));
            }
            fs::create_dir_all(dir.join("folders").join(folder))?;
        }
        write_atomic(
            &dir.join("grants.toml"),
            toml::to_string(&grants)
                .expect("grants serialize")
                .as_bytes(),
        )?;
        self.log(name, &format!("access now {}", describe(&grants)));
        Ok(grants)
    }

    /// The last lines of the log of an app, read backward within [`DEFAULT_LOG_TAIL_MAX_BYTES`].
    pub fn log_tail(&self, name: &str, lines: usize) -> Vec<String> {
        self.log_tail_bounded(name, lines, DEFAULT_LOG_TAIL_MAX_BYTES)
    }

    /// Read at most `lines` trailing lines across active and rotated log segments in chronological
    /// order while scanning at most `max_read_bytes` from disk.
    pub fn log_tail_bounded(&self, name: &str, lines: usize, max_read_bytes: u64) -> Vec<String> {
        if lines == 0 || max_read_bytes == 0 || !is_safe_log_name(name) {
            return Vec::new();
        }
        let _guard = log_mutex().lock().unwrap_or_else(|e| e.into_inner());
        let mut remaining_lines = lines;
        let mut remaining_budget = max_read_bytes;
        let mut segments: Vec<Vec<String>> = Vec::new();

        for idx in 0..=self.log_max_rotated {
            if remaining_lines == 0 || remaining_budget == 0 {
                break;
            }
            let path = if idx == 0 {
                self.log_path(name)
            } else {
                self.rotated_log_path(name, idx)
            };
            let (part, used) = read_file_tail_bounded(&path, remaining_lines, remaining_budget);
            remaining_budget = remaining_budget.saturating_sub(used);
            if !part.is_empty() {
                remaining_lines = remaining_lines.saturating_sub(part.len());
                segments.push(part);
            }
        }

        segments.reverse();
        let mut out = Vec::with_capacity(lines.saturating_sub(remaining_lines));
        for seg in segments {
            out.extend(seg);
        }
        out
    }

    /// Total disk usage in bytes across the active log and retained rotated segments for `name`.
    pub fn log_usage_bytes(&self, name: &str) -> u64 {
        if !is_safe_log_name(name) {
            return 0;
        }
        let _guard = log_mutex().lock().unwrap_or_else(|e| e.into_inner());
        let mut total = 0u64;
        for idx in 0..=self.log_max_rotated {
            let path = if idx == 0 {
                self.log_path(name)
            } else {
                self.rotated_log_path(name, idx)
            };
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.file_type().is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        total
    }

    /// Every added app, sorted by name.
    pub fn list(&self) -> Result<Vec<AppEntry>, CoreError> {
        let mut apps = Vec::new();
        for entry in fs::read_dir(self.root.join("apps"))? {
            let dir = entry?.path();
            if !dir.join("app.nlab").exists() {
                continue;
            }
            let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            apps.push(self.entry(name)?);
        }
        apps.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(apps)
    }

    fn grants(&self, name: &str) -> Result<Grants, CoreError> {
        let dir = self.app_dir(name)?;
        let text = fs::read_to_string(dir.join("grants.toml"))
            .map_err(|_| CoreError::NotAdded(name.to_string()))?;
        toml::from_str(&text)
            .map_err(|e| CoreError::Io(format!("grants of {name} cannot be read: {e}")))
    }

    /// Remove an app. With `keep_data` its folders remain for a later add.
    pub fn remove(&self, name: &str, keep_data: bool) -> Result<(), CoreError> {
        let dir = self.app_dir(name)?;
        if !dir.join("app.nlab").exists() {
            return Err(CoreError::NotAdded(name.to_string()));
        }
        fs::remove_file(dir.join("app.nlab"))?;
        fs::remove_file(dir.join("grants.toml"))?;
        if !keep_data {
            let folders = dir.join("folders");
            if folders.exists() {
                fs::remove_dir_all(&folders)?;
            }
            let _ = fs::remove_dir(&dir);
        }
        self.log(name, &format!("removed {name}, data kept: {keep_data}"));
        Ok(())
    }

    /// Load an added app for running. The bundle is verified again at every load.
    pub fn load(&self, name: &str) -> Result<AppRuntime, CoreError> {
        let dir = self.app_dir(name)?;
        let bytes =
            fs::read(dir.join("app.nlab")).map_err(|_| CoreError::NotAdded(name.to_string()))?;
        let bundle = Bundle::read(&bytes)?;
        bundle.verify(&self.trusted()?)?;
        // Access taken back after the add is denied at the call, not at the start, so the app can
        // still run and ask again through the home row.
        let grants = self.grants(name)?.narrowed_to(&bundle.manifest.access);
        let compiled = runtime::CompiledBundle::load(self, &bundle)?;
        AppRuntime::new(
            self.clone(),
            bundle.manifest,
            grants,
            dir.join("folders"),
            compiled,
        )
    }

    /// Append one bounded, sanitized line to the log of an app, rotating before exceeding
    /// `log_max_bytes` so total disk usage remains within `(1 + log_max_rotated) * log_max_bytes`.
    /// Logging never stops an app.
    pub fn log(&self, name: &str, line: &str) {
        if !is_safe_log_name(name) {
            return;
        }
        let _guard = log_mutex().lock().unwrap_or_else(|e| e.into_inner());
        let path = self.log_path(name);
        if !is_regular_or_missing(&path) {
            return;
        }
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let record = format_log_record(secs, line, self.log_max_bytes);
        self.rotate_log_if_needed(name, &path, record.len() as u64);
        if !is_regular_or_missing(&path) {
            return;
        }
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = file.write_all(&record);
        }
    }

    fn rotate_log_if_needed(&self, name: &str, path: &Path, incoming_len: u64) {
        let cur_len = match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_file() => meta.len(),
            _ => return,
        };
        if cur_len == 0 || cur_len.saturating_add(incoming_len) <= self.log_max_bytes {
            return;
        }
        if self.log_max_rotated == 0 {
            let _ = fs::OpenOptions::new().write(true).truncate(true).open(path);
        } else {
            let oldest = self.rotated_log_path(name, self.log_max_rotated);
            let _ = fs::remove_file(&oldest);
            for idx in (1..self.log_max_rotated).rev() {
                let src = self.rotated_log_path(name, idx);
                let dst = self.rotated_log_path(name, idx + 1);
                if matches!(fs::symlink_metadata(&src), Ok(m) if m.file_type().is_file()) {
                    let _ = replace_file_cross_platform(&src, &dst);
                }
            }
            let first = self.rotated_log_path(name, 1);
            if replace_file_cross_platform(path, &first).is_err() {
                let _ = fs::OpenOptions::new().write(true).truncate(true).open(path);
            }
        }
        self.prune_excess_rotated_logs(name);
    }

    fn prune_excess_rotated_logs(&self, name: &str) {
        let logs_dir = self.root.join("logs");
        let prefix = format!("{name}.log.");
        let Ok(entries) = fs::read_dir(&logs_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else {
                continue;
            };
            let Some(suffix) = s.strip_prefix(&prefix) else {
                continue;
            };
            if let Ok(idx) = suffix.parse::<usize>() {
                if idx > self.log_max_rotated {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn log_mutex() -> &'static Mutex<()> {
    LOG_LOCK.get_or_init(|| Mutex::new(()))
}

fn is_safe_log_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_regular_or_missing(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_file(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn floor_utf8_boundary(s: &str, max_len: usize) -> usize {
    let mut end = max_len.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn format_log_record(secs: u64, line: &str, max_bytes: u64) -> Vec<u8> {
    let cap = usize::try_from(max_bytes)
        .unwrap_or(LOG_LINE_MAX_BYTES)
        .clamp(2, LOG_LINE_MAX_BYTES);
    let body_cap = cap - 1;
    let prefix = format!("{secs} ");
    let mut combined = String::with_capacity(prefix.len() + line.len().min(body_cap));
    combined.push_str(&prefix);
    for ch in line.chars() {
        let out_ch = match ch {
            '\n' | '\r' | '\0' => ' ',
            other => other,
        };
        if combined.len() + out_ch.len_utf8() > body_cap {
            break;
        }
        combined.push(out_ch);
    }
    let end = floor_utf8_boundary(&combined, body_cap);
    let mut bytes = Vec::with_capacity(end + 1);
    bytes.extend_from_slice(&combined.as_bytes()[..end]);
    bytes.push(b'\n');
    bytes
}

fn read_file_tail_bounded(path: &Path, need_lines: usize, budget: u64) -> (Vec<String>, u64) {
    if need_lines == 0 || budget == 0 {
        return (Vec::new(), 0);
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (Vec::new(), 0);
    };
    if !meta.file_type().is_file() || meta.len() == 0 {
        return (Vec::new(), 0);
    }
    let Ok(mut file) = File::open(path) else {
        return (Vec::new(), 0);
    };
    let Ok(file_len) = file.seek(SeekFrom::End(0)) else {
        return (Vec::new(), 0);
    };
    if file_len == 0 {
        return (Vec::new(), 0);
    }

    let mut pos = file_len;
    let mut read_total = 0u64;
    let mut newlines = 0usize;
    let mut chunks: Vec<Vec<u8>> = Vec::new();

    while pos > 0 && read_total < budget {
        let rem_budget = budget - read_total;
        let to_read = pos.min(LOG_TAIL_CHUNK_BYTES as u64).min(rem_budget) as usize;
        if to_read == 0 {
            break;
        }
        pos -= to_read as u64;
        if file.seek(SeekFrom::Start(pos)).is_err() {
            break;
        }
        let mut buf = vec![0u8; to_read];
        if file.read_exact(&mut buf).is_err() {
            break;
        }
        newlines += buf.iter().filter(|&&b| b == b'\n').count();
        read_total += to_read as u64;
        chunks.push(buf);
        if newlines > need_lines {
            break;
        }
    }

    chunks.reverse();
    let total_len: usize = chunks.iter().map(Vec::len).sum();
    let mut combined = Vec::with_capacity(total_len);
    for chunk in chunks {
        combined.extend_from_slice(&chunk);
    }

    let slice = if pos > 0 {
        if let Some(first_nl) = combined.iter().position(|&b| b == b'\n') {
            &combined[first_nl + 1..]
        } else {
            &combined[..]
        }
    } else {
        &combined[..]
    };

    let text = String::from_utf8_lossy(slice);
    let mut all: Vec<String> = text.lines().map(str::to_string).collect();
    if all.len() > need_lines {
        let drop_n = all.len() - need_lines;
        all.drain(0..drop_n);
    }
    (all, read_total)
}

fn describe(grants: &Grants) -> String {
    let mut items: Vec<String> = grants
        .folders
        .iter()
        .map(|f| format!("folder {f}"))
        .collect();
    if let Some(port) = grants.port {
        items.push(format!("port {port}"));
    }
    for host in &grants.egress {
        items.push(format!("egress {host}"));
    }
    if items.is_empty() {
        "nothing".into()
    } else {
        items.join(", ")
    }
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub(crate) fn random_hex(num_bytes: usize) -> Result<String, CoreError> {
    let mut buf = vec![0u8; num_bytes];
    #[cfg(unix)]
    {
        let mut f = File::open("/dev/urandom")?;
        f.read_exact(&mut buf)?;
    }
    #[cfg(not(unix))]
    {
        let mut filled = 0;
        while filled < num_bytes {
            let key = baseplate_bundle::PublisherKey::generate();
            let seed = key.seed();
            let take = (num_bytes - filled).min(seed.len());
            buf[filled..filled + take].copy_from_slice(&seed[..take]);
            filled += take;
        }
    }
    Ok(hex::encode(buf))
}

#[cfg(unix)]
fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100_000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400_000
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    {
        0
    }
}

pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<(), CoreError> {
    write_atomic_mode(path, data, 0o644)
}

/// Read a small UTF-8 file (such as a local control token) without following symlinks.
pub fn read_to_string_nofollow(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to read non-regular file (DENY on miss)",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }
    let file = opts.open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub(crate) fn write_atomic_mode(path: &Path, data: &[u8], mode: u32) -> Result<(), CoreError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::Io(format!(
                "refusing atomic write over symlink {} (DENY on miss)",
                path.display()
            )));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let seq = TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let nonce = random_hex(8).unwrap_or_else(|_| format!("{:016x}", seq));
    let tmp = parent.join(format!(
        ".{file_name}.{}.{seq}.{nonce}.tmp",
        std::process::id()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(unix_o_nofollow_flag());
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }

    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_data()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(file);
    if let Err(err) = replace_file_cross_platform(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// Pure, cross-platform home directory resolver supporting Windows (`LOCALAPPDATA` / `USERPROFILE`)
/// and Unix (`HOME`) with `BASEPLATE_HOME` override.
pub fn resolve_home_dir_with(
    is_windows: bool,
    baseplate_home: Option<std::ffi::OsString>,
    local_appdata: Option<std::ffi::OsString>,
    userprofile: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Result<PathBuf, CoreError> {
    if let Some(dir) = baseplate_home.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    if is_windows {
        if let Some(local) = local_appdata.filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("NLA Baseplate").join("home"));
        }
        if let Some(profile) = userprofile.filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("NLA Baseplate")
                .join("home"));
        }
        if let Some(h) = home.filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(h)
                .join(".local")
                .join("share")
                .join("aep-baseplate"));
        }
        return Err(CoreError::Io(
            "LOCALAPPDATA, USERPROFILE and HOME are not set".into(),
        ));
    }
    let home = home
        .filter(|v| !v.is_empty())
        .ok_or_else(|| CoreError::Io("HOME is not set".into()))?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("aep-baseplate"))
}

/// Replace `dst` with `src` across Unix and Windows (clearing read-only attributes and
/// moving an existing destination aside on Windows if direct rename returns an error).
pub(crate) fn replace_file_cross_platform(src: &Path, dst: &Path) -> std::io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(first_err) => {
            if !dst.exists() {
                return Err(first_err);
            }
            if let Ok(meta) = fs::metadata(dst) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(dst, perms);
                }
            }
            let seq = TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
            let displaced = dst.with_extension(format!("old.{}.{seq}", std::process::id()));
            if fs::rename(dst, &displaced).is_ok() {
                match fs::rename(src, dst) {
                    Ok(()) => {
                        let _ = fs::remove_file(&displaced);
                        Ok(())
                    }
                    Err(err) => {
                        let _ = fs::rename(&displaced, dst);
                        Err(err)
                    }
                }
            } else {
                let _ = fs::remove_file(dst);
                fs::rename(src, dst)
            }
        }
        #[cfg(not(windows))]
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod windows_portability_tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn windows_home_prefers_baseplate_home_then_localappdata_then_userprofile() {
        let explicit = resolve_home_dir_with(
            true,
            Some(OsString::from(r"D:\CustomBaseplate")),
            Some(OsString::from(r"C:\Users\alice\AppData\Local")),
            Some(OsString::from(r"C:\Users\alice")),
            None,
        )
        .unwrap();
        assert_eq!(explicit, PathBuf::from(r"D:\CustomBaseplate"));

        let from_local = resolve_home_dir_with(
            true,
            None,
            Some(OsString::from(r"C:\Users\alice\AppData\Local")),
            Some(OsString::from(r"C:\Users\alice")),
            None,
        )
        .unwrap();
        assert_eq!(
            from_local,
            PathBuf::from(r"C:\Users\alice\AppData\Local")
                .join("NLA Baseplate")
                .join("home")
        );

        let from_profile = resolve_home_dir_with(
            true,
            None,
            None,
            Some(OsString::from(r"C:\Users\alice")),
            None,
        )
        .unwrap();
        assert_eq!(
            from_profile,
            PathBuf::from(r"C:\Users\alice")
                .join("AppData")
                .join("Local")
                .join("NLA Baseplate")
                .join("home")
        );

        let missing = resolve_home_dir_with(true, None, None, None, None).unwrap_err();
        assert!(missing.to_string().contains("LOCALAPPDATA"));
    }

    #[test]
    fn unix_home_uses_home_or_explicit_override_and_rejects_empty() {
        let from_home = resolve_home_dir_with(
            false,
            Some(OsString::new()),
            Some(OsString::from("/ignored")),
            None,
            Some(OsString::from("/home/alice")),
        )
        .unwrap();
        assert_eq!(
            from_home,
            PathBuf::from("/home/alice/.local/share/aep-baseplate")
        );
        assert!(resolve_home_dir_with(false, None, None, None, None).is_err());
    }

    #[test]
    fn write_atomic_mode_overwrites_existing_file_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("state.toml");
        write_atomic_mode(&target, b"v1", 0o600).unwrap();
        write_atomic_mode(&target, b"v2-updated", 0o600).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2-updated");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }
}
