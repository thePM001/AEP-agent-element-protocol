//! The core of provisional staging: the deploy manifest, the limits of the targets,
//! the stage record, the saved copies of the old targets, putting files in place,
//! the way back and the commands with a time limit. The same text serves the draft
//! environments that use it; only the import of the operator type differs.

use crate::operator::Operator;
use crate::{privilege, seal, store};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A user the manifest needs. A user that exists is left as it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserSpec {
    pub name: String,
    pub shell: String,
}

/// One file of the manifest: its source in the export of the promoted tree and its
/// target on the host with owner, group and mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSpec {
    pub source: String,
    pub target: PathBuf,
    pub owner: String,
    pub group: String,
    pub mode: u32,
}

/// The deploy manifest of a promoted draft.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    pub build: String,
    pub check: String,
    pub users: Vec<UserSpec>,
    pub files: Vec<FileSpec>,
}

fn name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

pub fn rel_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('/')
        && Path::new(s)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const MAX_TIMED_OUTPUT_BYTES: u64 = 1024 * 1024;

fn parse_mode(v: &str) -> Result<u32, String> {
    if v.is_empty() || v.len() > 5 || !v.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
        return Err(format!("mode {} is not an octal mode", v));
    }
    let m = u32::from_str_radix(v, 8).map_err(|_| format!("mode {}", v))?;
    if m > 0o0777 {
        return Err(format!(
            "mode {} sets special permission bits (setuid/setgid/sticky are refused)",
            v
        ));
    }
    Ok(m)
}

/// The plain absolute form of a path: absolute, without . or .. and without a trailing
/// slash. None for anything else.
pub fn plain(p: &Path) -> Option<PathBuf> {
    let s = p.to_str()?;
    if !s.starts_with('/')
        || s.ends_with('/')
        || s.contains("//")
        || s.chars().any(|c| c.is_control())
    {
        return None;
    }
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => out.push(n),
            _ => return None,
        }
    }
    if out == Path::new("/") {
        return None;
    }
    Some(out)
}

/// Parse a deploy manifest. Unknown keys are refused, so a typo never passes in silence.
pub fn parse_manifest(text: &str, schema: &str) -> Result<Manifest, String> {
    let mut m = Manifest::default();
    let mut schema_ok = false;
    let mut section = String::new();
    let mut items: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for raw in text.lines() {
        if raw.trim().is_empty() || raw.trim_start().starts_with('#') {
            continue;
        }
        if raw.chars().any(|c| c.is_control() && c != '\t') {
            return Err("the manifest holds a control character".into());
        }
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            let (k, v) = raw
                .split_once(':')
                .ok_or_else(|| format!("line without a key: {}", raw))?;
            let v = v.trim();
            section.clear();
            match k.trim() {
                "schema_id" => schema_ok = v == schema,
                "format" | "json" | "json_prohibited" | "note" | "ticket" => {}
                "build" => m.build = v.to_string(),
                "check" => m.check = v.to_string(),
                "users" | "files" => {
                    if !v.is_empty() {
                        return Err(format!("{} takes an indented list", k.trim()));
                    }
                    section = k.trim().to_string();
                }
                other => return Err(format!("unknown key {}", other)),
            }
            continue;
        }
        if section.is_empty() {
            return Err(format!(
                "indented line outside users and files: {}",
                raw.trim()
            ));
        }
        let t = raw.trim_start();
        let rest = match t.strip_prefix("- ") {
            Some(r) => {
                items.push((section.clone(), Vec::new()));
                r
            }
            None => t,
        };
        let item = match items.last_mut() {
            Some(i) if i.0 == section => i,
            _ => return Err(format!("a list entry of {} starts with -", section)),
        };
        let (k, v) = rest
            .split_once(':')
            .ok_or_else(|| format!("line without a key: {}", rest))?;
        item.1.push((k.trim().to_string(), v.trim().to_string()));
    }
    if !schema_ok {
        return Err(format!("schema_id must be {}", schema));
    }
    for (sec, fields) in items {
        let get = |k: &str| {
            fields
                .iter()
                .find(|(fk, _)| fk == k)
                .map(|(_, v)| v.clone())
        };
        let known: &[&str] = if sec == "users" {
            &["name", "shell"]
        } else {
            &["source", "target", "owner", "group", "mode"]
        };
        if let Some((k, _)) = fields.iter().find(|(k, _)| !known.contains(&k.as_str())) {
            return Err(format!("unknown key {} in {}", k, sec));
        }
        if sec == "users" {
            let name = get("name").unwrap_or_default();
            let shell = get("shell").unwrap_or_else(|| "/usr/sbin/nologin".into());
            if !name_ok(&name) {
                return Err(format!("user name {}", name));
            }
            if plain(Path::new(&shell)).is_none() {
                return Err(format!("shell of {} is not an absolute path", name));
            }
            m.users.push(UserSpec { name, shell });
        } else {
            let source = get("source").unwrap_or_default();
            let target = get("target").unwrap_or_default();
            let owner = get("owner")
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("owner of {} is required", target))?;
            let group = get("group").unwrap_or_else(|| owner.clone());
            let mode = parse_mode(&get("mode").unwrap_or_default())?;
            if !rel_ok(&source) {
                return Err(format!(
                    "source {} is not a path inside the promoted tree",
                    source
                ));
            }
            if !name_ok(&owner) || !name_ok(&group) {
                return Err(format!("owner or group of {}", target));
            }
            m.files.push(FileSpec {
                source,
                target: PathBuf::from(target),
                owner,
                group,
                mode,
            });
        }
    }
    if m.check.is_empty() {
        return Err("a manifest needs a check".into());
    }
    if m.files.is_empty() && m.users.is_empty() {
        return Err("a manifest changes no file and no user".into());
    }
    Ok(m)
}

/// The places a stage may write and the places it never writes.
#[derive(Clone, Debug, Default)]
pub struct Limits {
    pub allowed: Vec<PathBuf>,
    pub refused: Vec<PathBuf>,
    pub refused_names: Vec<String>,
}

fn canonical_target(t: &Path) -> Result<PathBuf, String> {
    // Reject if the target itself or any existing ancestor on disk is a symlink.
    if let Ok(m) = fs::symlink_metadata(t) {
        if m.file_type().is_symlink() {
            return Err(format!("target {} is a symbolic link", t.display()));
        }
    }
    let mut cur = t.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }
    // Walk existing prefix components from root to verify no symlink escapes.
    let mut probe = PathBuf::from("/");
    for comp in cur.components() {
        if let Component::Normal(part) = comp {
            probe.push(part);
            if let Ok(meta) = fs::symlink_metadata(&probe) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "target {} traverses symbolic link {}",
                        t.display(),
                        probe.display()
                    ));
                }
            }
        }
    }
    let mut resolved = fs::canonicalize(&cur).unwrap_or(cur);
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

/// Every finding of the targets of a manifest against the limits of the operator.
pub fn judge(m: &Manifest, l: &Limits) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    let canon_allowed: Vec<PathBuf> = l
        .allowed
        .iter()
        .map(|a| fs::canonicalize(a).unwrap_or_else(|_| a.clone()))
        .collect();
    let canon_refused: Vec<PathBuf> = l
        .refused
        .iter()
        .map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.clone()))
        .collect();
    for f in &m.files {
        let shown = f.target.display().to_string();
        let t = match plain(&f.target) {
            Some(t) => t,
            None => {
                out.push(format!("target {} is not a plain absolute path", shown));
                continue;
            }
        };
        let resolved = match canonical_target(&t) {
            Ok(c) => c,
            Err(e) => {
                out.push(e);
                continue;
            }
        };
        if !l.allowed.iter().any(|a| t.starts_with(a) && t != *a)
            || !canon_allowed
                .iter()
                .any(|a| resolved.starts_with(a) && resolved != *a)
        {
            out.push(format!(
                "target {} lies outside the stage targets of the operator",
                shown
            ));
        }
        if let Some(r) = l
            .refused
            .iter()
            .zip(canon_refused.iter())
            .find(|(r, cr)| {
                t.starts_with(r)
                    || r.starts_with(&t)
                    || resolved.starts_with(cr)
                    || cr.starts_with(&resolved)
            })
            .map(|(r, _)| r)
        {
            out.push(format!(
                "target {} touches the protected place {}",
                shown,
                r.display()
            ));
        }
        let name = t
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(n) = l.refused_names.iter().find(|n| name.contains(n.as_str())) {
            out.push(format!(
                "target {} is on the protected surface {}",
                shown, n
            ));
        }
        if seen.contains(&t) {
            out.push(format!("target {} appears twice", shown));
        }
        seen.push(t);
    }
    out
}

/// The old and the new state of one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetState {
    pub path: PathBuf,
    pub existed: bool,
    pub old_sha: String,
    pub old_uid: u32,
    pub old_gid: u32,
    pub old_mode: u32,
    pub new_sha: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// A user the stage created, with the group when the stage created that too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedUser {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub group_created: bool,
}

/// The sealed record of the stage of one draft.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StageRecord {
    pub draft_id: String,
    pub owner: String,
    pub manifest: String,
    pub manifest_sha: String,
    pub state: String,
    pub staged_unix: u64,
    pub deadline_unix: u64,
    pub ended_unix: u64,
    pub check_exit: i64,
    pub note: String,
    pub users: Vec<CreatedUser>,
    pub targets: Vec<TargetState>,
}

/// The states in which a stage holds its targets.
pub fn holds(state: &str) -> bool {
    matches!(state, "staged" | "checked" | "failed")
}

fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

impl StageRecord {
    pub fn body(&self, schema: &str) -> String {
        let mut s = format!(
            "schema_id: {}\nformat: aep-record\njson: prohibited\n",
            schema
        );
        for (k, v) in [
            ("draft_id", self.draft_id.clone()),
            ("owner", self.owner.clone()),
            ("manifest", self.manifest.clone()),
            ("manifest_sha", self.manifest_sha.clone()),
            ("state", self.state.clone()),
            ("staged_unix", self.staged_unix.to_string()),
            ("deadline_unix", self.deadline_unix.to_string()),
            ("ended_unix", self.ended_unix.to_string()),
            ("check_exit", self.check_exit.to_string()),
            ("note", self.note.clone()),
        ] {
            s.push_str(&format!("{}: {}\n", k, one_line(&v)));
        }
        for u in &self.users {
            s.push_str(&format!(
                "user: {} {} {} {}\n",
                u.uid, u.gid, u.group_created as u8, u.name
            ));
        }
        for t in &self.targets {
            s.push_str(&format!(
                "target: {} {} {} {} {:o} {} {} {} {:o} {}\n",
                t.existed as u8,
                if t.old_sha.is_empty() {
                    "-"
                } else {
                    &t.old_sha
                },
                t.old_uid,
                t.old_gid,
                t.old_mode,
                t.new_sha,
                t.uid,
                t.gid,
                t.mode,
                t.path.display()
            ));
        }
        s
    }

    pub fn parse(text: &str, schema: &str) -> Result<StageRecord, String> {
        let mut r = StageRecord::default();
        let mut schema_ok = false;
        let num = |v: &str| v.parse::<u64>().map_err(|_| format!("number {}", v));
        let id = |v: &str| v.parse::<u32>().map_err(|_| format!("id {}", v));
        let oct = |v: &str| u32::from_str_radix(v, 8).map_err(|_| format!("mode {}", v));
        for line in text.lines() {
            let (k, v) = match line.split_once(": ") {
                Some(x) => x,
                None => (line.trim_end_matches(':'), ""),
            };
            match k {
                "schema_id" => schema_ok = v == schema,
                "format" | "json" => {}
                "draft_id" => r.draft_id = v.into(),
                "owner" => r.owner = v.into(),
                "manifest" => r.manifest = v.into(),
                "manifest_sha" => r.manifest_sha = v.into(),
                "state" => r.state = v.into(),
                "staged_unix" => r.staged_unix = num(v)?,
                "deadline_unix" => r.deadline_unix = num(v)?,
                "ended_unix" => r.ended_unix = num(v)?,
                "check_exit" => {
                    r.check_exit = v.parse::<i64>().map_err(|_| format!("check_exit {}", v))?
                }
                "note" => r.note = v.into(),
                "user" => {
                    let f: Vec<&str> = v.splitn(4, ' ').collect();
                    if f.len() != 4 {
                        return Err(format!("user line {}", v));
                    }
                    r.users.push(CreatedUser {
                        uid: id(f[0])?,
                        gid: id(f[1])?,
                        group_created: f[2] == "1",
                        name: f[3].into(),
                    });
                }
                "target" => {
                    let f: Vec<&str> = v.splitn(10, ' ').collect();
                    if f.len() != 10 {
                        return Err(format!("target line {}", v));
                    }
                    r.targets.push(TargetState {
                        existed: f[0] == "1",
                        old_sha: if f[1] == "-" {
                            String::new()
                        } else {
                            f[1].into()
                        },
                        old_uid: id(f[2])?,
                        old_gid: id(f[3])?,
                        old_mode: oct(f[4])?,
                        new_sha: f[5].into(),
                        uid: id(f[6])?,
                        gid: id(f[7])?,
                        mode: oct(f[8])?,
                        path: PathBuf::from(f[9]),
                    });
                }
                "" => {}
                other => return Err(format!("unknown key {}", other)),
            }
        }
        if !schema_ok {
            return Err("the stage record names another schema".into());
        }
        Ok(r)
    }
}

// ---------------------------------------------------------------- the stage area

/// The folder of the stage records and the saved copies in the record root.
pub fn stage_area(record_root: &Path) -> PathBuf {
    record_root.join("host-stage")
}

fn saved_path(record_root: &Path, draft: &str, index: usize) -> PathBuf {
    stage_area(record_root)
        .join(draft)
        .join(format!("{}.saved", index))
}

fn ensure_area(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{}: {}", dir.display(), e))
}

/// Save the old copy of one target in the record root.
pub fn save_copy(
    record_root: &Path,
    draft: &str,
    index: usize,
    bytes: &[u8],
) -> Result<(), String> {
    let _r = privilege::raise();
    ensure_area(&stage_area(record_root))?;
    ensure_area(&stage_area(record_root).join(draft))?;
    store::atomic_write(&saved_path(record_root, draft, index), bytes, 0o600)
}

/// Read a saved copy back.
pub fn load_copy(record_root: &Path, draft: &str, index: usize) -> Result<Vec<u8>, String> {
    let _r = privilege::raise();
    let p = saved_path(record_root, draft, index);
    fs::read(&p).map_err(|e| format!("{}: {}", p.display(), e))
}

/// Drop the saved copies of a draft once its stage is confirmed or reverted.
pub fn clear_copies(record_root: &Path, draft: &str) {
    let _r = privilege::raise();
    let _ = fs::remove_dir_all(stage_area(record_root).join(draft));
}

fn record_file(record_root: &Path, draft: &str) -> PathBuf {
    stage_area(record_root).join(format!("{}.rec", draft))
}

/// Write the stage record of a draft, sealed with the key of the draft environment.
pub fn write_record(
    op: &Operator,
    record_root: &Path,
    r: &StageRecord,
    schema: &str,
) -> Result<(), String> {
    let body = r.body(schema);
    let sealed = format!("{}seal: {}\n", body, seal::seal(op, body.as_bytes())?);
    let _r = privilege::raise();
    ensure_area(&stage_area(record_root))?;
    store::atomic_write(
        &record_file(record_root, &r.draft_id),
        sealed.as_bytes(),
        0o600,
    )
}

/// The stage record of a draft: None when there is none, Err when its seal fails.
pub fn read_record(
    op: &Operator,
    record_root: &Path,
    draft: &str,
    schema: &str,
) -> Result<Option<StageRecord>, String> {
    let text = {
        let _r = privilege::raise();
        match fs::read_to_string(record_file(record_root, draft)) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("stage record {}: {}", draft, e)),
        }
    };
    let idx = text
        .rfind("\nseal: ")
        .ok_or_else(|| format!("the stage record of {} has no seal", draft))?;
    let body = &text[..idx + 1];
    if !seal::verify(op, body.as_bytes(), text[idx + 7..].trim()) {
        return Err(format!(
            "the stage record of {} carries a forged seal",
            draft
        ));
    }
    let r = StageRecord::parse(body, schema)?;
    if r.draft_id != draft {
        return Err(format!("the stage record of {} names another draft", draft));
    }
    Ok(Some(r))
}

/// The drafts with a stage record.
pub fn all_records(record_root: &Path) -> Vec<String> {
    let _r = privilege::raise();
    let mut out: Vec<String> = fs::read_dir(stage_area(record_root))
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    e.file_name()
                        .to_str()
                        .and_then(|n| n.strip_suffix(".rec"))
                        .map(|n| n.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Hold the stage lock of the host: one stage at a time judges and changes targets.
pub struct HostLock {
    file: fs::File,
}

impl Drop for HostLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub fn host_lock(record_root: &Path) -> Result<HostLock, String> {
    let _r = privilege::raise();
    ensure_area(&stage_area(record_root))?;
    let p = stage_area(record_root).join("host.lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&p)
        .map_err(|e| format!("{}: {}", p.display(), e))?;
    file.lock().map_err(|e| format!("host stage lock: {}", e))?;
    Ok(HostLock { file })
}

// ---------------------------------------------------------------- the host

/// The bytes, owner, group and mode of a target; None when it does not exist. A
/// symbolic link or anything other than a plain file is refused.
/// The bytes, owner, group and mode of a file.
pub type Held = (Vec<u8>, u32, u32, u32);

/// A file to put in place: target, bytes, owner, group and mode.
pub type Planned = (PathBuf, Vec<u8>, u32, u32, u32);

fn split_pinned_target(p: &Path) -> Result<(&Path, &str), String> {
    let dir = p
        .parent()
        .ok_or_else(|| format!("{} has no folder", p.display()))?;
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no valid file name", p.display()))?;
    Ok((dir, name))
}

pub fn read_target(p: &Path) -> Result<Option<Held>, String> {
    let (dir, name) = split_pinned_target(p)?;
    let dirfd = match dirfd::open_pinned_dir(dir) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {}", p.display(), e)),
    };
    let Some(mut file) = dirfd::open_file_readonly_nofollow(&dirfd, name)
        .map_err(|e| format!("{}: {}", p.display(), e))?
    else {
        return Ok(None);
    };
    let m = file
        .metadata()
        .map_err(|e| format!("{}: {}", p.display(), e))?;
    if !m.file_type().is_file() {
        return Err(format!("{} is not a plain file", p.display()));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {}", p.display(), e))?;
    Ok(Some((bytes, m.uid(), m.gid(), m.mode() & 0o7777)))
}

fn tmp_leaf(name: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        ".{}.stage-{}-{}-{}.tmp",
        name,
        std::process::id(),
        nanos,
        seq
    )
}

/// Put one file in place using directory-FD-pinned `openat`/`O_NOFOLLOW`/`renameat`.
/// The parent folder must exist and neither the folder, any ancestor nor target may be a symlink.
pub fn put_file(p: &Path, bytes: &[u8], uid: u32, gid: u32, mode: u32) -> Result<(), String> {
    let (dir, name) = split_pinned_target(p)?;
    let dirfd = dirfd::open_pinned_dir(dir)
        .map_err(|e| format!("the folder {} cannot be pinned: {}", dir.display(), e))?;
    if let Some(existing_mode) =
        dirfd::stat_mode_nofollow(&dirfd, name).map_err(|e| format!("{}: {}", p.display(), e))?
    {
        #[allow(clippy::unnecessary_cast)]
        if (existing_mode & libc::S_IFMT as u32) != libc::S_IFREG as u32 {
            return Err(format!("{} is not a plain file", p.display()));
        }
    }
    let tmp = tmp_leaf(name);
    let res = (|| {
        let mut f = dirfd::create_temp_file_nofollow(&dirfd, &tmp, 0o600)
            .map_err(|e| format!("{}/{}: {}", dir.display(), tmp, e))?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("{}/{}: {}", dir.display(), tmp, e))?;
        let euid = privilege::effective_uid();
        if euid == 0 {
            dirfd::fchown_fd(&f, uid, gid)
                .map_err(|e| format!("owner of {}: {}", p.display(), e))?;
        } else if uid != euid {
            return Err(format!(
                "owner of {}: cannot chown to uid {} without root",
                p.display(),
                uid
            ));
        }
        dirfd::fchmod_fd(&f, mode).map_err(|e| format!("mode of {}: {}", p.display(), e))?;
        drop(f);
        dirfd::rename_in_dir(&dirfd, &tmp, name).map_err(|e| format!("{}: {}", p.display(), e))?;
        let _ = dirfd::sync_dir(&dirfd);
        Ok(())
    })();
    if res.is_err() {
        let _ = dirfd::unlink_in_dir(&dirfd, &tmp);
    }
    res
}

/// The id of a name in a passwd or group file.
pub fn id_in(table: &str, name: &str) -> Option<u32> {
    table.lines().find_map(|l| {
        let mut f = l.split(':');
        if f.next() == Some(name) {
            let _ = f.next();
            f.next().and_then(|v| v.parse().ok())
        } else {
            None
        }
    })
}

fn used_ids(table: &str) -> Vec<u32> {
    table
        .lines()
        .filter_map(|l| l.split(':').nth(2).and_then(|v| v.parse().ok()))
        .collect()
}

/// A free system id for a new user and its group: from 999 down to 100, unused as a uid
/// and as a gid and not refused by `avoid`.
pub fn pick_id(passwd: &str, group: &str, avoid: &dyn Fn(u32) -> bool) -> Option<u32> {
    let (u, g) = (used_ids(passwd), used_ids(group));
    (100..1000u32)
        .rev()
        .find(|id| !u.contains(id) && !g.contains(id) && !avoid(*id))
}

#[path = "dirfd.rs"]
mod dirfd;

#[path = "apply.rs"]
mod apply;
pub use apply::*;

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "test.deploy-manifest.v1";

    #[test]
    fn a_manifest_parses_and_every_bad_line_is_refused() {
        let text = format!(
            "schema_id: {}\nbuild: make\ncheck: test -x /opt/x/bin/tool\nusers:\n  - name: svc-user\n    shell: /usr/sbin/nologin\nfiles:\n  - source: out/tool\n    target: /opt/x/bin/tool\n    owner: svc-user\n    mode: 0755\n",
            S
        );
        let m = parse_manifest(&text, S).unwrap();
        assert_eq!(
            m.users,
            vec![UserSpec {
                name: "svc-user".into(),
                shell: "/usr/sbin/nologin".into()
            }]
        );
        assert_eq!(m.files[0].group, "svc-user");
        assert_eq!(m.files[0].mode, 0o0755);
        for bad in [
            text.replace(S, "other"),
            text.replace("check: test -x /opt/x/bin/tool\n", ""),
            text.replace("out/tool", "../tool"),
            text.replace("out/tool", "/etc/shadow"),
            text.replace("0755", "4755"),
            text.replace("0755", "2755"),
            text.replace("0755", "1755"),
            text.replace("0755", "9755"),
            text.replace("    owner: svc-user\n", ""),
            text.replace("svc-user\n    shell", "Svc\n    shell"),
            text.replace("    mode: 0755\n", "    mode: 0755\n    color: red\n"),
            text.replace("build: make", "bulid: make"),
        ] {
            assert!(parse_manifest(&bad, S).is_err(), "{}", bad);
        }
    }

    #[test]
    fn targets_outside_the_list_or_on_a_protected_place_are_findings() {
        let l = Limits {
            allowed: vec![PathBuf::from("/opt/x")],
            refused: vec![PathBuf::from("/opt/x/records")],
            refused_names: vec!["push-button".into()],
        };
        let file = |t: &str| FileSpec {
            source: "a".into(),
            target: t.into(),
            owner: "root".into(),
            group: "root".into(),
            mode: 0o644,
        };
        let m = Manifest {
            check: "true".into(),
            files: vec![
                file("/opt/x/bin/ok"),
                file("/etc/passwd"),
                file("/opt/x/records/key"),
                file("/opt/x/push-button.sh"),
                file("/opt/x/../etc/x"),
                file("/opt/x/bin/ok"),
                file("/opt/x"),
            ],
            ..Default::default()
        };
        let f = judge(&m, &l);
        assert_eq!(f.len(), 7, "{:?}", f);
        assert!(
            f.iter()
                .all(|x| !x.starts_with("target /opt/x/bin/ok lies")),
            "{:?}",
            f
        );
    }

    #[test]
    fn a_stage_record_round_trips_with_spaces_in_a_path() {
        let r = StageRecord {
            draft_id: "ede-1-00000000000000000000000000000001".into(),
            owner: "coding-agent".into(),
            manifest: "deploy/host.rec".into(),
            manifest_sha: "ab".into(),
            state: "checked".into(),
            staged_unix: 10,
            deadline_unix: 20,
            ended_unix: 0,
            check_exit: 0,
            note: "line one\nline two".into(),
            users: vec![CreatedUser {
                name: "svc".into(),
                uid: 990,
                gid: 990,
                group_created: true,
            }],
            targets: vec![TargetState {
                path: "/opt/x/a b".into(),
                existed: true,
                old_sha: "aa".into(),
                old_uid: 1,
                old_gid: 2,
                old_mode: 0o640,
                new_sha: "bb".into(),
                uid: 0,
                gid: 0,
                mode: 0o4755,
            }],
        };
        let back = StageRecord::parse(&r.body(S), S).unwrap();
        assert_eq!(back.note, "line one line two");
        assert_eq!(back.targets, r.targets);
        assert_eq!(back.users, r.users);
    }

    #[test]
    fn a_free_id_skips_used_and_avoided_ids() {
        let passwd = "a:x:999:999::/:/bin/false\n";
        let group = "b:x:998:\n";
        assert_eq!(pick_id(passwd, group, &|_| false), Some(997));
        assert_eq!(pick_id(passwd, group, &|id| id == 997), Some(996));
    }

    #[test]
    fn aep_sec_050_dirfd_rejects_symlink_target_and_parent() {
        let base = std::env::temp_dir().join(format!("aep-ede-dirfd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real = base.join("real");
        let outside = base.join("outside.txt");
        fs::create_dir_all(&real).unwrap();
        fs::write(&outside, b"outside").unwrap();
        let target = real.join("ok.txt");
        let uid = privilege::effective_uid();
        let gid = fs::metadata(&real).unwrap().gid();
        put_file(&target, b"hello", uid, gid, 0o600).unwrap();
        let held = read_target(&target).unwrap().unwrap();
        assert_eq!(held.0, b"hello");

        let link = real.join("link.txt");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(read_target(&link).is_err());
        assert!(put_file(&link, b"evil", uid, gid, 0o600).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"outside");

        let dir_link = base.join("alias");
        std::os::unix::fs::symlink(&real, &dir_link).unwrap();
        assert!(read_target(&dir_link.join("ok.txt")).is_err());
        assert!(put_file(&dir_link.join("new.txt"), b"evil", uid, gid, 0o600).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
