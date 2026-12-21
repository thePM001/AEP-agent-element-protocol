#![forbid(unsafe_code)]

//! Access grants of NLA Baseplate.
//!
//! An app asks for access in its manifest. The user grants it once when the app is added.
//! Every item the app asks for must be granted, otherwise the app is not added. At run time
//! every call of an app is checked again against the grants: deny on miss.

use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use baseplate_bundle::{is_ssrf_blocked_ip, validate_egress_host, Access};
use serde::{Deserialize, Serialize};

/// Largest file an app reads or writes through the folder capability.
pub const MAX_FILE: u64 = 16 * 1024 * 1024;

/// One item of access in plain words, for the Allow question and for refusals.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccessItem {
    Folder(String),
    Port(u16),
    Egress(String),
}

impl std::fmt::Display for AccessItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccessItem::Folder(name) => write!(f, "folder {name}"),
            AccessItem::Port(port) => write!(f, "local network port {port}"),
            AccessItem::Egress(host) => write!(f, "outbound HTTPS host {host}"),
        }
    }
}

impl std::str::FromStr for AccessItem {
    type Err = String;

    /// `folder:<name>`, `port:<number>` or `egress:<host>`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once(':') {
            Some(("folder", name)) if !name.is_empty() => Ok(AccessItem::Folder(name.to_string())),
            Some(("port", port)) => port
                .parse::<u16>()
                .map(AccessItem::Port)
                .map_err(|_| format!("{port} is no port number")),
            Some(("egress", host)) => validate_egress_host(host)
                .map(AccessItem::Egress)
                .map_err(|e| e.to_string()),
            _ => Err(format!(
                "{s} is neither folder:<name>, port:<number> nor egress:<host>"
            )),
        }
    }
}

/// What the user granted to one app.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grants {
    #[serde(default)]
    pub folders: Vec<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub egress: Vec<String>,
}

impl Grants {
    /// Grants from the items the user allowed.
    pub fn from_items(items: &[AccessItem]) -> Self {
        let mut grants = Grants::default();
        for item in items {
            match item {
                AccessItem::Folder(name) => {
                    if !grants.folders.contains(name) {
                        grants.folders.push(name.clone());
                    }
                }
                AccessItem::Port(port) => grants.port = Some(*port),
                AccessItem::Egress(host) => {
                    if let Ok(canon) = validate_egress_host(host) {
                        if !grants.egress.contains(&canon) {
                            grants.egress.push(canon);
                        }
                    }
                }
            }
        }
        grants.folders.sort();
        grants.egress.sort();
        grants
    }

    /// Keep only what the app asked for, so a grant never widens beyond the manifest.
    pub fn narrowed_to(&self, asked: &Access) -> Self {
        let asked_egress: Vec<String> = asked
            .egress
            .iter()
            .filter_map(|h| validate_egress_host(h).ok())
            .collect();
        Grants {
            folders: self
                .folders
                .iter()
                .filter(|f| asked.folders.contains(f))
                .cloned()
                .collect(),
            port: self.port.filter(|p| asked.port == Some(*p)),
            egress: self
                .egress
                .iter()
                .filter_map(|h| validate_egress_host(h).ok())
                .filter(|h| asked_egress.contains(h))
                .collect(),
        }
    }
}

/// Every item the app asks for that is not granted. Empty means the app may be added.
pub fn missing(asked: &Access, granted: &Grants) -> Vec<AccessItem> {
    let mut missing: Vec<AccessItem> = asked
        .folders
        .iter()
        .filter(|f| !granted.folders.contains(f))
        .map(|f| AccessItem::Folder(f.clone()))
        .collect();
    if let Some(port) = asked.port {
        if granted.port != Some(port) {
            missing.push(AccessItem::Port(port));
        }
    }
    for host in &asked.egress {
        let canon = validate_egress_host(host).unwrap_or_else(|_| host.to_ascii_lowercase());
        if !granted
            .egress
            .iter()
            .any(|g| g.eq_ignore_ascii_case(&canon))
        {
            missing.push(AccessItem::Egress(canon));
        }
    }
    missing.sort();
    missing
}

/// Every item the app asks for, for the Allow question.
pub fn asked_items(asked: &Access) -> Vec<AccessItem> {
    let mut items: Vec<AccessItem> = asked
        .folders
        .iter()
        .map(|f| AccessItem::Folder(f.clone()))
        .collect();
    if let Some(port) = asked.port {
        items.push(AccessItem::Port(port));
    }
    for host in &asked.egress {
        let canon = validate_egress_host(host).unwrap_or_else(|_| host.to_ascii_lowercase());
        items.push(AccessItem::Egress(canon));
    }
    items
}

/// The outbound HTTPS egress capability of one running app or Base Nodelet.
///
/// Enforces strict SSRF DENY on miss: wildcards, loopback, RFC 1918 private networks,
/// link-local metadata addresses, IPv6-mapped IPv4 literals, non-HTTPS URLs and any
/// host absent from the granted allowlist are deterministically refused.
#[derive(Debug, Clone)]
pub struct EgressGate {
    granted: Vec<String>,
}

impl EgressGate {
    pub fn new(grants: &Grants) -> Self {
        let mut granted: Vec<String> = grants
            .egress
            .iter()
            .filter_map(|h| validate_egress_host(h).ok())
            .collect();
        granted.sort();
        granted.dedup();
        Self { granted }
    }

    pub fn granted_hosts(&self) -> &[String] {
        &self.granted
    }

    /// Validate a destination hostname against SSRF rules and granted egress hosts.
    pub fn check_host(&self, host: &str) -> Result<String, String> {
        let canon = validate_egress_host(host).map_err(|e| format!("ssrf denied: {e}"))?;
        if !self.granted.iter().any(|g| g == &canon) {
            return Err(format!(
                "outbound HTTPS host {canon} is not granted to this app"
            ));
        }
        Ok(canon)
    }

    /// Validate a resolved destination IP against SSRF blocks before dialing.
    pub fn check_resolved_ip(&self, ip: std::net::IpAddr) -> Result<(), String> {
        if is_ssrf_blocked_ip(ip) {
            return Err(format!(
                "ssrf denied: resolved address {ip} is loopback, private or link-local"
            ));
        }
        Ok(())
    }

    /// Parse and validate an `https://` URL against SSRF rules and granted egress hosts.
    pub fn check_url(&self, url: &str) -> Result<String, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("ssrf denied: URL {url:?} must use https:// scheme"))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err("ssrf denied: URL is missing host authority".into());
        }
        if authority.contains('@') {
            return Err(format!(
                "ssrf denied: URL authority {authority:?} must not contain userinfo"
            ));
        }
        if authority.starts_with('[') || authority.contains(']') {
            return Err(format!(
                "ssrf denied: raw IPv6 literal in URL {url:?} is refused"
            ));
        }
        let host = match authority.split_once(':') {
            Some((h, port)) => {
                let parsed: u16 = port
                    .parse()
                    .map_err(|_| format!("ssrf denied: URL port {port:?} is invalid"))?;
                if parsed != 443 {
                    return Err(format!(
                        "ssrf denied: non-443 HTTPS port {parsed} is refused"
                    ));
                }
                h
            }
            None => authority,
        };
        self.check_host(host)
    }
}

/// The folder capability of one running app. Folders live under `root/<folder>`.
#[derive(Debug, Clone)]
pub struct FolderGate {
    root: PathBuf,
    granted: Vec<String>,
}

impl FolderGate {
    pub fn new(root: impl Into<PathBuf>, grants: &Grants) -> Self {
        Self {
            root: root.into(),
            granted: grants.folders.clone(),
        }
    }

    /// The real path of `path` inside the granted folder `folder`. Deny on miss: an ungranted
    /// folder, an empty, absolute or parent path and a path through a symbolic link are refused.
    pub fn resolve(&self, folder: &str, path: &str) -> Result<PathBuf, String> {
        if !self.granted.iter().any(|g| g == folder) {
            return Err(format!("folder {folder} is not granted to this app"));
        }
        let rel = Path::new(path);
        if path.is_empty() || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(format!("path {path:?} must stay inside folder {folder}"));
        }
        let base = self.root.join(folder);
        let mut current = base.clone();
        for part in rel.components() {
            current.push(part);
            if let Ok(meta) = fs::symlink_metadata(&current) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "path {path:?} goes through a link, which is refused"
                    ));
                }
            }
        }
        Ok(current)
    }

    pub fn read(&self, folder: &str, path: &str) -> Result<Vec<u8>, String> {
        let file = self.resolve(folder, path)?;
        let meta =
            fs::metadata(&file).map_err(|_| format!("{path} does not exist in folder {folder}"))?;
        if !meta.is_file() {
            return Err(format!("{path} is no file"));
        }
        if meta.len() > MAX_FILE {
            return Err(format!("{path} is larger than {MAX_FILE} bytes"));
        }
        fs::read(&file).map_err(|e| format!("{path} cannot be read: {e}"))
    }

    pub fn write(&self, folder: &str, path: &str, data: &[u8]) -> Result<(), String> {
        if data.len() as u64 > MAX_FILE {
            return Err(format!("the data is larger than {MAX_FILE} bytes"));
        }
        let file = self.resolve(folder, path)?;
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("folder for {path} cannot be made: {e}"))?;
        }
        static WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file_name = file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("data");
        let tmp = file.with_file_name(format!(
            ".{file_name}.{}.{seq}.baseplate-tmp",
            std::process::id()
        ));
        let write_res = (|| -> std::io::Result<()> {
            let mut out = fs::File::create(&tmp)?;
            out.write_all(data)?;
            out.sync_all()?;
            drop(out);
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(format!("{path} cannot be written: {e}"));
        }
        if let Err(e) = fs::rename(&tmp, &file) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("{path} cannot be written: {e}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access() -> Access {
        Access {
            folders: vec!["data".into(), "exports".into()],
            port: Some(8410),
            egress: vec!["api.hubapi.com".into()],
        }
    }

    #[test]
    fn every_asked_item_must_be_granted() {
        let all = Grants::from_items(&[
            AccessItem::Folder("data".into()),
            AccessItem::Folder("exports".into()),
            AccessItem::Port(8410),
            AccessItem::Egress("api.hubapi.com".into()),
        ]);
        assert!(missing(&access(), &all).is_empty());
        let part = Grants::from_items(&[AccessItem::Folder("data".into())]);
        assert_eq!(
            missing(&access(), &part),
            vec![
                AccessItem::Folder("exports".into()),
                AccessItem::Port(8410),
                AccessItem::Egress("api.hubapi.com".into()),
            ]
        );
    }

    #[test]
    fn grants_never_widen() {
        let wide = Grants::from_items(&[
            AccessItem::Folder("data".into()),
            AccessItem::Folder("home".into()),
        ]);
        assert_eq!(
            wide.narrowed_to(&access()).folders,
            vec!["data".to_string()]
        );
    }

    #[test]
    fn folder_gate_denies_on_miss() {
        let dir = tempfile::tempdir().unwrap();
        let gate = FolderGate::new(
            dir.path(),
            &Grants::from_items(&[AccessItem::Folder("data".into())]),
        );
        gate.write("data", "a/note.txt", b"hi").unwrap();
        assert_eq!(gate.read("data", "a/note.txt").unwrap(), b"hi");
        assert!(gate
            .read("secrets", "x")
            .unwrap_err()
            .contains("not granted"));
        assert!(gate.read("data", "../grants.toml").is_err());
        assert!(gate.read("data", "/etc/passwd").is_err());
        assert!(gate.read("data", "").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn folder_gate_refuses_links() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"s").unwrap();
        fs::create_dir_all(dir.path().join("data")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("data/out")).unwrap();
        let gate = FolderGate::new(
            dir.path(),
            &Grants::from_items(&[AccessItem::Folder("data".into())]),
        );
        assert!(gate
            .read("data", "out/secret")
            .unwrap_err()
            .contains("link"));
    }

    #[test]
    fn access_items_parse() {
        assert_eq!(
            "folder:data".parse::<AccessItem>().unwrap(),
            AccessItem::Folder("data".into())
        );
        assert_eq!(
            "port:8410".parse::<AccessItem>().unwrap(),
            AccessItem::Port(8410)
        );
        assert_eq!(
            "egress:api.hubapi.com".parse::<AccessItem>().unwrap(),
            AccessItem::Egress("api.hubapi.com".into())
        );
        assert_eq!(
            AccessItem::Egress("api.hubapi.com".into()).to_string(),
            "outbound HTTPS host api.hubapi.com"
        );
        assert!("egress:127.0.0.1".parse::<AccessItem>().is_err());
        assert!("egress:*.hubapi.com".parse::<AccessItem>().is_err());
        assert!("egress:::ffff:127.0.0.1".parse::<AccessItem>().is_err());
        assert!("net:all".parse::<AccessItem>().is_err());
    }

    #[test]
    fn egress_gate_denies_ssrf_and_ungranted_hosts() {
        let grants = Grants::from_items(&[AccessItem::Egress("api.hubapi.com".into())]);
        let gate = EgressGate::new(&grants);
        assert_eq!(gate.check_host("api.hubapi.com").unwrap(), "api.hubapi.com");
        assert_eq!(
            gate.check_url("https://api.hubapi.com/crm/v3/objects/contacts")
                .unwrap(),
            "api.hubapi.com"
        );
        assert_eq!(
            gate.check_url("https://api.hubapi.com:443/v1").unwrap(),
            "api.hubapi.com"
        );
        // Ungranted host must be refused.
        assert!(gate
            .check_host("api.stripe.com")
            .unwrap_err()
            .contains("not granted"));
        // SSRF attacks must be refused.
        for bad in [
            "http://api.hubapi.com/v1",
            "https://127.0.0.1/admin",
            "https://localhost/admin",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://172.16.0.1/internal",
            "https://192.168.1.1/internal",
            "https://[::1]/admin",
            "https://[::ffff:127.0.0.1]/admin",
            "https://evil@api.hubapi.com/v1",
            "https://api.hubapi.com:8443/v1",
            "https://*.hubapi.com/v1",
        ] {
            assert!(gate.check_url(bad).is_err(), "expected SSRF DENY on {bad}");
        }
        // Resolved IP checks.
        assert!(gate
            .check_resolved_ip("127.0.0.1".parse().unwrap())
            .is_err());
        assert!(gate.check_resolved_ip("10.1.2.3".parse().unwrap()).is_err());
        assert!(gate
            .check_resolved_ip("169.254.169.254".parse().unwrap())
            .is_err());
        assert!(gate
            .check_resolved_ip("::ffff:127.0.0.1".parse().unwrap())
            .is_err());
        assert!(gate
            .check_resolved_ip("104.16.132.229".parse().unwrap())
            .is_ok());
    }

    #[test]
    fn folder_write_closes_temp_handle_and_overwrites_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let grants = Grants::from_items(&[AccessItem::Folder("data".into())]);
        let gate = FolderGate::new(dir.path(), &grants);
        gate.write("data", "state.bin", b"first-payload").unwrap();
        gate.write("data", "state.bin", b"second-payload-longer")
            .unwrap();
        assert_eq!(
            gate.read("data", "state.bin").unwrap(),
            b"second-payload-longer"
        );
        let leftovers: Vec<_> = fs::read_dir(dir.path().join("data"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains(".baseplate-tmp")
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");
    }
}
