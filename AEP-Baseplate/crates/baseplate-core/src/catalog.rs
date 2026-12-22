//! Built-in Verified Official New Lisbon Agency Application Catalog (BASEPLATE-202).
//!
//! Serves strictly the published, SHA-256-pinned, ML-DSA-65-signed official New Lisbon Agency
//! `.nlab` applications so users can install official apps with one click straight into the
//! plain-word Allow screen without ever hunting for or uploading `.pub` files.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{CoreError, Home, OFFICIAL_PUBLISHER_KEY_ID};

const MAX_CATALOG_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;
const CATALOG_TIMEOUT_SECS: u64 = 15;

/// One SHA-256-pinned official New Lisbon Agency `.nlab` application in the verified catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OfficialCatalogApp {
    pub id: &'static str,
    pub name: &'static str,
    pub version: &'static str,
    pub filename: &'static str,
    pub download_url: &'static str,
    pub sha256: &'static str,
    pub publisher: &'static str,
    pub key_id: &'static str,
    pub summary: &'static str,
    pub kind: &'static str,
}

/// Strictly published official New Lisbon Agency `.nlab` applications hosted at
/// `https://aep.newlisbon.agency/baseplate/`. Every bundle is verified by BOTH pinned SHA-256
/// and embedded ML-DSA-65 key `245e15386ed29f18` before entering the plain-word Allow screen.
pub const OFFICIAL_APP_CATALOG: &[OfficialCatalogApp] = &[
    OfficialCatalogApp {
        id: "aep",
        name: "AEP 2.9 Governance Console",
        version: "2.9.0",
        filename: "aep-2.9.0.nlab",
        download_url: "https://aep.newlisbon.agency/baseplate/aep-2.9.0.nlab",
        sha256: "afdf8062eb60c4d7601b255e72ea58c9a29d118a2d70451bb049d1f19cbe1427",
        publisher: "New Lisbon Agency",
        key_id: OFFICIAL_PUBLISHER_KEY_ID,
        summary: "Standalone AEP 2.9 Verdict Console enforcing all 15 default Validation Walls inside Baseplate.",
        kind: "app",
    },
    OfficialCatalogApp {
        id: "receipt-verifier",
        name: "Receipt Verifier",
        version: "0.1.0",
        filename: "receipt-verifier-0.1.0.nlab",
        download_url: "https://aep.newlisbon.agency/baseplate/receipt-verifier-0.1.0.nlab",
        sha256: "370b738910cb036e1d24c5e2a6c21b4cad3c777bdd4eb3021c37a70ed9791e75",
        publisher: "New Lisbon Agency",
        key_id: OFFICIAL_PUBLISHER_KEY_ID,
        summary: "Pure-Rust FIPS 180-4 SHA-256 evidence receipt hash-chain verifier running isolated in Wasmtime.",
        kind: "app",
    },
];

/// Look up one official catalog application by ID.
pub fn find_official_app(id: &str) -> Option<&'static OfficialCatalogApp> {
    let clean = id.trim();
    OFFICIAL_APP_CATALOG
        .iter()
        .find(|app| app.id.eq_ignore_ascii_case(clean))
}

/// Render the verified Official App Catalog JSON snapshot enriched with live install state.
pub fn official_catalog_json(home: &Home) -> Value {
    let installed_names: Vec<String> = home
        .list()
        .map(|apps| apps.into_iter().map(|a| a.name).collect())
        .unwrap_or_default();
    let official_key_trusted = home
        .trusted()
        .map(|keys| {
            keys.iter()
                .any(|k| crate::is_official_publisher_key_id(&k.key_id()))
        })
        .unwrap_or(false);

    let apps: Vec<Value> = OFFICIAL_APP_CATALOG
        .iter()
        .map(|app| {
            let installed = installed_names
                .iter()
                .any(|name| name.eq_ignore_ascii_case(app.id));
            json!({
                "id": app.id,
                "name": app.name,
                "version": app.version,
                "filename": app.filename,
                "download_url": app.download_url,
                "sha256": app.sha256,
                "publisher": app.publisher,
                "key_id": app.key_id,
                "summary": app.summary,
                "kind": app.kind,
                "verified_official": true,
                "installed": installed,
            })
        })
        .collect();

    json!({
        "official_publisher_key_id": OFFICIAL_PUBLISHER_KEY_ID,
        "official_key_trusted": official_key_trusted,
        "manual_pub_required": false,
        "apps": apps,
    })
}

/// Validate a catalog download URL: strictly `https://` with valid host and path (`DENY on miss`).
pub fn validate_catalog_download_url(raw: &str) -> Result<(String, u16, String), CoreError> {
    let url = raw.trim();
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        CoreError::Io(format!(
            "DENY on miss: official catalog download requires https:// URL, got {url:?}"
        ))
    })?;
    if rest.is_empty() || rest.contains('\r') || rest.contains('\n') || rest.contains('\0') {
        return Err(CoreError::Io(
            "DENY on miss: malformed official catalog URL".into(),
        ));
    }
    let (authority, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(CoreError::Io(
            "DENY on miss: invalid official catalog authority".into(),
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            let port_num: u16 = p.parse().map_err(|_| {
                CoreError::Io("DENY on miss: invalid port in official catalog URL".into())
            })?;
            (h.to_string(), port_num)
        }
        _ => (authority.to_string(), 443u16),
    };
    if host.is_empty() || host.contains(' ') {
        return Err(CoreError::Io(
            "DENY on miss: invalid host in official catalog URL".into(),
        ));
    }
    Ok((host, port, path_part))
}

/// Verify raw bundle bytes against the expected lowercase hex SHA-256 before staging (`DENY on miss`).
pub fn verify_bundle_sha256(bytes: &[u8], expected_sha256: &str) -> Result<(), CoreError> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_CATALOG_BUNDLE_BYTES {
        return Err(CoreError::Io(format!(
            "DENY on miss: official catalog bundle size {} out of bounds",
            bytes.len()
        )));
    }
    let actual = hex::encode(Sha256::digest(bytes));
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(CoreError::Io(format!(
            "DENY on miss: official catalog SHA-256 mismatch (expected {expected_sha256}, got {actual})"
        )));
    }
    Ok(())
}

/// Fetch and SHA-256 verify an official New Lisbon Agency `.nlab` bundle.
///
/// Uses `BASEPLATE_OFFICIAL_CATALOG_DIR` when explicitly configured for offline/local
/// verification; otherwise downloads over verified `rustls` TLS 1.2/1.3 from
/// `https://aep.newlisbon.agency/baseplate/`. Verifies pinned SHA-256 before returning bytes.
pub fn fetch_verified_official_bundle(
    app_id: &str,
) -> Result<(&'static OfficialCatalogApp, Vec<u8>), CoreError> {
    let app = find_official_app(app_id).ok_or_else(|| {
        CoreError::Io(format!(
            "DENY on miss: unknown official catalog app id {app_id:?}"
        ))
    })?;

    let bytes = if let Ok(dir) = std::env::var("BASEPLATE_OFFICIAL_CATALOG_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            read_local_catalog_bundle(Path::new(trimmed), app.filename)?
        } else {
            download_https_bundle(app.download_url)?
        }
    } else if let Ok(base_override) = std::env::var("BASEPLATE_OFFICIAL_CATALOG_BASE_URL") {
        let trimmed = base_override.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            let full = format!("{trimmed}/{}", app.filename);
            download_https_bundle(&full)?
        } else {
            download_https_bundle(app.download_url)?
        }
    } else {
        download_https_bundle(app.download_url)?
    };

    verify_bundle_sha256(&bytes, app.sha256)?;
    Ok((app, bytes))
}

fn read_local_catalog_bundle(dir: &Path, filename: &str) -> Result<Vec<u8>, CoreError> {
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return Err(CoreError::Io(
            "DENY on miss: unsafe catalog filename".into(),
        ));
    }
    let path = dir.join(filename);
    let meta = std::fs::symlink_metadata(&path).map_err(|e| {
        CoreError::Io(format!(
            "DENY on miss: cannot stat local official bundle {}: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CoreError::Io(format!(
            "DENY on miss: local official bundle {} must be a regular non-symlink file",
            path.display()
        )));
    }
    if meta.len() > MAX_CATALOG_BUNDLE_BYTES {
        return Err(CoreError::Io(
            "DENY on miss: local official bundle exceeds size limit".into(),
        ));
    }
    std::fs::read(&path).map_err(|e| {
        CoreError::Io(format!(
            "DENY on miss: failed reading local official bundle {}: {e}",
            path.display()
        ))
    })
}

fn download_https_bundle(url: &str) -> Result<Vec<u8>, CoreError> {
    let (host, port, path) = validate_catalog_download_url(url)?;

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Io(format!("TLS configuration failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| CoreError::Io(format!("DENY on miss: invalid TLS host {host:?}")))?;

    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| CoreError::Io(format!("DNS resolution failed for {host}: {e}")))?
        .next()
        .ok_or_else(|| CoreError::Io(format!("no IP address resolved for {host}")))?;

    let timeout = Duration::from_secs(CATALOG_TIMEOUT_SECS);
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| CoreError::Io(format!("HTTPS connect to {host}:{port} failed: {e}")))?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|e| CoreError::Io(format!("set_read_timeout failed: {e}")))?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|e| CoreError::Io(format!("set_write_timeout failed: {e}")))?;

    let conn = ClientConnection::new(Arc::new(tls_cfg), server_name)
        .map_err(|e| CoreError::Io(format!("TLS handshake setup failed: {e}")))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let host_hdr = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: AEP-Baseplate/{}\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    tls.write_all(req.as_bytes())
        .map_err(|e| CoreError::Io(format!("HTTPS request write failed: {e}")))?;
    tls.flush()
        .map_err(|e| CoreError::Io(format!("HTTPS request flush failed: {e}")))?;

    let mut raw = Vec::new();
    let mut limited = tls.take(MAX_CATALOG_BUNDLE_BYTES + 65_536);
    match limited.read_to_end(&mut raw) {
        Ok(_) => {}
        Err(e)
            if e.kind() == ErrorKind::UnexpectedEof && raw.windows(4).any(|w| w == b"\r\n\r\n") => {
        }
        Err(e) => {
            return Err(CoreError::Io(format!(
                "HTTPS download failed for {url}: {e}"
            )))
        }
    }

    parse_http_binary_response(&raw, url)
}

fn parse_http_binary_response(raw: &[u8], url: &str) -> Result<Vec<u8>, CoreError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| CoreError::Io(format!("incomplete HTTP response from {url}")))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| CoreError::Io(format!("non-UTF-8 HTTP headers from {url}")))?;
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        return Err(CoreError::Io(format!(
            "DENY on miss: official catalog download {url} returned HTTP {status}"
        )));
    }
    let body = &raw[split + 4..];
    let is_chunked = head.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });
    if is_chunked {
        decode_chunked_body(body)
    } else {
        Ok(body.to_vec())
    }
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` binary payload within the 64 MiB safety cap.
pub fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(CoreError::Io("malformed chunked HTTP response".into()));
        };
        let size_str = std::str::from_utf8(&input[..pos])
            .map_err(|_| CoreError::Io("invalid UTF-8 chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| CoreError::Io(format!("invalid hex chunk size {size_str:?}")))?;
        input = &input[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len + 2 {
            return Err(CoreError::Io("truncated chunked HTTP body".into()));
        }
        if (out.len() + chunk_len) as u64 > MAX_CATALOG_BUNDLE_BYTES {
            return Err(CoreError::Io(
                "DENY on miss: chunked official bundle exceeds size limit".into(),
            ));
        }
        out.extend_from_slice(&input[..chunk_len]);
        if &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(CoreError::Io("missing CRLF after HTTP chunk".into()));
        }
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}
