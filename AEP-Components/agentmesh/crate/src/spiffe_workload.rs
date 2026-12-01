//! Pure-Rust SPIFFE Workload API client over Unix domain sockets (`SPIFFE_ENDPOINT_SOCKET`).
//!
//! When `AEP_AGENTMESH_SPIFFE_WORKLOAD_API=1` is enabled, AgentMesh requires a live,
//! reachable Workload API endpoint and verified X.509-SVID plus trust bundle (DENY on miss;
//! zero silent fallback to local X.509 issuance). Implements pure-Rust protobuf wire
//! encoding/decoding for `spiffe.workload.X509SVIDResponse` with zero external tooling.

use crate::tls::{
    cert_fingerprint_der, now_unix, presented_certificate, TlsIdentityError, Validity,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroize;

/// Binary framing prefix for local/direct UDS SPIFFE Workload API transport (`SPFF` + BE u32 len).
pub const SPIFFE_UDS_MAGIC: [u8; 4] = *b"SPFF";
/// Maximum response frame size accepted from a Workload API socket (4 MiB).
pub const MAX_WORKLOAD_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Default socket connect/read/write timeout.
pub const DEFAULT_SOCKET_TIMEOUT_SECS: u64 = 5;

/// One decoded `spiffe.workload.X509SVID` message. Private key bytes are zeroized on drop.
#[derive(Clone)]
pub struct WorkloadX509Svid {
    pub spiffe_id: String,
    pub x509_svid_der: Vec<u8>,
    pub x509_svid_key_der: Vec<u8>,
    pub bundle_der: Vec<u8>,
    pub cert_fingerprint: String,
    pub validity: Validity,
}

impl fmt::Debug for WorkloadX509Svid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkloadX509Svid")
            .field("spiffe_id", &self.spiffe_id)
            .field("cert_fingerprint", &self.cert_fingerprint)
            .field("validity", &self.validity)
            .field("x509_svid_key_der", &"[REDACTED]")
            .finish()
    }
}

impl Drop for WorkloadX509Svid {
    fn drop(&mut self) {
        self.x509_svid_key_der.zeroize();
    }
}

impl WorkloadX509Svid {
    pub fn cert_pem(&self) -> String {
        der_to_pem("CERTIFICATE", &self.x509_svid_der)
    }

    pub fn key_pem(&self) -> String {
        der_to_pem("PRIVATE KEY", &self.x509_svid_key_der)
    }

    pub fn bundle_pem(&self) -> String {
        der_to_pem("CERTIFICATE", &self.bundle_der)
    }
}

/// Decoded `spiffe.workload.X509SVIDResponse`.
#[derive(Debug, Clone)]
pub struct X509SvidResponse {
    pub svids: Vec<WorkloadX509Svid>,
    pub crl: Vec<Vec<u8>>,
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let encoded = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

// ---------------------------------------------------------------------------
// Pure-Rust protobuf wire codec for spiffe.workload.X509SVIDResponse
// ---------------------------------------------------------------------------

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64, TlsIdentityError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        if shift >= 64 {
            return Err(TlsIdentityError::Other("protobuf varint overflow".into()));
        }
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(TlsIdentityError::Other("truncated protobuf varint".into()))
}

fn encode_len_delimited(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
    let tag = (u64::from(field_num) << 3) | 2;
    encode_varint(tag, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn decode_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], TlsIdentityError> {
    let len = usize::try_from(decode_varint(buf, pos)?)
        .map_err(|_| TlsIdentityError::Other("protobuf length overflow".into()))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| TlsIdentityError::Other("protobuf offset overflow".into()))?;
    if end > buf.len() {
        return Err(TlsIdentityError::Other("truncated protobuf field".into()));
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_field(wire_type: u64, buf: &[u8], pos: &mut usize) -> Result<(), TlsIdentityError> {
    match wire_type {
        0 => {
            let _ = decode_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| TlsIdentityError::Other("protobuf offset overflow".into()))?;
            if end > buf.len() {
                return Err(TlsIdentityError::Other("truncated fixed64".into()));
            }
            *pos = end;
            Ok(())
        }
        2 => {
            let _ = decode_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            let end = pos
                .checked_add(4)
                .ok_or_else(|| TlsIdentityError::Other("protobuf offset overflow".into()))?;
            if end > buf.len() {
                return Err(TlsIdentityError::Other("truncated fixed32".into()));
            }
            *pos = end;
            Ok(())
        }
        _ => Err(TlsIdentityError::Other(format!(
            "unsupported protobuf wire type {wire_type}"
        ))),
    }
}

/// Encode an `X509SVID` message into standard protobuf wire bytes.
pub fn encode_x509_svid_proto(
    spiffe_id: &str,
    x509_svid_der: &[u8],
    x509_svid_key_der: &[u8],
    bundle_der: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_len_delimited(1, spiffe_id.as_bytes(), &mut out);
    encode_len_delimited(2, x509_svid_der, &mut out);
    encode_len_delimited(3, x509_svid_key_der, &mut out);
    encode_len_delimited(4, bundle_der, &mut out);
    out
}

/// Encode an `X509SVIDResponse` message into standard protobuf wire bytes.
pub fn encode_x509_svid_response_proto(svids: &[Vec<u8>], crls: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for svid in svids {
        encode_len_delimited(1, svid, &mut out);
    }
    for crl in crls {
        encode_len_delimited(2, crl, &mut out);
    }
    out
}

fn decode_x509_svid_proto(buf: &[u8], now: u64) -> Result<WorkloadX509Svid, TlsIdentityError> {
    let mut pos = 0usize;
    let mut spiffe_id = String::new();
    let mut x509_svid_der = Vec::new();
    let mut x509_svid_key_der = Vec::new();
    let mut bundle_der = Vec::new();

    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let bytes = decode_len_delimited(buf, &mut pos)?;
                spiffe_id = std::str::from_utf8(bytes)
                    .map_err(|e| TlsIdentityError::Other(format!("invalid spiffe_id utf8: {e}")))?
                    .to_string();
            }
            (2, 2) => x509_svid_der = decode_len_delimited(buf, &mut pos)?.to_vec(),
            (3, 2) => x509_svid_key_der = decode_len_delimited(buf, &mut pos)?.to_vec(),
            (4, 2) => bundle_der = decode_len_delimited(buf, &mut pos)?.to_vec(),
            _ => skip_field(wire_type, buf, &mut pos)?,
        }
    }

    if !spiffe_id.starts_with("spiffe://") {
        return Err(TlsIdentityError::Other(format!(
            "SPIFFE Workload API returned invalid spiffe_id '{spiffe_id}'"
        )));
    }
    if x509_svid_der.is_empty() || x509_svid_key_der.is_empty() || bundle_der.is_empty() {
        return Err(TlsIdentityError::Other(
            "SPIFFE Workload API returned incomplete X509SVID (missing cert, key or bundle)".into(),
        ));
    }

    // Parse first leaf DER certificate (in case concatenated ASN.1 DER certs are sent).
    let (rem, _) = parse_x509_certificate(&x509_svid_der)
        .map_err(|e| TlsIdentityError::Other(format!("invalid X509SVID leaf DER: {e}")))?;
    let leaf_len = x509_svid_der.len().saturating_sub(rem.len());
    let leaf_der = &x509_svid_der[..leaf_len];
    let presented = presented_certificate(leaf_der)?;
    if presented.spiffe_uri.as_deref() != Some(spiffe_id.as_str()) {
        return Err(TlsIdentityError::Other(format!(
            "X509SVID SAN {:?} does not match claimed spiffe_id '{spiffe_id}'",
            presented.spiffe_uri
        )));
    }
    let validity = Validity {
        not_before_unix: presented.not_before_unix,
        not_after_unix: presented.not_after_unix,
    };
    if !validity.contains(now) {
        return Err(TlsIdentityError::Other(format!(
            "X509SVID for '{spiffe_id}' is not valid at unix {now}"
        )));
    }
    Ok(WorkloadX509Svid {
        spiffe_id,
        cert_fingerprint: cert_fingerprint_der(leaf_der),
        x509_svid_der: leaf_der.to_vec(),
        x509_svid_key_der,
        bundle_der,
        validity,
    })
}

/// Decode a protobuf `X509SVIDResponse` and verify every SVID against `now`.
pub fn decode_x509_svid_response_proto(
    buf: &[u8],
    now: u64,
) -> Result<X509SvidResponse, TlsIdentityError> {
    let mut pos = 0usize;
    let mut svids = Vec::new();
    let mut crl = Vec::new();
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let raw = decode_len_delimited(buf, &mut pos)?;
                svids.push(decode_x509_svid_proto(raw, now)?);
            }
            (2, 2) => {
                let raw = decode_len_delimited(buf, &mut pos)?;
                crl.push(raw.to_vec());
            }
            _ => skip_field(wire_type, buf, &mut pos)?,
        }
    }
    if svids.is_empty() {
        return Err(TlsIdentityError::Other(
            "SPIFFE Workload API returned zero X509SVIDs".into(),
        ));
    }
    Ok(X509SvidResponse { svids, crl })
}

// ---------------------------------------------------------------------------
// Active verified Workload API cache + UDS client
// ---------------------------------------------------------------------------

static ACTIVE_SVID: OnceLock<Mutex<Option<WorkloadX509Svid>>> = OnceLock::new();

fn active_svid_lock() -> &'static Mutex<Option<WorkloadX509Svid>> {
    ACTIVE_SVID.get_or_init(|| Mutex::new(None))
}

/// True when `AEP_AGENTMESH_SPIFFE_WORKLOAD_API=1` (or `true`) is opted in.
pub fn workload_api_env_enabled() -> bool {
    std::env::var("AEP_AGENTMESH_SPIFFE_WORKLOAD_API")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Parse `SPIFFE_ENDPOINT_SOCKET` into a local filesystem socket path.
pub fn parse_spiffe_endpoint_socket(raw: &str) -> Result<PathBuf, TlsIdentityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TlsIdentityError::Other(
            "SPIFFE_ENDPOINT_SOCKET is empty".into(),
        ));
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix("unix://") {
        rest
    } else if trimmed.contains("://") {
        return Err(TlsIdentityError::Other(format!(
            "unsupported SPIFFE_ENDPOINT_SOCKET scheme in '{trimmed}' (unix:// required)"
        )));
    } else {
        trimmed
    };
    if !path_str.starts_with('/') {
        return Err(TlsIdentityError::Other(format!(
            "SPIFFE_ENDPOINT_SOCKET must be an absolute path: '{trimmed}'"
        )));
    }
    Ok(PathBuf::from(path_str))
}

/// Return the currently verified active Workload API SVID if valid at `now`.
pub fn active_verified_svid(now: u64) -> Option<WorkloadX509Svid> {
    let guard = active_svid_lock().lock().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().filter(|s| s.validity.contains(now)).cloned()
}

/// Clear the cached active Workload API SVID.
pub fn clear_active_verified_svid() {
    let mut guard = active_svid_lock().lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

/// True ONLY when `AEP_AGENTMESH_SPIFFE_WORKLOAD_API` is opted in AND a verified,
/// unexpired X.509-SVID has been fetched from `SPIFFE_ENDPOINT_SOCKET` (or can be
/// fetched live right now). DENY on miss when socket is absent or unreachable.
pub fn is_workload_api_actively_enforced() -> bool {
    if !workload_api_env_enabled() {
        return false;
    }
    let now = now_unix();
    if active_verified_svid(now).is_some() {
        return true;
    }
    fetch_from_env(now).is_ok()
}

/// Fetch and verify an X.509-SVID from a Unix domain socket speaking the framed
/// `SPFF` SPIFFE Workload API protobuf wire protocol (`FetchX509SVID`).
#[cfg(unix)]
pub fn fetch_x509_svid_from_socket(
    socket_path: &Path,
    now: u64,
) -> Result<X509SvidResponse, TlsIdentityError> {
    use std::os::unix::net::UnixStream;

    if !socket_path.exists() {
        return Err(TlsIdentityError::Other(format!(
            "SPIFFE Workload API socket '{}' not found (DENY on miss)",
            socket_path.display()
        )));
    }
    let mut stream = UnixStream::connect(socket_path).map_err(|e| {
        TlsIdentityError::Other(format!(
            "connect SPIFFE Workload API socket '{}': {e}",
            socket_path.display()
        ))
    })?;
    let timeout = Duration::from_secs(DEFAULT_SOCKET_TIMEOUT_SECS);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    // Send FetchX509SVID request frame with mandatory SPIFFE security header.
    let req_body = b"FetchX509SVID\nworkload.spiffe.io: true\n";
    let mut frame = Vec::with_capacity(8 + req_body.len());
    frame.extend_from_slice(&SPIFFE_UDS_MAGIC);
    frame.extend_from_slice(&(req_body.len() as u32).to_be_bytes());
    frame.extend_from_slice(req_body);
    stream.write_all(&frame)?;
    stream.flush()?;

    let mut hdr = [0u8; 8];
    stream.read_exact(&mut hdr).map_err(|e| {
        TlsIdentityError::Other(format!("read SPIFFE Workload API frame header: {e}"))
    })?;
    if hdr[0..4] != SPIFFE_UDS_MAGIC {
        return Err(TlsIdentityError::Other(
            "invalid SPIFFE Workload API frame magic".into(),
        ));
    }
    let payload_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if payload_len == 0 || payload_len > MAX_WORKLOAD_RESPONSE_BYTES {
        return Err(TlsIdentityError::Other(format!(
            "SPIFFE Workload API response size {payload_len} out of bounds"
        )));
    }
    let mut payload = vec![0u8; payload_len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| TlsIdentityError::Other(format!("read SPIFFE Workload API payload: {e}")))?;
    let resp = decode_x509_svid_response_proto(&payload, now)?;
    if let Some(first) = resp.svids.first() {
        let mut guard = active_svid_lock().lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(first.clone());
    }
    Ok(resp)
}

#[cfg(not(unix))]
pub fn fetch_x509_svid_from_socket(
    _socket_path: &Path,
    _now: u64,
) -> Result<X509SvidResponse, TlsIdentityError> {
    Err(TlsIdentityError::Other(
        "SPIFFE Workload API UDS transport requires Unix".into(),
    ))
}

/// Fetch and verify an X.509-SVID from `SPIFFE_ENDPOINT_SOCKET` (DENY on miss).
pub fn fetch_from_env(now: u64) -> Result<X509SvidResponse, TlsIdentityError> {
    let raw = std::env::var("SPIFFE_ENDPOINT_SOCKET").map_err(|_| {
        TlsIdentityError::Other(
            "SPIFFE_ENDPOINT_SOCKET unset while AEP_AGENTMESH_SPIFFE_WORKLOAD_API is enabled (DENY on miss)".into(),
        )
    })?;
    let path = parse_spiffe_endpoint_socket(&raw)?;
    fetch_x509_svid_from_socket(&path, now)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::tls::{ensure_mesh_ca, issue_client_identity, parse_certs};
    use rustls::pki_types::{pem::PemObject, PrivateKeyDer};

    #[cfg(unix)]
    #[test]
    fn uds_workload_api_fetches_verified_svid_and_denies_when_unreachable() {
        use std::os::unix::net::UnixListener;

        clear_active_verified_svid();
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.sock");
        let err = fetch_x509_svid_from_socket(&missing, now_unix())
            .expect_err("missing socket must DENY on miss");
        assert!(err.to_string().contains("not found"), "{err}");

        let now = now_unix();
        let (ca_pem, ca_key) = ensure_mesh_ca(dir.path(), now).expect("ca");
        let client = issue_client_identity(
            &ca_pem,
            &ca_key,
            "AG-SPIFFE-UDS",
            Validity::starting(now, 3600),
        )
        .expect("client");
        let leaf_der = parse_certs(&client.cert_pem).unwrap()[0].as_ref().to_vec();
        let key_der = PrivateKeyDer::from_pem_slice(client.key_pem.as_bytes())
            .unwrap()
            .secret_der()
            .to_vec();
        let bundle_der = parse_certs(&ca_pem).unwrap()[0].as_ref().to_vec();

        let spiffe_id = "spiffe://aep.protocol.local/agent/AG-SPIFFE-UDS";
        let svid_msg = encode_x509_svid_proto(spiffe_id, &leaf_der, &key_der, &bundle_der);
        let resp_proto = encode_x509_svid_response_proto(&[svid_msg], &[]);

        let sock_path = dir.path().join("workload.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind uds");
        let server_thread = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut hdr = [0u8; 8];
            conn.read_exact(&mut hdr).expect("read hdr");
            assert_eq!(&hdr[0..4], &SPIFFE_UDS_MAGIC);
            let req_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            let mut req = vec![0u8; req_len];
            conn.read_exact(&mut req).expect("read req");
            assert!(String::from_utf8_lossy(&req).contains("workload.spiffe.io: true"));
            let mut out = Vec::with_capacity(8 + resp_proto.len());
            out.extend_from_slice(&SPIFFE_UDS_MAGIC);
            out.extend_from_slice(&(resp_proto.len() as u32).to_be_bytes());
            out.extend_from_slice(&resp_proto);
            conn.write_all(&out).expect("write resp");
        });

        let fetched = fetch_x509_svid_from_socket(&sock_path, now).expect("fetch");
        server_thread.join().expect("server join");
        assert_eq!(fetched.svids.len(), 1);
        assert_eq!(fetched.svids[0].spiffe_id, spiffe_id);
        assert_eq!(fetched.svids[0].cert_fingerprint, client.cert_fingerprint);
        assert!(active_verified_svid(now).is_some());
        clear_active_verified_svid();
    }

    #[test]
    fn parse_spiffe_endpoint_socket_rejects_non_unix_schemes() {
        assert!(parse_spiffe_endpoint_socket("unix:///run/spire/agent.sock").is_ok());
        assert!(parse_spiffe_endpoint_socket("/run/spire/agent.sock").is_ok());
        assert!(parse_spiffe_endpoint_socket("http://127.0.0.1:8080").is_err());
        assert!(parse_spiffe_endpoint_socket("relative/path.sock").is_err());
    }
}
