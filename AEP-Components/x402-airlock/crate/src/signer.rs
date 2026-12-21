//! Isolated host payment signer trait and `SO_PEERCRED` Unix-domain-socket client.
//!
//! Wallet private keys remain strictly outside the gVisor CAW guest sandbox. Every secret buffer
//! zeroizes on drop and omits raw bytes from `Debug` output. Zero `unsafe` code is used: peer
//! credential verification uses Tokio's safe `UnixStream::peer_cred()` (`SO_PEERCRED` on Linux).

use crate::AirlockError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum wire frame size exchanged with the local isolated host signer socket (16 KiB).
pub const MAX_SIGNER_FRAME_BYTES: usize = 16_384;

/// Default connect/read/write timeout for isolated Unix socket signer IPC (5 s).
pub const DEFAULT_SIGNER_TIMEOUT_MS: u64 = 5_000;

/// Zeroized byte buffer for sensitive signing tokens or signature material (`ZeroizeOnDrop`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretSignBuffer(Vec<u8>);

impl SecretSignBuffer {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretSignBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretSignBuffer([REDACTED])")
    }
}

impl Zeroize for SecretSignBuffer {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretSignBuffer {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretSignBuffer {}

/// Signing request dispatched strictly AFTER collect-all Admit and atomic SQLite nonce locking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentSignRequest {
    pub agent_id: String,
    pub session_id: String,
    pub chain_id: String,
    pub asset: String,
    pub pay_to: String,
    pub amount_atomic: String,
    pub auth_nonce: String,
    pub valid_before_unix: u64,
    pub canonical_binding_sha256: String,
    pub admit_receipt_digest: String,
    pub authorization_kind: String,
}

impl PaymentSignRequest {
    pub fn validate(&self) -> Result<(), AirlockError> {
        if self.agent_id.trim().is_empty()
            || self.chain_id.trim().is_empty()
            || self.asset.trim().is_empty()
            || self.pay_to.trim().is_empty()
            || self.auth_nonce.trim().is_empty()
            || self.admit_receipt_digest.trim().is_empty()
            || self.canonical_binding_sha256.trim().is_empty()
        {
            return Err(AirlockError::SignerDenied(String::from(
                "incomplete PaymentSignRequest refused (DENY on miss)",
            )));
        }
        Ok(())
    }
}

/// Wire reply returned by the isolated host signer.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedPaymentPayload {
    pub payer_wallet: String,
    pub auth_nonce: String,
    pub authorization_kind: String,
    pub payload: Value,
    pub raw_signature: SecretSignBuffer,
}

impl fmt::Debug for SignedPaymentPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedPaymentPayload")
            .field("payer_wallet", &self.payer_wallet)
            .field("auth_nonce", &self.auth_nonce)
            .field("authorization_kind", &self.authorization_kind)
            .field("raw_signature", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignerWireResponse {
    ok: bool,
    #[serde(default)]
    payer_wallet: String,
    #[serde(default)]
    auth_nonce: String,
    #[serde(default)]
    authorization_kind: String,
    #[serde(default)]
    payload: Value,
    #[serde(default)]
    signature_hex: String,
    #[serde(default)]
    error: Option<String>,
}

/// Host-isolated payment signer boundary. Implementations MUST live outside any gVisor CAW guest.
pub trait IsolatedPaymentSigner: Send + Sync {
    /// Returns true only when wallet private keys are isolated outside the gVisor CAW sandbox.
    fn is_isolated_outside_caw(&self) -> bool;

    /// Sign an already-admitted and nonce-locked x402 v2 payment request.
    fn sign_payment(
        &self,
        request: &PaymentSignRequest,
    ) -> Result<SignedPaymentPayload, AirlockError>;
}

/// Configuration for [`UnixSocketSigner`].
#[derive(Debug, Clone)]
pub struct UnixSocketSignerConfig {
    pub socket_path: PathBuf,
    /// When `Some(uid)`, peer `SO_PEERCRED` UID must equal `uid` (`DENY on miss`).
    pub expected_peer_uid: Option<u32>,
    /// Optional peer `SO_PEERCRED` GID pin.
    pub expected_peer_gid: Option<u32>,
    pub timeout_ms: u64,
    pub isolated_outside_caw: bool,
}

impl UnixSocketSignerConfig {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            expected_peer_uid: None,
            expected_peer_gid: None,
            timeout_ms: DEFAULT_SIGNER_TIMEOUT_MS,
            isolated_outside_caw: true,
        }
    }
}

/// Host-side `SO_PEERCRED` Unix-domain-socket signer client (`ZeroizeOnDrop` on returned material).
#[derive(Debug, Clone)]
pub struct UnixSocketSigner {
    config: UnixSocketSignerConfig,
}

impl UnixSocketSigner {
    pub fn new(config: UnixSocketSignerConfig) -> Self {
        Self { config }
    }

    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    fn verify_socket_path(&self) -> Result<(), AirlockError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            let meta = std::fs::symlink_metadata(&self.config.socket_path).map_err(|e| {
                AirlockError::SignerDenied(format!(
                    "signer socket '{}' unreachable: {e}",
                    self.config.socket_path.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(AirlockError::SignerDenied(String::from(
                    "signer path must be a non-symlink Unix domain socket",
                )));
            }
            if meta.permissions().mode() & 0o002 != 0 {
                return Err(AirlockError::SignerDenied(String::from(
                    "world-writable signer socket refused",
                )));
            }
            if let Some(parent) = self.config.socket_path.parent() {
                if let Ok(pmeta) = std::fs::metadata(parent) {
                    if pmeta.permissions().mode() & 0o002 != 0 {
                        return Err(AirlockError::SignerDenied(String::from(
                            "world-writable signer socket parent refused",
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Async signing round-trip over Unix domain socket verifying `SO_PEERCRED` peer credentials.
    #[cfg(unix)]
    pub async fn sign_payment_async(
        &self,
        request: &PaymentSignRequest,
    ) -> Result<SignedPaymentPayload, AirlockError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        request.validate()?;
        if !self.config.isolated_outside_caw {
            return Err(AirlockError::SignerDenied(String::from(
                "signer is not marked isolated outside CAW",
            )));
        }
        self.verify_socket_path()?;

        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));
        let mut stream =
            tokio::time::timeout(timeout, UnixStream::connect(&self.config.socket_path))
                .await
                .map_err(|_| AirlockError::SignerDenied(String::from("signer connect timeout")))?
                .map_err(|e| AirlockError::SignerDenied(format!("signer connect failed: {e}")))?;

        let cred = stream.peer_cred().map_err(|e| {
            AirlockError::SignerDenied(format!("SO_PEERCRED peer_cred failed: {e}"))
        })?;
        if let Some(want_uid) = self.config.expected_peer_uid {
            if cred.uid() != want_uid {
                return Err(AirlockError::SignerDenied(format!(
                    "SO_PEERCRED uid mismatch: peer {} != expected {}",
                    cred.uid(),
                    want_uid
                )));
            }
        }
        if let Some(want_gid) = self.config.expected_peer_gid {
            if cred.gid() != want_gid {
                return Err(AirlockError::SignerDenied(format!(
                    "SO_PEERCRED gid mismatch: peer {} != expected {}",
                    cred.gid(),
                    want_gid
                )));
            }
        }

        let req_bytes = serde_json::to_vec(request)
            .map_err(|e| AirlockError::SignerDenied(format!("serialize sign request: {e}")))?;
        if req_bytes.len() > MAX_SIGNER_FRAME_BYTES {
            return Err(AirlockError::SignerDenied(String::from(
                "sign request exceeds 16 KiB frame cap",
            )));
        }
        let req_len = u32::try_from(req_bytes.len()).map_err(|_| {
            AirlockError::SignerDenied(String::from("sign request length overflow"))
        })?;

        tokio::time::timeout(timeout, async {
            stream.write_all(&req_len.to_be_bytes()).await?;
            stream.write_all(&req_bytes).await?;
            stream.flush().await?;

            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await?;
            let resp_len = u32::from_be_bytes(len_buf) as usize;
            if resp_len == 0 || resp_len > MAX_SIGNER_FRAME_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "signer reply frame length out of bounds",
                ));
            }
            let mut resp_buf = vec![0u8; resp_len];
            stream.read_exact(&mut resp_buf).await?;
            Ok::<Vec<u8>, std::io::Error>(resp_buf)
        })
        .await
        .map_err(|_| AirlockError::SignerDenied(String::from("signer IPC timeout")))?
        .map_err(|e| AirlockError::SignerDenied(format!("signer IPC error: {e}")))
        .and_then(|mut resp_buf| {
            let parsed = serde_json::from_slice::<SignerWireResponse>(&resp_buf)
                .map_err(|e| AirlockError::SignerDenied(format!("invalid signer JSON: {e}")));
            resp_buf.zeroize();
            let mut reply = parsed?;
            if !reply.ok {
                let err = reply
                    .error
                    .unwrap_or_else(|| String::from("host signer denied request"));
                reply.signature_hex.zeroize();
                return Err(AirlockError::SignerDenied(err));
            }
            if reply.payer_wallet.trim().is_empty() || reply.auth_nonce != request.auth_nonce {
                reply.signature_hex.zeroize();
                return Err(AirlockError::SignerDenied(String::from(
                    "signer reply missing payer_wallet or auth_nonce mismatch",
                )));
            }
            let raw_sig = SecretSignBuffer::new(reply.signature_hex.as_bytes().to_vec());
            reply.signature_hex.zeroize();
            Ok(SignedPaymentPayload {
                payer_wallet: reply.payer_wallet,
                auth_nonce: reply.auth_nonce,
                authorization_kind: if reply.authorization_kind.trim().is_empty() {
                    request.authorization_kind.clone()
                } else {
                    reply.authorization_kind
                },
                payload: reply.payload,
                raw_signature: raw_sig,
            })
        })
    }

    #[cfg(not(unix))]
    pub async fn sign_payment_async(
        &self,
        _request: &PaymentSignRequest,
    ) -> Result<SignedPaymentPayload, AirlockError> {
        Err(AirlockError::SignerDenied(String::from(
            "UnixSocketSigner requires Unix domain sockets",
        )))
    }
}

impl IsolatedPaymentSigner for UnixSocketSigner {
    fn is_isolated_outside_caw(&self) -> bool {
        self.config.isolated_outside_caw
    }

    fn sign_payment(
        &self,
        request: &PaymentSignRequest,
    ) -> Result<SignedPaymentPayload, AirlockError> {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let cloned = self.clone();
            let req = request.clone();
            std::thread::spawn(move || handle.block_on(cloned.sign_payment_async(&req)))
                .join()
                .map_err(|_| AirlockError::SignerDenied(String::from("signer join error")))?
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| AirlockError::SignerDenied(format!("runtime init: {e}")))?;
            rt.block_on(self.sign_payment_async(request))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn unix_socket_signer_verifies_peer_cred_and_zeroizes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("host-signer.sock");
        let listener = UnixListener::bind(&sock).expect("bind unix socket");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let cred = stream.peer_cred().expect("server peer_cred");
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await.expect("read len");
            let n = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; n];
            stream.read_exact(&mut body).await.expect("read req");
            let req: PaymentSignRequest = serde_json::from_slice(&body).expect("parse req");
            let reply = serde_json::to_vec(&json!({
                "ok": true,
                "payer_wallet": "0x222233334444555566667777888899990000ccdd",
                "auth_nonce": req.auth_nonce,
                "authorization_kind": "eip3009",
                "payload": { "signature": "0xdeadbeef", "uid": cred.uid() },
                "signature_hex": "deadbeef"
            }))
            .expect("reply json");
            let rlen = u32::try_from(reply.len()).expect("len").to_be_bytes();
            stream.write_all(&rlen).await.expect("write len");
            stream.write_all(&reply).await.expect("write body");
            cred.uid()
        });

        // Probe the current UID from the socket peer cred test helper.
        let cfg = UnixSocketSignerConfig::new(&sock);
        let signer = UnixSocketSigner::new(cfg);
        assert!(signer.is_isolated_outside_caw());

        let req = PaymentSignRequest {
            agent_id: String::from("agent-1"),
            session_id: String::from("sess-1"),
            chain_id: String::from("eip155:8453"),
            asset: String::from("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            pay_to: String::from("0x111122223333444455556666777788889999aabb"),
            amount_atomic: String::from("10000"),
            auth_nonce: String::from("nonce-001"),
            valid_before_unix: 1_800_000_000,
            canonical_binding_sha256: "a".repeat(64),
            admit_receipt_digest: "b".repeat(64),
            authorization_kind: String::from("eip3009"),
        };
        let signed = signer.sign_payment_async(&req).await.expect("signed");
        let observed_uid = server.await.expect("server join");
        assert_eq!(signed.auth_nonce, "nonce-001");
        assert!(format!("{signed:?}").contains("[REDACTED]"));
        assert!(!format!("{signed:?}").contains("deadbeef"));

        // Wrong expected UID must fail closed with SO_PEERCRED uid mismatch.
        let bad_sock = dir.path().join("host-signer-mismatch.sock");
        let listener2 = UnixListener::bind(&bad_sock).expect("bind2");
        let s2 = tokio::spawn(async move {
            let _ = listener2.accept().await;
        });
        let mut bad_cfg = UnixSocketSignerConfig::new(&bad_sock);
        bad_cfg.expected_peer_uid = Some(observed_uid.wrapping_add(1));
        let bad_signer = UnixSocketSigner::new(bad_cfg);
        let err = bad_signer
            .sign_payment_async(&req)
            .await
            .expect_err("uid mismatch must deny");
        assert!(err.to_string().contains("SO_PEERCRED uid mismatch"));
        let _ = s2.await;
    }
}
