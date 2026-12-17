use super::*;

/// Crash-safe atomic `0600` PEM write: creates `0700` parent, writes a `0600` sibling
/// temp file, `sync_all`, sets `0600` explicitly, atomically renames into `path` and
/// syncs the parent directory.
pub(crate) fn write_secret_pem(path: &Path, pem: &str) -> Result<(), TlsIdentityError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| TlsIdentityError::Other(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| TlsIdentityError::Other(format!("chmod 0700 parent failed: {e}")))?;
        }
    }
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp_name = format!(".{file_name}.{}.tmp", hex::encode(nonce));
    let tmp_path = match path.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut tmp_file = open_opts
        .open(&tmp_path)
        .map_err(|e| TlsIdentityError::Other(format!("create temp secret failed: {e}")))?;
    if let Err(e) = tmp_file
        .write_all(pem.as_bytes())
        .and_then(|()| tmp_file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(TlsIdentityError::Other(format!(
            "write temp secret failed: {e}"
        )));
    }
    drop(tmp_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| TlsIdentityError::Other(format!("chmod 0600 failed: {e}")))?;
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(TlsIdentityError::Other(format!(
            "atomic rename secret failed: {e}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| TlsIdentityError::Other(format!("chmod 0600 failed: {e}")))?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
}

pub(crate) fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, TlsIdentityError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsIdentityError::Other(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsIdentityError::Other("no certificates in PEM".into()));
    }
    Ok(certs)
}

pub(super) fn parse_key(pem: &str) -> Result<PrivateKeyDer<'static>, TlsIdentityError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| TlsIdentityError::Other(e.to_string()))
}

/// True when `leaf_pem` chains to `ca_pem` (single CA or dual-root bundle), names
/// `server_name` and is valid at `now_unix`.
pub fn leaf_chains_to(ca_pem: &str, leaf_pem: &str, server_name: &str, now_unix: u64) -> bool {
    let (Ok(ca_certs), Ok(leaf)) = (parse_certs(ca_pem), parse_certs(leaf_pem)) else {
        return false;
    };
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        if roots.add(cert).is_err() {
            return false;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(verifier) =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()
    else {
        return false;
    };
    let Ok(name) = ServerName::try_from(server_name.to_string()) else {
        return false;
    };
    verifier
        .verify_server_cert(
            &leaf[0],
            &leaf[1..],
            &name,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(now_unix)),
        )
        .is_ok()
}

/// Verify a peer client certificate PEM against a CA bundle PEM, optional revocation
/// store, optional expected SPIFFE URI and `now_unix`.
pub fn verify_client_cert_pem(
    ca_bundle_pem: &str,
    client_cert_pem: &str,
    revocations: Option<&RevocationStore>,
    expected_spiffe: Option<&str>,
    now: u64,
) -> Result<PresentedCertificate, TlsIdentityError> {
    let ca_certs = parse_certs(ca_bundle_pem)?;
    let leaf_certs = parse_certs(client_cert_pem)?;
    let presented = presented_certificate(leaf_certs[0].as_ref())?;
    if !presented.has_client_auth_eku {
        return Err(TlsIdentityError::Other(
            "client certificate missing ClientAuth EKU".into(),
        ));
    }
    if let Some(exp) = expected_spiffe {
        if presented.spiffe_uri.as_deref() != Some(exp) {
            return Err(TlsIdentityError::Other(format!(
                "client certificate SPIFFE URI {:?} does not match expected '{exp}'",
                presented.spiffe_uri
            )));
        }
    }
    if let Some(store) = revocations {
        if store.is_revoked(
            presented.serial_hex.as_deref(),
            Some(&presented.cert_fingerprint),
        ) {
            return Err(TlsIdentityError::Other(
                "client certificate is revoked".into(),
            ));
        }
    }
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(TlsIdentityError::Rustls)?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| TlsIdentityError::Other(e.to_string()))?;
    verifier
        .verify_client_cert(
            &leaf_certs[0],
            &leaf_certs[1..],
            UnixTime::since_unix_epoch(Duration::from_secs(now)),
        )
        .map_err(TlsIdentityError::Rustls)?;
    Ok(presented)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileStamp {
    exists: bool,
    len: u64,
    modified_ns: u128,
    ino: u64,
}

pub(super) fn file_stamp(path: &Path) -> FileStamp {
    match fs::metadata(path) {
        Ok(meta) => {
            let modified_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            #[cfg(unix)]
            let ino = {
                use std::os::unix::fs::MetadataExt;
                meta.ino()
            };
            #[cfg(not(unix))]
            let ino = 0u64;
            FileStamp {
                exists: true,
                len: meta.len(),
                modified_ns,
                ino,
            }
        }
        Err(_) => FileStamp {
            exists: false,
            len: 0,
            modified_ns: 0,
            ino: 0,
        },
    }
}

#[derive(Debug)]
pub(super) struct CachedClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revocations: RevocationStore,
    revocation_error: Option<String>,
    ca_stamp: FileStamp,
    bundle_stamp: FileStamp,
    revoked_stamp: FileStamp,
    crl_stamp: FileStamp,
}

/// Hot-reloading mTLS client verifier backed by `ca-bundle.pem` / `ca.pem` plus live
/// CRL and `revoked.json` checks. Picks up dual-root CA rotations and certificate
/// revocations immediately without daemon restart.
#[derive(Debug)]
pub struct HotReloadingClientVerifier {
    data_dir: Option<PathBuf>,
    state: RwLock<CachedClientVerifier>,
}

fn read_optional_crl_pem(path: &Path) -> Result<Option<String>, TlsIdentityError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(TlsIdentityError::Other(format!("read CRL PEM: {e}"))),
    }
}

pub(super) fn build_webpki_client_verifier(
    ca_bundle_pem: &str,
    crl_pem: Option<&str>,
) -> Result<Arc<dyn ClientCertVerifier>, TlsIdentityError> {
    let ca_certs = parse_certs(ca_bundle_pem)?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).map_err(TlsIdentityError::Rustls)?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    if let Some(crl_text) = crl_pem {
        let crl_der = crate::revocation::parse_crl_der(crl_text)?;
        builder = builder
            .with_crls([rustls::pki_types::CertificateRevocationListDer::from(
                crl_der,
            )])
            .only_check_end_entity_revocation();
    }
    builder
        .build()
        .map_err(|e| TlsIdentityError::Other(e.to_string()))
}

impl HotReloadingClientVerifier {
    pub fn from_static(
        ca_bundle_pem: &str,
        revocations: RevocationStore,
    ) -> Result<Self, TlsIdentityError> {
        let inner = build_webpki_client_verifier(ca_bundle_pem, None)?;
        let empty = FileStamp {
            exists: false,
            len: 0,
            modified_ns: 0,
            ino: 0,
        };
        Ok(Self {
            data_dir: None,
            state: RwLock::new(CachedClientVerifier {
                inner,
                revocations,
                revocation_error: None,
                ca_stamp: empty.clone(),
                bundle_stamp: empty.clone(),
                revoked_stamp: empty.clone(),
                crl_stamp: empty,
            }),
        })
    }

    pub fn from_data_dir(
        data_dir: &Path,
        initial_ca_bundle_pem: &str,
    ) -> Result<Self, TlsIdentityError> {
        let tls_dir = data_dir.join("agentmesh").join("tls");
        let ca_path = tls_dir.join("ca.pem");
        let bundle_path = tls_dir.join("ca-bundle.pem");
        let rev_path = revocation_store_path(data_dir);
        let crl_path = crl_pem_path(data_dir);

        let revocations = load_revocation_store(data_dir)?;
        let crl_pem = read_optional_crl_pem(&crl_path)?;
        let inner = build_webpki_client_verifier(initial_ca_bundle_pem, crl_pem.as_deref())?;
        Ok(Self {
            data_dir: Some(data_dir.to_path_buf()),
            state: RwLock::new(CachedClientVerifier {
                inner,
                revocations,
                revocation_error: None,
                ca_stamp: file_stamp(&ca_path),
                bundle_stamp: file_stamp(&bundle_path),
                revoked_stamp: file_stamp(&rev_path),
                crl_stamp: file_stamp(&crl_path),
            }),
        })
    }

    fn refresh_if_changed(&self) {
        let Some(data_dir) = self.data_dir.as_deref() else {
            return;
        };
        let tls_dir = data_dir.join("agentmesh").join("tls");
        let ca_path = tls_dir.join("ca.pem");
        let bundle_path = tls_dir.join("ca-bundle.pem");
        let rev_path = revocation_store_path(data_dir);
        let crl_path = crl_pem_path(data_dir);

        let ca_s = file_stamp(&ca_path);
        let bundle_s = file_stamp(&bundle_path);
        let rev_s = file_stamp(&rev_path);
        let crl_s = file_stamp(&crl_path);

        let unchanged = match self.state.read() {
            Ok(g) => {
                g.ca_stamp == ca_s
                    && g.bundle_stamp == bundle_s
                    && g.revoked_stamp == rev_s
                    && g.crl_stamp == crl_s
            }
            Err(_) => false,
        };
        if unchanged {
            return;
        }
        let ca_pem = if bundle_path.exists() {
            fs::read_to_string(&bundle_path).ok()
        } else {
            fs::read_to_string(&ca_path).ok()
        };
        let record_err = |msg: String| {
            if let Ok(mut g) = self.state.write() {
                g.revocation_error = Some(msg);
                g.ca_stamp = ca_s.clone();
                g.bundle_stamp = bundle_s.clone();
                g.revoked_stamp = rev_s.clone();
                g.crl_stamp = crl_s.clone();
            }
        };
        let Some(ca_pem) = ca_pem else {
            record_err("CA bundle unreadable during reload".into());
            return;
        };
        let revocations = match load_revocation_store(data_dir) {
            Ok(store) => store,
            Err(e) => {
                record_err(format!("revocation store reload failed: {e}"));
                return;
            }
        };
        let crl_pem = match read_optional_crl_pem(&crl_path) {
            Ok(c) => c,
            Err(e) => {
                record_err(format!("CRL reload failed: {e}"));
                return;
            }
        };
        match build_webpki_client_verifier(&ca_pem, crl_pem.as_deref()) {
            Ok(inner) => {
                let next = CachedClientVerifier {
                    inner,
                    revocations,
                    revocation_error: None,
                    ca_stamp: ca_s,
                    bundle_stamp: bundle_s,
                    revoked_stamp: rev_s,
                    crl_stamp: crl_s,
                };
                if let Ok(mut g) = self.state.write() {
                    *g = next;
                }
            }
            Err(e) => {
                record_err(format!("client verifier rebuild failed: {e}"));
            }
        }
    }

    fn snapshot(&self) -> Result<(Arc<dyn ClientCertVerifier>, RevocationStore), RustlsError> {
        self.refresh_if_changed();
        let g = self.state.read().map_err(|_| {
            RustlsError::InvalidCertificate(CertificateError::UnknownRevocationStatus)
        })?;
        if g.revocation_error.is_some() {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::UnknownRevocationStatus,
            ));
        }
        Ok((g.inner.clone(), g.revocations.clone()))
    }
}

impl ClientCertVerifier for HotReloadingClientVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        // Dynamic trust bundle can reload across handshakes; returning empty slice lets
        // clients present their configured identity cert regardless of CA rollover.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let (inner, revocations) = self.snapshot()?;
        let presented = presented_certificate(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if !presented.has_client_auth_eku {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::InvalidPurpose,
            ));
        }
        if revocations.is_revoked(
            presented.serial_hex.as_deref(),
            Some(&presented.cert_fingerprint),
        ) {
            return Err(RustlsError::InvalidCertificate(CertificateError::Revoked));
        }
        inner.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        let (inner, _) = self.snapshot()?;
        inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        let (inner, _) = self.snapshot()?;
        inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match self.state.read() {
            Ok(g) => g.inner.supported_verify_schemes(),
            Err(_) => Vec::new(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod sec040_tests {
    use super::*;

    #[test]
    fn aep_sec_040_corrupt_revocation_store_and_crl_return_deny() {
        let fault = std::env::var("AEP_SEC040_FAULT").as_deref() == Ok("1");
        let dir = tempfile::tempdir().expect("tempdir");
        let now = now_unix();
        let (ca, ca_key) = ensure_mesh_ca(dir.path(), now).expect("ca");
        let leaf = issue_client_identity(&ca, &ca_key, "AG-040", Validity::starting(now, 3600))
            .expect("leaf");
        let leaf_der = parse_certs(&leaf.cert_pem).expect("der");

        // Corrupt revoked.json at init -> Err.
        fs::write(revocation_store_path(dir.path()), "{not-json").expect("corrupt rev");
        let init_err = HotReloadingClientVerifier::from_data_dir(dir.path(), &ca).is_err();
        assert_eq!(init_err, !fault);

        // Remove corrupt file -> init succeeds and valid leaf verifies.
        fs::remove_file(revocation_store_path(dir.path())).expect("rm");
        let verifier = HotReloadingClientVerifier::from_data_dir(dir.path(), &ca).expect("ok");
        assert!(verifier
            .verify_client_cert(
                &leaf_der[0],
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(now + 10)),
            )
            .is_ok());

        // Corrupt revoked.json at runtime reload -> DENY on miss.
        fs::write(revocation_store_path(dir.path()), "{broken").expect("corrupt runtime");
        let runtime_err = verifier.verify_client_cert(
            &leaf_der[0],
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(now + 11)),
        );
        assert!(matches!(
            runtime_err,
            Err(RustlsError::InvalidCertificate(
                CertificateError::UnknownRevocationStatus
            ))
        ));

        // Corrupt crl.pem at runtime reload -> DENY on miss.
        fs::remove_file(revocation_store_path(dir.path())).expect("rm");
        fs::write(crl_pem_path(dir.path()), "NOT-A-CRL").expect("corrupt crl");
        assert!(verifier
            .verify_client_cert(
                &leaf_der[0],
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(now + 12)),
            )
            .is_err());

        // Invalid CRL in build_webpki_client_verifier -> Err.
        assert!(build_webpki_client_verifier(&ca, Some("BAD-PEM")).is_err());
    }
}
