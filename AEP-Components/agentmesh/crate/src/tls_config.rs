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

use std::collections::HashSet;

#[derive(Debug, Default)]
pub(super) struct RevocationIndex {
    serials: HashSet<String>,
    fingerprints: HashSet<String>,
}

impl RevocationIndex {
    fn from_store(store: &RevocationStore) -> Self {
        let mut serials = HashSet::with_capacity(store.entries.len());
        let mut fingerprints = HashSet::with_capacity(store.entries.len());
        for entry in &store.entries {
            let norm_serial = RevocationStore::normalize_hex(&entry.serial_hex);
            if !norm_serial.is_empty() {
                serials.insert(norm_serial);
            }
            let norm_fp = RevocationStore::normalize_hex(&entry.cert_fingerprint);
            if !norm_fp.is_empty() {
                fingerprints.insert(norm_fp);
            }
        }
        Self {
            serials,
            fingerprints,
        }
    }

    #[inline]
    fn is_already_normalized_hex(raw: &str) -> bool {
        !raw.is_empty() && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[inline]
    fn contains_serial(&self, serial_hex: &str) -> bool {
        if self.serials.is_empty() || serial_hex.is_empty() {
            return false;
        }
        if Self::is_already_normalized_hex(serial_hex) {
            return self.serials.contains(serial_hex);
        }
        let norm = RevocationStore::normalize_hex(serial_hex);
        !norm.is_empty() && self.serials.contains(&norm)
    }

    #[inline]
    fn contains_fingerprint(&self, cert_fingerprint: &str) -> bool {
        if self.fingerprints.is_empty() || cert_fingerprint.is_empty() {
            return false;
        }
        if Self::is_already_normalized_hex(cert_fingerprint) {
            return self.fingerprints.contains(cert_fingerprint);
        }
        let norm = RevocationStore::normalize_hex(cert_fingerprint);
        !norm.is_empty() && self.fingerprints.contains(&norm)
    }

    #[inline]
    fn is_revoked(&self, serial_hex: Option<&str>, cert_fingerprint: Option<&str>) -> bool {
        serial_hex.is_some_and(|s| self.contains_serial(s))
            || cert_fingerprint.is_some_and(|f| self.contains_fingerprint(f))
    }
}

#[derive(Debug)]
struct WatchPaths {
    data_dir: PathBuf,
    ca_path: PathBuf,
    bundle_path: PathBuf,
    rev_path: PathBuf,
    crl_path: PathBuf,
}

#[derive(Debug)]
pub(super) struct CachedClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    revocation_index: Arc<RevocationIndex>,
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
    watch: Option<WatchPaths>,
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
        let revocation_index = Arc::new(RevocationIndex::from_store(&revocations));
        Ok(Self {
            watch: None,
            state: RwLock::new(CachedClientVerifier {
                inner,
                revocation_index,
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
        let revocation_index = Arc::new(RevocationIndex::from_store(&revocations));
        let crl_pem = read_optional_crl_pem(&crl_path)?;
        let inner = build_webpki_client_verifier(initial_ca_bundle_pem, crl_pem.as_deref())?;
        let ca_stamp = file_stamp(&ca_path);
        let bundle_stamp = file_stamp(&bundle_path);
        let revoked_stamp = file_stamp(&rev_path);
        let crl_stamp = file_stamp(&crl_path);
        Ok(Self {
            watch: Some(WatchPaths {
                data_dir: data_dir.to_path_buf(),
                ca_path,
                bundle_path,
                rev_path,
                crl_path,
            }),
            state: RwLock::new(CachedClientVerifier {
                inner,
                revocation_index,
                revocation_error: None,
                ca_stamp,
                bundle_stamp,
                revoked_stamp,
                crl_stamp,
            }),
        })
    }

    fn refresh_if_changed(&self) {
        let Some(watch) = self.watch.as_ref() else {
            return;
        };

        let ca_s = file_stamp(&watch.ca_path);
        let bundle_s = file_stamp(&watch.bundle_path);
        let rev_s = file_stamp(&watch.rev_path);
        let crl_s = file_stamp(&watch.crl_path);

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
        let ca_pem = if watch.bundle_path.exists() {
            fs::read_to_string(&watch.bundle_path).ok()
        } else {
            fs::read_to_string(&watch.ca_path).ok()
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
        let revocations = match load_revocation_store(&watch.data_dir) {
            Ok(store) => store,
            Err(e) => {
                record_err(format!("revocation store reload failed: {e}"));
                return;
            }
        };
        let revocation_index = Arc::new(RevocationIndex::from_store(&revocations));
        let crl_pem = match read_optional_crl_pem(&watch.crl_path) {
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
                    revocation_index,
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

    fn snapshot(&self) -> Result<(Arc<dyn ClientCertVerifier>, Arc<RevocationIndex>), RustlsError> {
        self.refresh_if_changed();
        let g = self.state.read().map_err(|_| {
            RustlsError::InvalidCertificate(CertificateError::UnknownRevocationStatus)
        })?;
        if g.revocation_error.is_some() {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::UnknownRevocationStatus,
            ));
        }
        Ok((Arc::clone(&g.inner), Arc::clone(&g.revocation_index)))
    }

    /// Check whether `cert_fingerprint` is revoked using the cached hot-reloading revocation index.
    /// Returns `Err` (`DENY on miss`) if `revoked.json` or `crl.pem` failed to reload.
    pub fn is_fingerprint_revoked(&self, cert_fingerprint: &str) -> Result<bool, TlsIdentityError> {
        let (_, revocation_index) = self.snapshot().map_err(|e| {
            TlsIdentityError::Other(format!("revocation status unavailable (DENY on miss): {e}"))
        })?;
        Ok(revocation_index.contains_fingerprint(cert_fingerprint))
    }

    /// Verify a local-issuance [`crate::spiffe_workload::WorkloadX509Svid`] against the cached
    /// hot-reloading CA bundle, CRL and `revoked.json` (`DENY on miss` on any reload error,
    /// revocation, expired validity window or chain mismatch).
    pub fn verify_workload_svid(
        &self,
        svid: &crate::spiffe_workload::WorkloadX509Svid,
        now_unix: u64,
    ) -> Result<(), TlsIdentityError> {
        let (_, revocation_index) = self.snapshot().map_err(|e| {
            TlsIdentityError::Other(format!("revocation status unavailable (DENY on miss): {e}"))
        })?;
        if revocation_index.contains_fingerprint(&svid.cert_fingerprint) {
            return Err(TlsIdentityError::Other(String::from(
                "AgentMesh local issuance workload SVID is revoked (DENY on miss)",
            )));
        }
        let end_entity = CertificateDer::from(svid.x509_svid_der.as_slice());
        self.verify_client_cert(
            &end_entity,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(now_unix)),
        )
        .map(|_| ())
        .map_err(TlsIdentityError::Rustls)
    }
}

/// Extract the first DER-encoded X.509 certificate bytes from a PEM string.
pub fn first_cert_der_from_pem(pem: &str) -> Result<Vec<u8>, TlsIdentityError> {
    let certs = parse_certs(pem)?;
    Ok(certs[0].as_ref().to_vec())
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

    #[test]
    fn revocation_lookup_256_entries_hot_path_denies_revoked_and_measures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = now_unix();
        let (ca, _ca_key) = ensure_mesh_ca(dir.path(), now).expect("ca");
        let mut store = RevocationStore::default();
        for i in 0u32..256 {
            store.entries.push(crate::revocation::RevocationEntry {
                serial_hex: format!("{i:032x}"),
                cert_fingerprint: format!("{i:064x}"),
                agent_id: format!("AG-REV-{i:04}"),
                revoked_at_unix: now,
                reason: String::from("key_compromise"),
            });
        }
        fs::write(
            revocation_store_path(dir.path()),
            serde_json::to_vec(&store).expect("rev store json"),
        )
        .expect("save rev store");
        let verifier =
            HotReloadingClientVerifier::from_data_dir(dir.path(), &ca).expect("verifier");
        let hit_fp = format!("{:064x}", 255u32);
        let miss_fp = "ff".repeat(32);
        assert!(verifier.is_fingerprint_revoked(&hit_fp).expect("hit"));
        assert!(!verifier.is_fingerprint_revoked(&miss_fp).expect("miss"));

        let t0 = std::time::Instant::now();
        let mut hit_count = 0usize;
        for i in 0usize..10_000 {
            let probe = if i % 2 == 0 { &miss_fp } else { &hit_fp };
            if verifier.is_fingerprint_revoked(probe).expect("probe") {
                hit_count += 1;
            }
        }
        let elapsed_us = t0.elapsed().as_micros();
        assert_eq!(hit_count, 5_000);
        println!("METRIC agentmesh_revocation_lookup_10k_us={elapsed_us}");
    }
}
