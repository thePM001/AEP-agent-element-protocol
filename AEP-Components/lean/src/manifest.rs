//! Toolchain pin parsing, Lean workspace shape validation and SHA-256 parity
//! verification between Rust kernel sources and extracted Lean 4 files.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Standard Lean 4 kernel axioms permitted by the AEP 2.9 axiom policy.
pub const STANDARD_AXIOMS: [&str; 3] = ["propext", "Quot.sound", "Classical.choice"];

/// Parsed SHA-256 toolchain pins from `toolchain-pins.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolchainPins {
    pub lean_toolchain: String,
    pub lean_sha256: String,
    pub charon_sha256: String,
    pub aeneas_sha256: String,
    pub aeneas_lean_lib_sha256: String,
}

/// One Rust-to-Lean kernel verification binding declared in `extraction-manifest.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelBinding {
    pub id: String,
    pub boundary: String,
    /// Verification tier: `E1` (automated Charon + Aeneas extraction) or `E2` (executable Lean 4 specification + differential oracle).
    pub verification_tier: String,
    pub rust_source: String,
    pub rust_source_sha256: String,
    pub extracted_lean: String,
    pub extracted_lean_sha256: String,
    pub proof_lean: String,
    pub proof_lean_sha256: String,
    pub theorems: Vec<String>,
}

fn default_boundary_for_id(id: &str) -> String {
    if id.contains("smoke") {
        String::from("smoke")
    } else if id.contains("admit") {
        String::from("admit")
    } else if id.contains("dispatch") {
        String::from("dispatch")
    } else if id.contains("gap-canon") || id.contains("gapc") {
        String::from("gapc")
    } else if id.contains("ucb-journal") || id.contains("sheaf-gluing") || id.contains("ucb-sheaf")
    {
        String::from("ucb-sheaf")
    } else {
        id.to_string()
    }
}

/// Filter an `ExtractionManifest` by optional boundary name (`None` or `"all"` keeps all).
///
/// Returns `Err` on an unknown or unmatched boundary (`DENY on miss`).
pub fn filter_manifest_by_boundary(
    manifest: &ExtractionManifest,
    boundary: Option<&str>,
) -> Result<ExtractionManifest, String> {
    let Some(raw) = boundary else {
        return Ok(manifest.clone());
    };
    let needle = raw.trim();
    if needle.is_empty() || needle.eq_ignore_ascii_case("all") {
        return Ok(manifest.clone());
    }
    let filtered: Vec<KernelBinding> = manifest
        .kernels
        .iter()
        .filter(|k| k.boundary.eq_ignore_ascii_case(needle) || k.id.eq_ignore_ascii_case(needle))
        .cloned()
        .collect();
    if filtered.is_empty() {
        return Err(format!("unknown-boundary:{needle}"));
    }
    Ok(ExtractionManifest {
        schema_version: manifest.schema_version,
        lean_toolchain: manifest.lean_toolchain.clone(),
        charon_sha256: manifest.charon_sha256.clone(),
        aeneas_sha256: manifest.aeneas_sha256.clone(),
        allowed_axioms: manifest.allowed_axioms.clone(),
        kernels: filtered,
    })
}

/// Parsed `extraction-manifest.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractionManifest {
    pub schema_version: u32,
    pub lean_toolchain: String,
    pub charon_sha256: String,
    pub aeneas_sha256: String,
    pub allowed_axioms: Vec<String>,
    pub kernels: Vec<KernelBinding>,
}

/// Result of checking SHA-256 parity across all declared manifest bindings.
#[derive(Clone, Debug, PartialEq)]
pub struct ParityAudit {
    pub total_hashes: usize,
    pub matched_hashes: usize,
    pub match_pct: f64,
    pub findings: Vec<String>,
}

/// Compute lowercase hex SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let hi = b >> 4;
        let lo = b & 0x0f;
        out.push(hex_nibble(hi));
        out.push(hex_nibble(lo));
    }
    out
}

const fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

/// Compute lowercase hex SHA-256 digest of a file on disk.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

/// Validate a 64-character lowercase hex SHA-256 string.
#[must_use]
pub fn is_valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate that a `lean-toolchain` string pins an explicit versioned Lean 4 release.
#[must_use]
pub fn is_pinned_lean_toolchain(value: &str) -> bool {
    let trimmed = value.trim();
    let Some(version) = trimmed.strip_prefix("leanprover/lean4:v") else {
        return false;
    };
    if version.is_empty() || version.contains("nightly") || version.contains("latest") {
        return false;
    }
    let mut parts = version.split('.');
    let major_ok = parts
        .next()
        .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let minor_ok = parts
        .next()
        .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let patch_ok = parts.next().is_some_and(|p| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && p.as_bytes().first().is_some_and(u8::is_ascii_digit)
    });
    major_ok && minor_ok && patch_ok && parts.next().is_none()
}

/// Validate that a manifest relative path contains no traversal, symlink escape
/// or root escape out of `repo_root`.
pub fn resolve_safe_relative(repo_root: &Path, rel: &str) -> Result<PathBuf, String> {
    if rel.trim().is_empty() {
        return Err(String::from("manifest path is empty"));
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("absolute path forbidden in manifest: {rel}"));
    }
    let mut joined = repo_root.to_path_buf();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                joined.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&joined) {
                    if meta.file_type().is_symlink() {
                        return Err(format!("symlink forbidden in manifest path: {rel}"));
                    }
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal forbidden in manifest: {rel}"));
            }
            Component::CurDir => {}
        }
    }
    if joined.exists() {
        let canon_root = fs::canonicalize(repo_root)
            .map_err(|e| format!("canonicalize repo_root {}: {e}", repo_root.display()))?;
        let canon_target = fs::canonicalize(&joined)
            .map_err(|e| format!("canonicalize target {}: {e}", joined.display()))?;
        if !canon_target.starts_with(&canon_root) {
            return Err(format!("canonical path escapes repo_root: {rel}"));
        }
    }
    Ok(joined)
}

/// Locate the repository root from a Lean workspace directory.
#[must_use]
pub fn find_repo_root(lean_dir: &Path) -> PathBuf {
    let abs = fs::canonicalize(lean_dir).unwrap_or_else(|_| lean_dir.to_path_buf());
    let mut cur = Some(abs.as_path());
    while let Some(dir) = cur {
        if dir.join("Cargo.toml").is_file() && dir.join("AEP-Components").is_dir() {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    abs
}

fn unquote_toml_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parse `toolchain-pins.toml`.
pub fn parse_toolchain_pins(text: &str) -> Result<ToolchainPins, String> {
    let mut section = String::new();
    let mut values: BTreeMap<(String, String), String> = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            values.insert(
                (section.clone(), k.trim().to_string()),
                unquote_toml_value(v),
            );
        }
    }
    let get = |sec: &str, key: &str| -> Result<String, String> {
        values
            .get(&(sec.to_string(), key.to_string()))
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("toolchain-pins.toml missing [{sec}].{key}"))
    };
    let pins = ToolchainPins {
        lean_toolchain: get("lean", "toolchain")?,
        lean_sha256: get("lean", "linux_x86_64_sha256")?,
        charon_sha256: get("charon", "linux_x86_64_sha256")?,
        aeneas_sha256: get("aeneas", "linux_x86_64_sha256")?,
        aeneas_lean_lib_sha256: get("aeneas", "lean_lib_linux_x86_64_sha256")?,
    };
    if !is_pinned_lean_toolchain(&pins.lean_toolchain) {
        return Err(format!(
            "unpinned lean toolchain in toolchain-pins.toml: {}",
            pins.lean_toolchain
        ));
    }
    for (label, digest) in [
        ("lean.linux_x86_64_sha256", &pins.lean_sha256),
        ("charon.linux_x86_64_sha256", &pins.charon_sha256),
        ("aeneas.linux_x86_64_sha256", &pins.aeneas_sha256),
        (
            "aeneas.lean_lib_linux_x86_64_sha256",
            &pins.aeneas_lean_lib_sha256,
        ),
    ] {
        if !is_valid_sha256(digest) {
            return Err(format!("invalid SHA-256 digest for {label}: {digest}"));
        }
    }
    Ok(pins)
}

/// Parse `extraction-manifest.toml`.
pub fn parse_extraction_manifest(text: &str) -> Result<ExtractionManifest, String> {
    let mut header: BTreeMap<String, String> = BTreeMap::new();
    let mut raw_kernels: Vec<BTreeMap<String, String>> = Vec::new();
    let mut in_kernel = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[kernel]]" {
            in_kernel = true;
            raw_kernels.push(BTreeMap::new());
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let val = unquote_toml_value(v);
            if in_kernel {
                if let Some(last) = raw_kernels.last_mut() {
                    last.insert(key, val);
                }
            } else {
                header.insert(key, val);
            }
        }
    }

    let req = |map: &BTreeMap<String, String>, key: &str, ctx: &str| -> Result<String, String> {
        map.get(key)
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{ctx} missing key `{key}`"))
    };

    let schema_raw = req(&header, "schema_version", "extraction-manifest.toml")?;
    let schema_version = schema_raw
        .parse::<u32>()
        .map_err(|_| format!("invalid schema_version: {schema_raw}"))?;
    if schema_version != 1 {
        return Err(format!(
            "unsupported manifest schema_version: {schema_version}"
        ));
    }

    let lean_toolchain = req(&header, "lean_toolchain", "extraction-manifest.toml")?;
    let charon_sha256 = req(&header, "charon_sha256", "extraction-manifest.toml")?;
    let aeneas_sha256 = req(&header, "aeneas_sha256", "extraction-manifest.toml")?;
    let axioms_raw = req(&header, "allowed_axioms", "extraction-manifest.toml")?;
    let allowed_axioms: Vec<String> = axioms_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    if allowed_axioms.is_empty() {
        return Err(String::from(
            "extraction-manifest.toml allowed_axioms is empty",
        ));
    }
    for ax in &allowed_axioms {
        if !STANDARD_AXIOMS.contains(&ax.as_str()) {
            return Err(format!(
                "extraction-manifest.toml declares disallowed axiom `{ax}`"
            ));
        }
    }

    if raw_kernels.is_empty() {
        return Err(String::from(
            "extraction-manifest.toml declares zero [[kernel]] entries",
        ));
    }

    let mut kernels = Vec::with_capacity(raw_kernels.len());
    for (idx, km) in raw_kernels.iter().enumerate() {
        let ctx = format!("extraction-manifest.toml [[kernel]][{idx}]");
        let id = req(km, "id", &ctx)?;
        let boundary = km
            .get("boundary")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_boundary_for_id(&id));
        let verification_tier = req(km, "verification_tier", &ctx)?;
        if verification_tier != "E1" && verification_tier != "E2" {
            return Err(format!(
                "{ctx} ({id}) invalid verification_tier `{verification_tier}` (expected E1 or E2)"
            ));
        }
        let rust_source = req(km, "rust_source", &ctx)?;
        let rust_source_sha256 = req(km, "rust_source_sha256", &ctx)?;
        let extracted_lean = req(km, "extracted_lean", &ctx)?;
        let extracted_lean_sha256 = req(km, "extracted_lean_sha256", &ctx)?;
        let proof_lean = req(km, "proof_lean", &ctx)?;
        let proof_lean_sha256 = req(km, "proof_lean_sha256", &ctx)?;
        let theorems_raw = req(km, "theorems", &ctx)?;
        let theorems: Vec<String> = theorems_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if theorems.is_empty() {
            return Err(format!("{ctx} ({id}) lists zero theorems"));
        }
        kernels.push(KernelBinding {
            id,
            boundary,
            verification_tier,
            rust_source,
            rust_source_sha256,
            extracted_lean,
            extracted_lean_sha256,
            proof_lean,
            proof_lean_sha256,
            theorems,
        });
    }

    Ok(ExtractionManifest {
        schema_version,
        lean_toolchain,
        charon_sha256,
        aeneas_sha256,
        allowed_axioms,
        kernels,
    })
}

/// Verify SHA-256 parity for every Rust source, extracted Lean file and proof file
/// listed in `manifest`.
#[must_use]
pub fn verify_manifest_parity(repo_root: &Path, manifest: &ExtractionManifest) -> ParityAudit {
    let mut total_hashes = 0usize;
    let mut matched_hashes = 0usize;
    let mut findings = Vec::new();

    for kernel in &manifest.kernels {
        let pairs = [
            (
                "rust_source",
                &kernel.rust_source,
                &kernel.rust_source_sha256,
            ),
            (
                "extracted_lean",
                &kernel.extracted_lean,
                &kernel.extracted_lean_sha256,
            ),
            ("proof_lean", &kernel.proof_lean, &kernel.proof_lean_sha256),
        ];
        for (role, rel_path, expected_sha) in pairs {
            total_hashes += 1;
            if !is_valid_sha256(expected_sha) {
                findings.push(format!(
                    "manifest-invalid-sha256:{}:{role}:{rel_path}",
                    kernel.id
                ));
                continue;
            }
            let resolved = match resolve_safe_relative(repo_root, rel_path) {
                Ok(p) => p,
                Err(msg) => {
                    findings.push(format!("manifest-unsafe-path:{}:{role}:{msg}", kernel.id));
                    continue;
                }
            };
            match sha256_file(&resolved) {
                Ok(actual) if actual == *expected_sha => {
                    matched_hashes += 1;
                }
                Ok(actual) => {
                    findings.push(format!(
                        "manifest-sha256-drift:{}:{role}:{rel_path}:expected={expected_sha}:actual={actual}",
                        kernel.id
                    ));
                }
                Err(err) => {
                    findings.push(format!(
                        "manifest-file-missing:{}:{role}:{rel_path}:{err}",
                        kernel.id
                    ));
                }
            }
        }
    }

    let match_pct = if total_hashes == 0 {
        0.0
    } else {
        (matched_hashes as f64 / total_hashes as f64) * 100.0
    };

    ParityAudit {
        total_hashes,
        matched_hashes,
        match_pct,
        findings,
    }
}
