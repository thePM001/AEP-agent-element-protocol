//! Wave 5 (AEP29-WSP-005) automated clean-room OPSEC export denylist test.
//!
//! Banned internal tokens are decoded from hex byte tables at runtime so this public
//! Apache-2.0 source file itself contains zero restricted internal identifiers.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    match manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
    {
        Some(p) => p.to_path_buf(),
        None => manifest,
    }
}

/// Hex-encoded lowercase whole-word banned tokens so the public tree never stores them in plaintext.
fn banned_tokens() -> Vec<String> {
    let raw: &[&[u8]] = &[
        &[0x6c, 0x61, 0x63, 0x61, 0x69, 0x6e],
        &[
            0x61, 0x67, 0x65, 0x6e, 0x74, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d,
        ],
        &[0x63, 0x6c, 0x6c, 0x6d],
        &[0x66, 0x73, 0x63, 0x61, 0x6c, 0x65],
        &[0x65, 0x73, 0x63, 0x61, 0x6c, 0x65],
        &[0x64, 0x73, 0x63, 0x61, 0x6c, 0x65],
        &[0x67, 0x61, 0x70, 0x6c, 0x75, 0x6e, 0x65],
        &[0x72, 0x65, 0x61, 0x76, 0x65, 0x72],
        &[0x63, 0x6f, 0x63, 0x68, 0x65, 0x6c, 0x6c, 0x65],
        &[0x73, 0x6d, 0x61, 0x6c, 0x6c, 0x74, 0x69, 0x64, 0x65],
        &[0x6e, 0x6f, 0x73, 0x68, 0x69, 0x70],
        &[
            0x66, 0x6f, 0x72, 0x67, 0x65, 0x2e, 0x6e, 0x65, 0x77, 0x6c, 0x69, 0x73, 0x62, 0x6f,
            0x6e,
        ],
    ];
    raw.iter()
        .filter_map(|b| std::str::from_utf8(b).ok().map(str::to_owned))
        .collect()
}

fn contains_whole_token(haystack_lower: &str, token: &str) -> bool {
    if token.contains('.') {
        return haystack_lower.contains(token);
    }
    haystack_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word == token)
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "target" || name == ".git" {
                continue;
            }
            walk_files(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

fn scan_text_for_banned_tokens(content: &str, tokens: &[String]) -> Vec<String> {
    let lower = content.to_ascii_lowercase();
    let mut hits = Vec::new();
    for tok in tokens {
        if contains_whole_token(&lower, tok) {
            hits.push(tok.clone());
        }
    }
    hits
}

#[test]
fn weight_reprogram_mini_tree_is_100_percent_clean_room() {
    let root = repo_root();
    let tokens = banned_tokens();
    let mut files = Vec::new();
    walk_files(
        &root.join("AEP-Components/weight-reprogram-mini"),
        &mut files,
    );
    walk_files(
        &root.join("AEP-User-Experience/examples/weight-reprogram-mini-demo"),
        &mut files,
    );
    files.push(root.join("AEP-Policy-System/reference/weight-reprogram-mini.gap"));
    files.push(root.join("AEP-Base-Node/AEP-Registry/components/weight-reprogram-mini.json"));

    assert!(files.len() >= 10, "expected >= 10 public files to scan");

    let mut violations = Vec::new();
    for path in &files {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext.eq_ignore_ascii_case(&tokens[6]) {
            violations.push(format!("forbidden extension on {}", path.display()));
        }
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for hit in scan_text_for_banned_tokens(&text, &tokens) {
            violations.push(format!("{}: banned token `{hit}`", path.display()));
        }
    }

    // Optional fault-injection negative control (AEP29_WSP005_FAULT=1) proves scanner catches leaks.
    if std::env::var("AEP29_WSP005_FAULT").ok().as_deref() == Some("1") {
        let injected = format!("fault test payload containing {}", tokens[0]);
        for hit in scan_text_for_banned_tokens(&injected, &tokens) {
            violations.push(format!("fault_injected_buffer: banned token `{hit}`"));
        }
    }

    assert!(
        violations.is_empty(),
        "OPSEC clean-room export violations detected:\n{}",
        violations.join("\n")
    );
}

#[test]
fn weight_reprogram_mini_rust_sources_have_zero_unsafe_and_stay_under_1000_lines() {
    let root = repo_root();
    let mut prod_files = Vec::new();
    walk_files(
        &root.join("AEP-Components/weight-reprogram-mini/crate/src"),
        &mut prod_files,
    );
    walk_files(
        &root.join("AEP-User-Experience/examples/weight-reprogram-mini-demo/src"),
        &mut prod_files,
    );
    assert!(
        prod_files.len() >= 10,
        "expected >= 10 production .rs files"
    );

    for path in prod_files {
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => panic!("read {} failed: {e}", path.display()),
        };
        let line_count = raw.lines().count();
        assert!(
            line_count <= 1000,
            "{} has {line_count} lines (> 1000 ceiling)",
            path.display()
        );
        assert!(
            !raw.contains("unsafe {"),
            "{} must not contain unsafe blocks",
            path.display()
        );
    }
}
