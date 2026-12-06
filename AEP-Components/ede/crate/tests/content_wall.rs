//! Integration tests proving `aep-ede scan` rejects Trojan Source Unicode bidi controls,
//! invisible Unicode tag blocks and ANSI/OSC escape sequences across both code and prose diffs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate: a failed unwrap here is a failed test"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());

fn sh(dir: &Path, cmd: &str) -> String {
    let o = Command::new("bash")
        .arg("-c")
        .arg(cmd)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{}: {}",
        cmd,
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn whoami() -> String {
    let uid = aep_ede::privilege::caller_uid().to_string();
    fs::read_to_string("/etc/passwd")
        .unwrap()
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() > 2 && f[2] == uid).then(|| f[0].to_string())
        })
        .unwrap_or_else(|| "root".to_string())
}

struct Harness {
    base: PathBuf,
    op: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn setup(name: &str) -> Harness {
    let base = std::env::temp_dir().join(format!("aep-ede-cwall-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("op")).unwrap();
    let h = Harness {
        op: base.join("op"),
        base,
    };
    let conf = format!(
        "forge: git\ngit_remote: file://{b}/remote\ndefault_owner: owner\nstate_root: {b}/drafts\nrecord_root: {b}/records\nede_user: {u}\n",
        b = h.base.display(),
        u = whoami()
    );
    fs::write(h.op.join("operator.conf"), conf).unwrap();

    let (secret, public) = aep_ede::identity::keygen();
    fs::write(h.base.join("test-agent.seed"), format!("{secret}\n")).unwrap();
    fs::create_dir_all(h.op.join("agents")).unwrap();
    fs::write(h.op.join("agents/test-agent.pub"), format!("{public}\n")).unwrap();
    fs::create_dir_all(h.op.join("profiles")).unwrap();
    fs::write(
        h.op.join("profiles/test-agent.gap"),
        aep_ede::profile::template("test-agent", &["owner/demo".to_string()]),
    )
    .unwrap();

    for k in [
        "AEP_EDE_TEST_NOW",
        "AEP_EDE_TEST_CLASH",
        "AEP_EDE_ROOT",
        "AEP_EDE_PROFILE",
        "AEP_EDE_FORGE",
        "AEP_EDE_QUOTA",
        "AEP_EDE_GIT_REMOTE",
        "AEP_EDE_GIT_DIRECT",
        "GITHUB_TOKEN",
    ] {
        std::env::remove_var(k);
    }
    std::env::set_var("AEP_EDE_TEST_OPERATOR", &h.op);
    std::env::set_var("AEP_AGENT_ID", "test-agent");
    std::env::set_var("AEP_AGENT_KEY", h.base.join("test-agent.seed"));
    std::env::set_var("GIT_CONFIG_COUNT", "1");
    std::env::set_var("GIT_CONFIG_KEY_0", "core.hooksPath");
    std::env::set_var("GIT_CONFIG_VALUE_0", "/dev/null");

    let bare = h.base.join("remote/owner/demo.git");
    fs::create_dir_all(&bare).unwrap();
    sh(&bare, "git init -q --bare -b main .");

    let w = h.base.join("w");
    fs::create_dir_all(&w).unwrap();
    fs::write(w.join("README.md"), "# Demo\n\nClean initial prose.\n").unwrap();
    fs::write(w.join("lib.rs"), "pub fn init() -> bool { true }\n").unwrap();
    sh(&w, "git init -q -b main .");
    sh(&w, "git config user.name test && git config user.email t@t");
    sh(&w, "git add . && git commit -q -m init");
    sh(
        &w,
        &format!(
            "git remote add origin file://{} && git push -q origin main",
            bare.display()
        ),
    );
    h
}

fn draft_tree(h: &Harness, draft: &str) -> PathBuf {
    h.base.join("drafts/test-agent").join(draft).join("tree")
}

#[test]
fn scan_rejects_bidi_unicode_tags_and_ansi_escapes_in_code_and_prose() {
    let _g = LOCK.lock().unwrap();
    let h = setup("reject-all");

    // 1. Trojan Source bidi override U+202E in Rust source code.
    let s1 = aep_ede::seed("owner/demo", "main");
    assert!(s1.ok, "{}", s1.render());
    fs::write(
        draft_tree(&h, &s1.draft).join("auth.rs"),
        "pub fn check() -> bool {\n    let ok = true; // \u{202E} spoofed\n    ok\n}\n",
    )
    .unwrap();
    let r1 = aep_ede::scan(&s1.draft);
    assert!(!r1.ok);
    assert_eq!(r1.code, "scan_findings");
    assert!(r1.note.contains("auth.rs:2:"), "{}", r1.note);
    assert!(r1.note.contains("trojan_source_bidi"), "{}", r1.note);
    assert!(r1.note.contains("U+202E"), "{}", r1.note);

    // 2. Invisible Unicode tag U+E0001 in Rust source code.
    let s2 = aep_ede::seed("owner/demo", "main");
    assert!(s2.ok, "{}", s2.render());
    fs::write(
        draft_tree(&h, &s2.draft).join("hidden.rs"),
        "pub fn clean() -> u32 {\n    42 // \u{E0001}hidden\n}\n",
    )
    .unwrap();
    let r2 = aep_ede::scan(&s2.draft);
    assert!(!r2.ok);
    assert_eq!(r2.code, "scan_findings");
    assert!(r2.note.contains("hidden.rs:2:"), "{}", r2.note);
    assert!(r2.note.contains("unicode_tag_block"), "{}", r2.note);
    assert!(r2.note.contains("U+E0001"), "{}", r2.note);

    // 3. ANSI CSI and OSC escape sequences in source code.
    let s3 = aep_ede::seed("owner/demo", "main");
    assert!(s3.ok, "{}", s3.render());
    fs::write(
        draft_tree(&h, &s3.draft).join("ansi.rs"),
        "pub const A: &str = \"\x1b[31mred\x1b[0m\";\npub const B: &str = \"\x1b]8;;https://example.invalid\x07click\x1b]8;;\x07\";\n",
    )
    .unwrap();
    let r3 = aep_ede::scan(&s3.draft);
    assert!(!r3.ok);
    assert_eq!(r3.code, "scan_findings");
    assert!(r3.note.contains("ansi.rs:1:"), "{}", r3.note);
    assert!(r3.note.contains("ANSI CSI"), "{}", r3.note);
    assert!(r3.note.contains("ansi.rs:2:"), "{}", r3.note);
    assert!(r3.note.contains("ANSI OSC"), "{}", r3.note);

    // 4. Prose blob containing bidi, tag and ANSI CSI is refused.
    let s4 = aep_ede::seed("owner/demo", "main");
    assert!(s4.ok, "{}", s4.render());
    fs::write(
        draft_tree(&h, &s4.draft).join("README.md"),
        "# Demo\n\nClean initial prose.\n\nAdded \u{202E} and \u{E0001} and \x1b[31m text.\n",
    )
    .unwrap();
    let r4 = aep_ede::scan(&s4.draft);
    assert!(!r4.ok);
    assert_eq!(r4.code, "scan_findings");
    assert!(r4.note.contains("trojan_source_bidi"), "{}", r4.note);
    assert!(r4.note.contains("unicode_tag_block"), "{}", r4.note);
    assert!(r4.note.contains("ansi_escape_sequence"), "{}", r4.note);

    // 5. NUL-byte smuggling inside UTF-8 code cannot bypass content wall.
    let s5 = aep_ede::seed("owner/demo", "main");
    assert!(s5.ok, "{}", s5.render());
    fs::write(
        draft_tree(&h, &s5.draft).join("smuggle.rs"),
        "pub const X: &str = \"a\0b\";\n// \u{202E} hidden after nul\n",
    )
    .unwrap();
    let r5 = aep_ede::scan(&s5.draft);
    assert!(!r5.ok);
    assert_eq!(r5.code, "scan_findings");
    assert!(r5.note.contains("trojan_source_bidi"), "{}", r5.note);
}

#[test]
fn scan_passes_clean_utf8_code_and_prose_diffs() {
    let _g = LOCK.lock().unwrap();
    let h = setup("clean-utf8");

    let s = aep_ede::seed("owner/demo", "main");
    assert!(s.ok, "{}", s.render());
    fs::write(
        draft_tree(&h, &s.draft).join("lib.rs"),
        "pub fn init() -> bool { true }\npub fn greeting() -> &'static str { \"café naïve 日本語 αβγ\" }\n",
    )
    .unwrap();
    fs::write(
        draft_tree(&h, &s.draft).join("README.md"),
        "# Demo\n\nClean initial prose.\n\nClean UTF-8 prose addition with zero forbidden escapes.\n",
    )
    .unwrap();

    let scanned = aep_ede::scan(&s.draft);
    assert!(scanned.ok, "{}", scanned.render());
    assert_eq!(scanned.code, "scanned");
}
