use std::path::{Path, PathBuf};
use std::process::Command;

/// A folder of one test under the temp dir. It is removed when the test ends, so a run
/// leaves nothing behind, and the checker runs inside it, so its audit file lands there.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("aep-tla-cli-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        if let Err(e) = std::fs::create_dir_all(&d) {
            panic!("{}: {e}", d.display());
        }
        Scratch(d)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, body: &str) {
        let p = self.0.join(name);
        if let Some(parent) = p.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                panic!("{}: {e}", parent.display());
            }
        }
        if let Err(e) = std::fs::write(&p, body) {
            panic!("{}: {e}", p.display());
        }
    }

    // Cargo builds the binary for integration tests and names its path, whatever the
    // target dir is.
    fn bin(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_aep-tla-verify"));
        c.current_dir(&self.0);
        c
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const GOOD_TLA: &str = "---- MODULE Good ----\nVARIABLES x\nInit == x = 0\nNext == x' = 1 - x\nSpec == Init /\\ [][Next]_x /\\ WF_x(Next)\nTypeOK == x \\in {0, 1}\nFlips == []<>(x = 1)\n====\n";
const GOOD_CFG: &str =
    "SPECIFICATION Spec\nINVARIANT TypeOK\nPROPERTY Flips\nCHECK_DEADLOCK TRUE\n";

#[test]
fn profile_off_no_files_exits_0() {
    let d = Scratch::new("empty");
    let models = d.path().join("models");
    std::fs::create_dir_all(&models).expect("mkdir");
    let st = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg(&models)
        .status()
        .expect("run");
    assert_eq!(st.code(), Some(0));
}

#[test]
fn no_arguments_is_a_usage_error() {
    let d = Scratch::new("usage");
    let st = d.bin().env("AEP_TLA_PROFILE", "off").status().expect("run");
    assert_eq!(st.code(), Some(2));
}

#[test]
fn missing_path_denies() {
    let d = Scratch::new("missing");
    let st = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg("/nonexistent/aep-tla-model.tla")
        .status()
        .expect("run");
    assert_eq!(st.code(), Some(1));
}

#[test]
fn unknown_profile_nonzero() {
    let d = Scratch::new("profile");
    let st = d
        .bin()
        .env("AEP_TLA_PROFILE", "bogus")
        .arg(".")
        .status()
        .expect("run");
    assert_ne!(st.code(), Some(0));
}

#[test]
fn malformed_tla_nonzero_on_off() {
    let d = Scratch::new("bad");
    d.write("bad.tla", "not a module\n");
    let st = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg("bad.tla")
        .status()
        .expect("run");
    assert_ne!(st.code(), Some(0));
}

#[test]
fn good_model_passes_on_off() {
    let d = Scratch::new("good");
    d.write("Good.tla", GOOD_TLA);
    d.write("Good.cfg", GOOD_CFG);
    let st = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg("Good.tla")
        .status()
        .expect("run");
    assert_eq!(st.code(), Some(0));
}

#[test]
fn deadlock_check_off_denies_on_every_profile() {
    let d = Scratch::new("nodeadlock");
    d.write("Good.tla", GOOD_TLA);
    d.write(
        "Good.cfg",
        &GOOD_CFG.replace("CHECK_DEADLOCK TRUE", "CHECK_DEADLOCK FALSE"),
    );
    let out = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg("Good.tla")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("deadlock-check-off"));
}

#[test]
fn module_name_must_match_the_file() {
    let d = Scratch::new("name");
    d.write("Other.tla", GOOD_TLA);
    d.write("Other.cfg", GOOD_CFG);
    let out = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg("Other.tla")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("module-name-mismatch"));
}

#[test]
fn strict_without_tlc_denies() {
    let d = Scratch::new("strict");
    d.write("Good.tla", GOOD_TLA);
    d.write("Good.cfg", GOOD_CFG);
    // No PATH and no named tool or jar: TLC cannot be found.
    let out = d
        .bin()
        .env_clear()
        .env("AEP_TLA_PROFILE", "strict")
        .env("AEP_TLA_TLC_JAR", "/nonexistent/tla2tools.jar")
        .arg("Good.tla")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("tlc-missing"));
}

#[test]
fn warn_without_tlc_passes_with_a_warning() {
    let d = Scratch::new("warn");
    d.write("Good.tla", GOOD_TLA);
    d.write("Good.cfg", GOOD_CFG);
    let out = d
        .bin()
        .env_clear()
        .env("AEP_TLA_PROFILE", "warn")
        .env("AEP_TLA_TLC_JAR", "/nonexistent/tla2tools.jar")
        .arg("Good.tla")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("warning"));
}

#[test]
fn literate_tla_md_passes_and_writes_summary_and_custom_audit() {
    let d = Scratch::new("literate");
    let md = format!("# Good\n\n```tla\n{GOOD_TLA}```\n");
    d.write("specs/Good.tla.md", &md);
    d.write("specs/Good.cfg", GOOD_CFG);
    let audit = d.path().join("custom/audit.rec");
    let summary = d.path().join("custom/summary.md");
    let out = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg("--audit-path")
        .arg(&audit)
        .arg("--summary-md")
        .arg(&summary)
        .arg("specs")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0));
    let audit_body = std::fs::read_to_string(&audit).unwrap_or_default();
    assert!(audit_body.contains("model: Good.tla.md"));
    assert!(audit_body.contains("verdict: allow"));
    let summary_body = std::fs::read_to_string(&summary).unwrap_or_default();
    assert!(summary_body.contains("| `Good.tla.md` | allow |"));
}

#[test]
fn gap_sibling_field_obeys_off_warn_strict_and_traversal_rules() {
    let d = Scratch::new("gap");
    d.write(
        "missing.gap",
        "metadata:\n  name: missing-demo\n  tla_plus: Missing.tla\n",
    );
    d.write(
        "traversal.gap",
        "metadata:\n  name: escape-demo\n  tla_plus: ../Escape.tla\n",
    );
    d.write(
        "valid.gap",
        "metadata:\n  name: valid-demo\n  tla_plus: Good.tla\n",
    );
    d.write("Good.tla", GOOD_TLA);
    d.write("Good.cfg", GOOD_CFG);

    let off = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg("missing.gap")
        .output()
        .expect("run");
    assert_eq!(off.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&off.stdout).contains("gap-ignored-off"));

    let warn = d
        .bin()
        .env("AEP_TLA_PROFILE", "warn")
        .arg("missing.gap")
        .output()
        .expect("run");
    assert_eq!(warn.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&warn.stdout).contains("gap-tla-missing"));

    let strict = d
        .bin()
        .env("AEP_TLA_PROFILE", "strict")
        .arg("missing.gap")
        .output()
        .expect("run");
    assert_eq!(strict.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&strict.stdout).contains("gap-tla-missing"));

    let trav = d
        .bin()
        .env("AEP_TLA_PROFILE", "warn")
        .arg("traversal.gap")
        .output()
        .expect("run");
    assert_eq!(trav.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&trav.stdout).contains("gap-tla-traversal"));
}

#[test]
fn apalache_solver_missing_tool_obeys_off_warn_strict() {
    let d = Scratch::new("apalache");
    d.write("Good.tla", GOOD_TLA);
    d.write("Good.cfg", GOOD_CFG);

    let off = d
        .bin()
        .env_clear()
        .env("AEP_TLA_PROFILE", "off")
        .env("AEP_TLA_SOLVER", "apalache")
        .arg("Good.tla")
        .output()
        .expect("run");
    assert_eq!(off.status.code(), Some(0));

    let warn = d
        .bin()
        .env_clear()
        .env("AEP_TLA_PROFILE", "warn")
        .env("AEP_TLA_SOLVER", "apalache")
        .arg("Good.tla")
        .output()
        .expect("run");
    assert_eq!(warn.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&warn.stdout).contains("apalache-missing"));

    let strict = d
        .bin()
        .env_clear()
        .env("AEP_TLA_PROFILE", "strict")
        .env("AEP_TLA_SOLVER", "apalache")
        .arg("Good.tla")
        .output()
        .expect("run");
    assert_eq!(strict.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&strict.stdout).contains("apalache-missing"));
}

#[test]
fn models_header_drift_denies_and_vacuous_buggy_cfg_denies() {
    let d = Scratch::new("drift-vacuity");
    d.write("Cargo.toml", "[workspace]\n");
    d.write("AEP-Components/.keep", "");
    d.write(
        "AEP-Components/tla/Good.tla",
        "\\* Models: AEP-Components/missing_source.rs\n---- MODULE Good ----\nVARIABLES x\nInit == x = 0\nNext == x' = 1 - x\nSpec == Init /\\ [][Next]_x /\\ WF_x(Next)\nTypeOK == x \\in {0, 1}\nFlips == []<>(x = 1)\n====\n",
    );
    d.write("AEP-Components/tla/Good.cfg", GOOD_CFG);

    let drift_out = d
        .bin()
        .env("AEP_TLA_PROFILE", "off")
        .arg("AEP-Components/tla/Good.tla")
        .output()
        .expect("run drift");
    assert_eq!(drift_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&drift_out.stdout).contains("models-header-drift"));

    if aep_tla_verify::tlc::available() {
        let v = Scratch::new("vacuous-buggy");
        let valid_tla = "---- MODULE Good ----\nEXTENDS Naturals\nVARIABLES x\nInit == x = 0\nNext == x' = 1 - x\nSpec == Init /\\ [][Next]_x /\\ WF_x(Next)\nTypeOK == x \\in {0, 1}\nFlips == []<>(x = 1)\n====\n";
        v.write("Good.tla", valid_tla);
        v.write("Good.cfg", GOOD_CFG);
        // Deliberately vacuous buggy config (same passing Spec!) must be denied by strict TLC.
        v.write("Good_Buggy.cfg", GOOD_CFG);
        let vac = v
            .bin()
            .env("AEP_TLA_PROFILE", "strict")
            .arg("Good.tla")
            .output()
            .expect("run vacuous");
        assert_eq!(vac.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&vac.stdout).contains("vacuous-buggy-cfg"),
            "stdout: {}",
            String::from_utf8_lossy(&vac.stdout)
        );
    }
}
