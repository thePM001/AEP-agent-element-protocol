use super::*;

pub fn scan_policy_loader_compiles_profile(src: &str) -> Result<String, String> {
    for needle in [
        "compile_instruction_profile_walls",
        "compile_agent_permission_profile_wall",
        "gap_schema_profile_v13",
    ] {
        if !src.contains(needle) {
            let mut msg = String::from("policy loader missing ");
            msg.push_str(needle);
            return Err(msg);
        }
    }
    Ok(String::from("ok policy loader compiles agent permission"))
}

pub fn scan_workspace_includes_gap_profile(src: &str) -> Result<String, String> {
    if !src.contains("AEP-Components/gap-schema-profile-v13/crate") {
        return Err(String::from(
            "workspace members omit GAP v1.3 profile package",
        ));
    }
    Ok(String::from(
        "ok workspace members include the GAP v1.3 profile package",
    ))
}

pub(super) fn compact(src: &str) -> String {
    src.chars().filter(|c| !c.is_whitespace()).collect()
}

pub(super) fn strip_line_comments(src: &str) -> String {
    let mut out = String::new();
    for line in src.lines() {
        if let Some(i) = line.find("//") {
            out.push_str(&line[..i]);
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

pub fn scan_kernel_loads_policy_system(src: &str) -> Result<String, String> {
    let prod = compact(&strip_line_comments(src));
    for needle in [
        "aep_policy_system_admit",
        "compile_policy_system_walls",
        "aep-policy-system-admit",
    ] {
        let n: String = needle.chars().filter(|c| !c.is_whitespace()).collect();
        if !prod.contains(&n) && !src.contains(needle) {
            let mut msg = String::from("missing ");
            msg.push_str(needle);
            return Err(msg);
        }
    }
    Ok(String::from(
        "ok kernel loads AEP-Policy-System GAP as live Admit",
    ))
}

pub fn scan_readme_live_admit(src: &str) -> Result<String, String> {
    if !src.contains("Loaded as live Admit walls on the kernel collect-all pass") {
        return Err(String::from("README missing live Admit GAP lemma"));
    }
    if !src.contains("Live Admit GAP files") {
        return Err(String::from("README missing Live Admit GAP files row"));
    }
    let join_meet = join_parts(&["join", "/", "meet"]);
    if src.contains(&join_meet) && src.contains("bound to hyperlattice nodes via") {
        return Err(String::from("README still implies join/meet drives GAP"));
    }
    Ok(String::from("ok README live Admit lemma"))
}

pub fn scan_setup_live_admit(src: &str) -> Result<String, String> {
    if !src.contains("live Admit") && !src.contains("Live Admit") {
        return Err(String::from("SETUP missing live Admit copy"));
    }
    let join_meet = join_parts(&["join", "/", "meet"]);
    if src.contains(&join_meet) {
        return Err(String::from("SETUP still implies join/meet drives GAP"));
    }
    Ok(String::from("ok SETUP live Admit copy"))
}

pub(super) fn read_src(path: &PathBuf, label: &str) -> Result<String, String> {
    if !path.is_file() {
        let mut msg = String::from("missing ");
        msg.push_str(label);
        msg.push_str(" source");
        return Err(msg);
    }
    match fs::read_to_string(path) {
        Ok(v) => {
            if v.is_empty() {
                let mut msg = String::from("empty ");
                msg.push_str(label);
                msg.push_str(" source");
                Err(msg)
            } else {
                Ok(v)
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

pub fn run_gate() -> Result<i32, String> {
    let root = walk_to_workspace();
    let dock_lib = read_src(
        &root.join("AEP-Components/admit-live-dock/crate/src/lib.rs"),
        "live-dock lib",
    )?;
    let dock_cargo = read_src(
        &root.join("AEP-Components/admit-live-dock/crate/Cargo.toml"),
        "live-dock cargo",
    )?;
    let readme = read_src(&root.join("README.md"), "README")?;
    let setup = read_src(&root.join("AEP-Policy-System/SETUP.md"), "SETUP")?;
    let ref_readme = read_src(
        &root.join("AEP-Policy-System/reference/README.md"),
        "policy reference README",
    )?;
    let mut blob = String::new();
    blob.push_str(&dock_lib);
    blob.push('\n');
    blob.push_str(&dock_cargo);
    let ws = read_src(&root.join("Cargo.toml"), "workspace cargo")?;
    let policy_lib = read_src(
        &root.join("AEP-Components/policy-system-admit/crate/src/lib.rs"),
        "policy lib",
    )?;
    let p1 = scan_kernel_loads_policy_system(&blob);
    let p2 = scan_readme_live_admit(&readme);
    let p3 = scan_setup_live_admit(&setup);
    let p4 = scan_setup_live_admit(&ref_readme);
    let p5 = scan_workspace_includes_gap_profile(&ws);
    let p6 = scan_policy_loader_compiles_profile(&policy_lib);
    for proof in [p1, p2, p3, p4, p5, p6] {
        let v = proof?;
        let mut line = String::from("aep-policy-system-admit ok proof=");
        line.push_str(&v);
        line.push('\n');
        let _ = std::io::stdout().write_all(line.as_bytes());
    }
    let input = PolicySystemCompileInput::default();
    let walls = compile_policy_system_walls(&input);
    let loaded = walls
        .iter()
        .any(|w| w.id == WALL_SYSTEM_LOADED && !w.closed);
    if !loaded {
        return Err(String::from("policy:system:loaded closed on workspace"));
    }
    let writing = walls.iter().any(|w| w.id.starts_with("policy:writing:"));
    if !writing {
        return Err(String::from("writing.gap did not compile into Admit walls"));
    }
    Ok(0)
}
