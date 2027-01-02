#![forbid(unsafe_code)]

//! Compiled native Lean 4 vs pure-Rust differential verification oracle test suite.
//!
//! Executes 12,000 deterministic golden and pseudo-random vectors (2,000 per kernel
//! across all six AEP 2.9 Tier E2 boundaries: Smoke, AdmitKernel, DispatchGate,
//! GapCanon, UcbJournal and AdmitSheaf) comparing live pure-Rust crate execution
//! bit-for-bit against the compiled native Lean 4 binary `aep-diff-oracle`.
//!
//! Build artifacts stay strictly inside `CARGO_TARGET_TMPDIR` so the source tree
//! never accumulates `.lake/` build outputs during `cargo test`.

use aep_admit::sheaf_gluing::{
    glue_policy_cover, Cycle3Cell, EdgeRestriction, IncidenceSign, OverlapEdge, PolicyCover,
    PolicySection, SheafError, StalkDigest,
};
use aep_admit_kernel::{eval_admit, AdmitVerdict, WallId, WallOutcome, WallReading};
use aep_dispatch_gate_kernel::{
    step_gate, DispatchGateError, DispatchTarget, GateAction, GateState,
};
use aep_lean_verify::smoke_kernel::{
    smoke_admit_two_walls, AdmitOutcome, WallVerdict as SmokeVerdict,
};
use aep_ucb_journal_kernel::{
    append_record, recover_verified_prefix, rollback_named_bytes, verify_chain_bytes,
    ByteChainedRecord, FnMac, KernelJournalError, PendingRecord, GENESIS_DIGEST,
};
use gap_canon_kernel::{
    canonicalize_ast, compose_policies, decode_canonical, encode_canonical, policy_allows,
    ActionKind, AgentPermission, CompositionKind, GapPolicyAst, PolicyAttr, PolicyRequest,
    Stability,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const VECTORS_PER_KERNEL: usize = 2_000;
static ORACLE_BIN: OnceLock<Result<PathBuf, String>> = OnceLock::new();

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

fn lean_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn copy_lean_sources(src: &Path, dst: &Path) -> Result<bool, String> {
    let mut changed = false;
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            "target" | ".lake" | "build" | ".git" | "tests" | "src"
        ) {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if from.is_dir() {
            if copy_lean_sources(&from, &to)? {
                changed = true;
            }
        } else if from.is_file() {
            let needs_copy = match (fs::read(&from), fs::read(&to)) {
                (Ok(src_bytes), Ok(dst_bytes)) => src_bytes != dst_bytes,
                _ => true,
            };
            if needs_copy {
                fs::copy(&from, &to)
                    .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

fn resolve_lake_bin() -> Result<PathBuf, String> {
    if let Ok(explicit) = std::env::var("AEP_LEAN_LAKE_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Some(tc) = aep_lean_verify::lake_exec::discover_lake_toolchain(None, None) {
        return Ok(tc.lake_exe);
    }
    Err("pinned lake binary not found in /opt/aep-lean, PATH or HOME/.elan/bin".to_string())
}

fn ensure_diff_oracle_binary() -> Result<PathBuf, String> {
    ORACLE_BIN
        .get_or_init(|| {
            if let Ok(explicit) = std::env::var("AEP_DIFF_ORACLE_BIN") {
                let p = PathBuf::from(explicit.trim());
                if p.is_file() {
                    return Ok(p);
                }
            }
            let tmp_base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
            fs::create_dir_all(&tmp_base)
                .map_err(|e| format!("mkdir {}: {e}", tmp_base.display()))?;
            let lock_path = tmp_base.join("aep-diff-oracle-build.lock");
            let lock_file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&lock_path)
                .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
            lock_file
                .lock()
                .map_err(|e| format!("lock {}: {e}", lock_path.display()))?;

            let build_root = tmp_base.join("aep-diff-oracle-build");
            let bin = build_root.join(".lake/build/bin/aep-diff-oracle");
            let stamp = build_root.join(".oracle-built-ok");
            let changed = copy_lean_sources(&lean_dir(), &build_root)?;
            if !changed && bin.is_file() && stamp.is_file() {
                return Ok(bin);
            }
            let _ = fs::remove_file(&stamp);
            let lake_bin = resolve_lake_bin()?;
            let bin_dir = lake_bin
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("/opt/aep-lean/lean/bin"));
            let path_env = format!("{}:/usr/bin:/bin", bin_dir.display());
            let out = Command::new(&lake_bin)
                .arg("build")
                .arg("aep-diff-oracle")
                .current_dir(&build_root)
                .env_clear()
                .env("PATH", &path_env)
                .env("HOME", &build_root)
                .env("TMPDIR", &build_root)
                .output()
                .map_err(|e| format!("spawn lake build aep-diff-oracle: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "lake build aep-diff-oracle failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            if !bin.is_file() {
                return Err(format!(
                    "aep-diff-oracle binary missing after build: {}",
                    bin.display()
                ));
            }
            fs::write(&stamp, b"ok\n").map_err(|e| format!("write {}: {e}", stamp.display()))?;
            Ok(bin)
        })
        .clone()
}

fn run_oracle_batch(bin: &Path, queries: &[String]) -> Result<Vec<String>, String> {
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "failed to open oracle stdin".to_string())?;
        for q in queries {
            stdin
                .write_all(q.as_bytes())
                .and_then(|_| stdin.write_all(b"\n"))
                .map_err(|e| format!("write oracle stdin: {e}"))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("wait oracle: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "oracle exited nonzero ({:?}): stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<String> = stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() != queries.len() {
        return Err(format!(
            "oracle output count mismatch: got {} for {} queries",
            lines.len(),
            queries.len()
        ));
    }
    Ok(lines)
}

fn bytes_to_hex(bs: &[u8]) -> String {
    let mut s = String::with_capacity(bs.len() * 2);
    for b in bs {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn pick_token(rng: &mut SplitMix64, pool: &[&str]) -> String {
    pool[rng.next_usize(pool.len())].to_string()
}

fn build_smoke_vectors(rng: &mut SplitMix64) -> (Vec<String>, Vec<String>) {
    let mut queries = Vec::with_capacity(VECTORS_PER_KERNEL);
    let mut expected = Vec::with_capacity(VECTORS_PER_KERNEL);
    let golden = [
        (SmokeVerdict::OpenWall, SmokeVerdict::OpenWall),
        (SmokeVerdict::OpenWall, SmokeVerdict::Closed(0)),
        (SmokeVerdict::Closed(255), SmokeVerdict::OpenWall),
        (SmokeVerdict::Closed(7), SmokeVerdict::Closed(7)),
        (SmokeVerdict::Closed(19), SmokeVerdict::Closed(3)),
        (SmokeVerdict::Closed(3), SmokeVerdict::Closed(19)),
    ];
    for idx in 0..VECTORS_PER_KERNEL {
        let (w1, w2) = if idx < golden.len() {
            golden[idx]
        } else {
            let mk = |r: &mut SplitMix64| {
                if r.next_usize(3) == 0 {
                    SmokeVerdict::OpenWall
                } else {
                    SmokeVerdict::Closed((r.next_u64() & 0xff) as u8)
                }
            };
            (mk(rng), mk(rng))
        };
        let enc = |w: SmokeVerdict| match w {
            SmokeVerdict::OpenWall => (0u8, 0u8),
            SmokeVerdict::Closed(c) => (1u8, c),
        };
        let (t1, v1) = enc(w1);
        let (t2, v2) = enc(w2);
        queries.push(format!("SMOKE {t1} {v1} {t2} {v2}"));
        let out = match smoke_admit_two_walls(w1, w2) {
            AdmitOutcome::Allow => "allow".to_string(),
            AdmitOutcome::DenySingle(c) => format!("single:{c}"),
            AdmitOutcome::DenyPair(a, b) => format!("pair:{a},{b}"),
        };
        expected.push(out);
    }
    (queries, expected)
}

fn build_admit_vectors(rng: &mut SplitMix64) -> (Vec<String>, Vec<String>) {
    let reasons_pool = ["", "r0", "r1", "alpha", "beta", "deny_x", "z_last"];
    let mut queries = Vec::with_capacity(VECTORS_PER_KERNEL);
    let mut expected = Vec::with_capacity(VECTORS_PER_KERNEL);

    for idx in 0..VECTORS_PER_KERNEL {
        let mut readings: Vec<WallReading> = Vec::new();
        let mut parts: Vec<String> = Vec::new();

        if idx == 0 {
            // Golden empty wall set -> DENY on miss across all 15 core walls.
        } else if idx == 1 {
            // Golden all 15 walls open -> allow.
            for (wi, &wall) in WallId::ALL.iter().enumerate() {
                readings.push(WallReading::open(wall));
                parts.push(format!("{wi}:0:-"));
            }
        } else if idx == 2 {
            // Golden all 15 walls open in reverse order -> allow.
            for (wi, &wall) in WallId::ALL.iter().enumerate().rev() {
                readings.push(WallReading::open(wall));
                parts.push(format!("{wi}:0:-"));
            }
        } else if idx % 5 == 0 {
            // All 15 walls open with 0..3 random overrides or duplicates.
            let mut order: Vec<usize> = (0..WallId::ALL.len()).collect();
            for i in (1..order.len()).rev() {
                let j = rng.next_usize(i + 1);
                order.swap(i, j);
            }
            for wi in order {
                let kind = if rng.next_usize(12) == 0 {
                    1 + rng.next_usize(3)
                } else {
                    0
                };
                let rstr = pick_token(rng, &reasons_pool);
                let enc_r = if rstr.is_empty() { "-" } else { rstr.as_str() };
                let outcome = match kind {
                    0 => WallOutcome::Open,
                    1 => WallOutcome::Closed(rstr.clone()),
                    2 => WallOutcome::Missing,
                    _ => WallOutcome::Unverified(rstr.clone()),
                };
                readings.push(WallReading::new(WallId::ALL[wi], outcome));
                parts.push(format!("{wi}:{kind}:{enc_r}"));
            }
        } else {
            let count = rng.next_usize(22);
            for _ in 0..count {
                let wi = rng.next_usize(WallId::ALL.len());
                let kind = rng.next_usize(4);
                let rstr = pick_token(rng, &reasons_pool);
                let enc_r = if rstr.is_empty() { "-" } else { rstr.as_str() };
                let outcome = match kind {
                    0 => WallOutcome::Open,
                    1 => WallOutcome::Closed(rstr.clone()),
                    2 => WallOutcome::Missing,
                    _ => WallOutcome::Unverified(rstr.clone()),
                };
                readings.push(WallReading::new(WallId::ALL[wi], outcome));
                parts.push(format!("{wi}:{kind}:{enc_r}"));
            }
        }

        let spec = if parts.is_empty() {
            "EMPTY".to_string()
        } else {
            parts.join(";")
        };
        queries.push(format!("ADMIT {spec}"));

        let dec = eval_admit(&readings);
        let verdict_str = match dec.verdict {
            AdmitVerdict::Allow => "allow",
            AdmitVerdict::Deny => "deny",
        };
        let closed_str = dec
            .closed
            .iter()
            .map(|cw| format!("{}:{}", cw.wall as usize, cw.reasons.join(",")))
            .collect::<Vec<_>>()
            .join(";");
        let open_str = dec
            .open
            .iter()
            .map(|w| (*w as usize).to_string())
            .collect::<Vec<_>>()
            .join(",");
        expected.push(format!("{verdict_str}|{closed_str}|{open_str}"));
    }
    (queries, expected)
}

fn dispatch_err_code(err: DispatchGateError) -> u8 {
    match err {
        DispatchGateError::EmptyPayloadDigest => 1,
        DispatchGateError::EmptyActionId => 2,
        DispatchGateError::AdmitDenied => 3,
        DispatchGateError::InvalidCommitEventId => 4,
        DispatchGateError::ZeroLogSequence => 5,
        DispatchGateError::CommitReceiptMismatch => 6,
        DispatchGateError::TargetMismatch => 7,
        DispatchGateError::MissingPriorState => 8,
    }
}

fn build_dispatch_vectors(rng: &mut SplitMix64) -> (Vec<String>, Vec<String>) {
    let digs = ["-", "d1", "d2", "sha_a", "sha_b"];
    let acts = ["-", "act1", "run", "launch"];
    let mut queries = Vec::with_capacity(VECTORS_PER_KERNEL);
    let mut expected = Vec::with_capacity(VECTORS_PER_KERNEL);

    for idx in 0..VECTORS_PER_KERNEL {
        let mut st = GateState::initial();
        let mut q_ops = Vec::new();
        let mut exp_ops = Vec::new();

        let steps = if idx < 4 { 4 } else { 1 + rng.next_usize(9) };
        let mut cur_dig = "d1".to_string();
        let mut cur_ev = 1u64;
        for step in 0..steps {
            let choice = if idx == 0 {
                // Golden full dock flow.
                match step {
                    0 => 0,
                    1 => 1,
                    2 => 2,
                    _ => 3,
                }
            } else if idx == 1 {
                // Golden full caw flow.
                match step {
                    0 => 5,
                    1 => 1,
                    2 => 2,
                    _ => 4,
                }
            } else {
                rng.next_usize(6)
            };
            let (q_tok, action) = match choice {
                0 => {
                    let d = if idx == 0 {
                        "d1".to_string()
                    } else {
                        pick_token(rng, &digs)
                    };
                    let a = if idx == 0 {
                        "act1".to_string()
                    } else {
                        pick_token(rng, &acts)
                    };
                    let tgt = 0usize;
                    if d != "-" {
                        cur_dig = d.clone();
                    }
                    (
                        format!("P:{d}:{a}:{tgt}"),
                        GateAction::Propose {
                            payload_digest: if d == "-" { String::new() } else { d },
                            action_id: if a == "-" { String::new() } else { a },
                            target: DispatchTarget::Dock,
                        },
                    )
                }
                5 => {
                    let d = if idx == 1 {
                        "d2".to_string()
                    } else {
                        pick_token(rng, &digs)
                    };
                    let a = if idx == 1 {
                        "launch".to_string()
                    } else {
                        pick_token(rng, &acts)
                    };
                    let tgt = 1usize;
                    if d != "-" {
                        cur_dig = d.clone();
                    }
                    (
                        format!("P:{d}:{a}:{tgt}"),
                        GateAction::Propose {
                            payload_digest: if d == "-" { String::new() } else { d },
                            action_id: if a == "-" { String::new() } else { a },
                            target: DispatchTarget::Caw,
                        },
                    )
                }
                1 => {
                    let al = if idx < 2 { 1 } else { rng.next_usize(2) };
                    (
                        format!("E:{al}"),
                        GateAction::EvaluateAdmit { allow: al == 1 },
                    )
                }
                2 => {
                    let ev = if idx < 2 {
                        10
                    } else if rng.next_usize(5) == 0 {
                        0
                    } else {
                        1 + (rng.next_u64() % 5)
                    };
                    cur_ev = ev;
                    let d = if idx < 2 || rng.next_usize(2) == 0 {
                        cur_dig.clone()
                    } else {
                        pick_token(rng, &digs)
                    };
                    (
                        format!("C:{ev}:{d}"),
                        GateAction::CommitEvidence {
                            event_id: ev,
                            committed_payload_digest: if d == "-" { String::new() } else { d },
                        },
                    )
                }
                3 => {
                    let ev = if idx < 2 || rng.next_usize(2) == 0 {
                        cur_ev
                    } else {
                        rng.next_u64() % 6
                    };
                    let d = if idx < 2 || rng.next_usize(2) == 0 {
                        cur_dig.clone()
                    } else {
                        pick_token(rng, &digs)
                    };
                    (
                        format!("D:{ev}:{d}"),
                        GateAction::MintDockCap {
                            expected_event_id: ev,
                            expected_payload_digest: if d == "-" { String::new() } else { d },
                        },
                    )
                }
                _ => {
                    let ev = if idx < 2 || rng.next_usize(2) == 0 {
                        cur_ev
                    } else {
                        rng.next_u64() % 6
                    };
                    let d = if idx < 2 || rng.next_usize(2) == 0 {
                        cur_dig.clone()
                    } else {
                        pick_token(rng, &digs)
                    };
                    (
                        format!("W:{ev}:{d}"),
                        GateAction::MintCawCap {
                            expected_event_id: ev,
                            expected_payload_digest: if d == "-" { String::new() } else { d },
                        },
                    )
                }
            };
            q_ops.push(q_tok);
            match step_gate(&mut st, action) {
                Ok(()) => exp_ops.push(format!(
                    "ok:{}:{}:{}",
                    st.step_count(),
                    st.committed_log().len(),
                    st.emitted_caps().len()
                )),
                Err(e) => exp_ops.push(format!("err:{}", dispatch_err_code(e))),
            }
        }
        queries.push(format!("DISPATCH {}", q_ops.join(";")));
        expected.push(exp_ops.join(";"));
    }
    (queries, expected)
}

fn gen_str_list(rng: &mut SplitMix64, pool: &[&str], max_len: usize) -> (Vec<String>, String) {
    let n = rng.next_usize(max_len + 1);
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(pick_token(rng, pool));
    }
    let enc = if v.is_empty() {
        "-".to_string()
    } else {
        v.join(",")
    };
    (v, enc)
}

fn gen_gap_policy(rng: &mut SplitMix64) -> (GapPolicyAst, String) {
    let doms = ["sec", "net", "fs", "io"];
    let ids = ["id1", "id2", "id3", "id9"];
    let guards = ["g1", "g2", "g3"];
    let wraps = ["w1", "w2", "w3"];
    let invs = ["invA", "invB", "invC"];
    let agents = ["ag1", "ag2", "ag3"];
    let acts = ["read", "write", "exec"];
    let keys = ["k1", "k2", "k3"];
    let vals = ["v1", "v2", "v3"];

    let schema_version = (1 + (rng.next_u64() % 3)) as u16;
    let (address_domains, enc_dom) = gen_str_list(rng, &doms, 3);
    let (address_ids, enc_id) = gen_str_list(rng, &ids, 3);
    let (guard_list, enc_g) = gen_str_list(rng, &guards, 2);
    let ak_idx = rng.next_usize(5);
    let action_kind = match ak_idx {
        0 => ActionKind::Template,
        1 => ActionKind::Structured,
        2 => ActionKind::Code,
        3 => ActionKind::Reference,
        _ => ActionKind::Pipeline,
    };
    let ck_idx = rng.next_usize(6);
    let composition_kind = match ck_idx {
        0 => CompositionKind::Atomic,
        1 => CompositionKind::Sequence,
        2 => CompositionKind::Conditional,
        3 => CompositionKind::Loop,
        4 => CompositionKind::Parallel,
        _ => CompositionKind::Abstraction,
    };
    let weight_micros = (rng.next_u64() % 1_000_001) as u32;
    let enabled = rng.next_usize(5) != 0;
    let st_idx = rng.next_usize(4);
    let stability = match st_idx {
        0 => Stability::Experimental,
        1 => Stability::Beta,
        2 => Stability::Stable,
        _ => Stability::Deprecated,
    };
    let (required_wraps, enc_w) = gen_str_list(rng, &wraps, 2);

    let np = rng.next_usize(4);
    let mut allowed_permissions = Vec::with_capacity(np);
    let mut perm_toks = Vec::with_capacity(np);
    for _ in 0..np {
        let ag = pick_token(rng, &agents);
        let ac = pick_token(rng, &acts);
        perm_toks.push(format!("{ag}:{ac}"));
        allowed_permissions.push(AgentPermission {
            agent_id: ag,
            action: ac,
        });
    }
    let enc_p = if perm_toks.is_empty() {
        "-".to_string()
    } else {
        perm_toks.join(",")
    };

    let (hard_invariants, enc_inv) = gen_str_list(rng, &invs, 2);
    let (denied_actions, enc_den) = gen_str_list(rng, &acts, 2);

    let na = rng.next_usize(3);
    let mut attributes = Vec::with_capacity(na);
    let mut attr_toks = Vec::with_capacity(na);
    for _ in 0..na {
        let k = pick_token(rng, &keys);
        let v = pick_token(rng, &vals);
        attr_toks.push(format!("{k}:{v}"));
        attributes.push(PolicyAttr { key: k, value: v });
    }
    let enc_attr = if attr_toks.is_empty() {
        "-".to_string()
    } else {
        attr_toks.join(",")
    };

    let ast = GapPolicyAst {
        schema_version,
        address_domains,
        address_ids,
        guards: guard_list,
        action_kind,
        composition_kind,
        weight_micros,
        enabled,
        stability,
        required_wraps,
        allowed_permissions,
        hard_invariants,
        denied_actions,
        attributes,
    };
    let enc = format!(
        "{schema_version};{enc_dom};{enc_id};{enc_g};{ak_idx};{ck_idx};{weight_micros};{};{st_idx};{enc_w};{enc_p};{enc_inv};{enc_den};{enc_attr}",
        if enabled { 1 } else { 0 }
    );
    (ast, enc)
}

fn build_gapc_vectors(rng: &mut SplitMix64) -> (Vec<String>, Vec<String>) {
    let agents = ["ag1", "ag2", "ag3"];
    let acts = ["read", "write", "exec"];
    let wraps = ["w1", "w2", "w3"];
    let invs = ["invA", "invB", "invC"];
    let mut queries = Vec::with_capacity(VECTORS_PER_KERNEL);
    let mut expected = Vec::with_capacity(VECTORS_PER_KERNEL);

    for _ in 0..VECTORS_PER_KERNEL {
        let (p1, enc1) = gen_gap_policy(rng);
        let (p2, enc2) = gen_gap_policy(rng);
        let ag = pick_token(rng, &agents);
        let ac = pick_token(rng, &acts);
        let (rw, enc_rw) = gen_str_list(rng, &wraps, 3);
        let (si, enc_si) = gen_str_list(rng, &invs, 3);
        let req = PolicyRequest {
            agent_id: ag.clone(),
            action: ac.clone(),
            wraps: rw,
            satisfied_invariants: si,
        };
        let enc_req = format!("{ag};{ac};{enc_rw};{enc_si}");
        queries.push(format!("GAPC {enc1}|{enc2}|{enc_req}"));

        let c1 = canonicalize_ast(&p1);
        let b1 = encode_canonical(&c1);
        let rt = match decode_canonical(&b1) {
            Ok(dec) if dec == c1 => "1",
            _ => "0",
        };
        let comp = compose_policies(&p1, &p2);
        let bcomp = encode_canonical(&comp);
        let a1 = if policy_allows(&p1, &req) { "1" } else { "0" };
        let a2 = if policy_allows(&p2, &req) { "1" } else { "0" };
        let ac_flag = if policy_allows(&comp, &req) { "1" } else { "0" };
        expected.push(format!(
            "{}|{rt}|{}|{a1},{a2},{ac_flag}",
            bytes_to_hex(&b1),
            bytes_to_hex(&bcomp)
        ));
    }
    (queries, expected)
}

fn det_ucb_mac(diff_id: &str, prev: &str, op: &str, payload: &[u8]) -> String {
    let mut h: u64 = 2_166_136_261;
    let mut mix = |bs: &[u8]| {
        for &b in bs {
            h = (h ^ u64::from(b)).wrapping_mul(16_777_619);
        }
    };
    mix(diff_id.as_bytes());
    mix(&[0xff]);
    mix(prev.as_bytes());
    mix(&[0xff]);
    mix(op.as_bytes());
    mix(&[0xff]);
    mix(payload);
    let bs = [
        ((h >> 24) & 0xff) as u8,
        ((h >> 16) & 0xff) as u8,
        ((h >> 8) & 0xff) as u8,
        (h & 0xff) as u8,
    ];
    bytes_to_hex(&bs)
}

fn ucb_err_name(e: &KernelJournalError) -> &'static str {
    match e {
        KernelJournalError::ChainBreak(_) => "chainBreak",
        KernelJournalError::NotTail => "notTail",
        KernelJournalError::UnknownId(_) => "unknownId",
        KernelJournalError::EmptyDiffId => "emptyDiffId",
        KernelJournalError::EmptyOperation => "emptyOperation",
        KernelJournalError::EmptyDigest => "emptyDigest",
    }
}

fn build_ucb_vectors(rng: &mut SplitMix64) -> (Vec<String>, Vec<String>) {
    let ids = ["-", "d1", "d2", "d3", "d4"];
    let ops = ["-", "put", "del", "seal"];
    let payloads = ["-", "p1", "hello", "bytes42"];
    let mac = FnMac(det_ucb_mac);
    let mut queries = Vec::with_capacity(VECTORS_PER_KERNEL);
    let mut expected = Vec::with_capacity(VECTORS_PER_KERNEL);

    for _ in 0..VECTORS_PER_KERNEL {
        let mut chain: Vec<ByteChainedRecord> = Vec::new();
        let mut q_ops = Vec::new();
        let mut exp_ops = Vec::new();
        let steps = 1 + rng.next_usize(8);
        for _ in 0..steps {
            match rng.next_usize(5) {
                0 => {
                    let id = pick_token(rng, &ids);
                    let op = pick_token(rng, &ops);
                    let pl = pick_token(rng, &payloads);
                    q_ops.push(format!("A:{id}:{op}:{pl}"));
                    let p = PendingRecord::new(
                        if id == "-" { String::new() } else { id },
                        if op == "-" { String::new() } else { op },
                        if pl == "-" {
                            Vec::new()
                        } else {
                            pl.into_bytes()
                        },
                    );
                    match append_record(&mac, Some(GENESIS_DIGEST), &chain, p) {
                        Ok(next) => {
                            chain = next;
                            exp_ops.push(format!("ok:{}", chain.len()));
                        }
                        Err(e) => exp_ops.push(format!("err:{}", ucb_err_name(&e))),
                    }
                }
                1 => {
                    let id = pick_token(rng, &ids);
                    q_ops.push(format!("R:{id}"));
                    let target = if id == "-" { String::new() } else { id };
                    match rollback_named_bytes(&chain, &[target]) {
                        Ok(prev) => {
                            chain = prev;
                            exp_ops.push(format!("ok:{}", chain.len()));
                        }
                        Err(e) => exp_ops.push(format!("err:{}", ucb_err_name(&e))),
                    }
                }
                2 => {
                    q_ops.push("V".to_string());
                    match verify_chain_bytes(&mac, Some(GENESIS_DIGEST), &chain) {
                        Ok(()) => exp_ops.push(format!("ok:{}", chain.len())),
                        Err(e) => exp_ops.push(format!("err:{}", ucb_err_name(&e))),
                    }
                }
                3 => {
                    q_ops.push("P".to_string());
                    chain = recover_verified_prefix(&mac, Some(GENESIS_DIGEST), &chain);
                    exp_ops.push(format!("ok:{}", chain.len()));
                }
                _ => {
                    let id = pick_token(rng, &ids);
                    let op = pick_token(rng, &ops);
                    let pl = pick_token(rng, &payloads);
                    q_ops.push(format!("X:{id}:{op}:{pl}"));
                    chain.push(ByteChainedRecord {
                        diff_id: if id == "-" { String::new() } else { id },
                        prev_digest: "badprev".to_string(),
                        record_digest: "baddig".to_string(),
                        operation: if op == "-" { String::new() } else { op },
                        payload_bytes: if pl == "-" {
                            Vec::new()
                        } else {
                            pl.into_bytes()
                        },
                    });
                    exp_ops.push(format!("ok:{}", chain.len()));
                }
            }
        }
        queries.push(format!("UCB {}", q_ops.join(";")));
        expected.push(exp_ops.join(";"));
    }
    (queries, expected)
}

fn format_stalk(s: StalkDigest) -> String {
    format!("{},{},{},{}", s[0], s[1], s[2], s[3])
}

fn rand_stalk(rng: &mut SplitMix64) -> StalkDigest {
    let base = rng.next_u64() % 3;
    [base, base + (rng.next_u64() % 2), rng.next_u64() % 3, 1]
}

fn sign_to_str(s: IncidenceSign) -> &'static str {
    match s {
        IncidenceSign::NegOne => "-1",
        IncidenceSign::Zero => "0",
        IncidenceSign::PosOne => "1",
    }
}

fn sheaf_err_str(e: &SheafError) -> String {
    match e {
        SheafError::EmptyCover => "err:emptyCover".to_string(),
        SheafError::MissingStalk { edge_id, chart_id } => {
            format!("err:missingStalk:{edge_id}:{chart_id}")
        }
        SheafError::DuplicateChart { chart_id } => format!("err:duplicateChart:{chart_id}"),
        SheafError::DuplicateRestriction { chart_id, edge_id } => {
            format!("err:duplicateRestriction:{chart_id}:{edge_id}")
        }
        SheafError::InvalidIncidence { edge_id } => format!("err:invalidIncidence:{edge_id}"),
        SheafError::OverlapDisagreement {
            edge_id,
            src_chart,
            dst_chart,
            ..
        } => format!("err:overlapDisagreement:{edge_id}:{src_chart}:{dst_chart}"),
        SheafError::CyclicObstruction {
            cycle_id,
            failing_edge_id,
        } => format!("err:cyclicObstruction:{cycle_id}:{failing_edge_id}"),
        SheafError::InvalidCycle { cycle_id } => format!("err:invalidCycle:{cycle_id}"),
    }
}

fn build_sheaf_vectors(rng: &mut SplitMix64) -> (Vec<String>, Vec<String>) {
    let mut queries = Vec::with_capacity(VECTORS_PER_KERNEL);
    let mut expected = Vec::with_capacity(VECTORS_PER_KERNEL);

    for idx in 0..VECTORS_PER_KERNEL {
        let cover = if idx == 0 {
            // Golden empty cover -> EmptyCover refusal.
            PolicyCover {
                required_charts: Vec::new(),
                sections: Vec::new(),
                overlaps: Vec::new(),
                cycles: Vec::new(),
            }
        } else if idx == 1 {
            // Golden agreeing triangle cycle -> ok.
            let st = [1, 2, 3, 4];
            PolicyCover {
                required_charts: vec![1, 2, 3],
                sections: vec![
                    PolicySection::uniform(1, st),
                    PolicySection::uniform(2, st),
                    PolicySection::uniform(3, st),
                ],
                overlaps: vec![
                    OverlapEdge::oriented(10, 1, 2, false),
                    OverlapEdge::oriented(11, 2, 3, false),
                    OverlapEdge::oriented(12, 3, 1, false),
                ],
                cycles: vec![Cycle3Cell {
                    cycle_id: 1,
                    chart_a: 1,
                    chart_b: 2,
                    chart_c: 3,
                    edge_ab: 10,
                    edge_bc: 11,
                    edge_ca: 12,
                }],
            }
        } else {
            let n_req = rng.next_usize(4);
            let required_charts: Vec<u32> = (1..=(n_req as u32)).collect();
            let shared_stalk = rand_stalk(rng);
            let n_sec = rng.next_usize(5);
            let mut sections = Vec::with_capacity(n_sec);
            for si in 0..n_sec {
                let cid = if rng.next_usize(8) == 0 {
                    1
                } else {
                    (si as u32) + 1
                };
                let stalk = if rng.next_usize(2) == 0 {
                    shared_stalk
                } else {
                    rand_stalk(rng)
                };
                let n_rest = rng.next_usize(3);
                let mut restrictions = Vec::with_capacity(n_rest);
                for ri in 0..n_rest {
                    let eid = if rng.next_usize(6) == 0 {
                        10
                    } else {
                        10 + (ri as u32)
                    };
                    let rst = if rng.next_usize(2) == 0 {
                        shared_stalk
                    } else {
                        rand_stalk(rng)
                    };
                    restrictions.push(EdgeRestriction {
                        edge_id: eid,
                        restricted_stalk: rst,
                    });
                }
                sections.push(PolicySection {
                    chart_id: cid,
                    stalk,
                    restrictions,
                });
            }
            let n_ov = rng.next_usize(4);
            let mut overlaps = Vec::with_capacity(n_ov);
            for oi in 0..n_ov {
                let eid = 10 + (oi as u32);
                let src = 1 + (rng.next_u64() % 3) as u32;
                let dst = 1 + (rng.next_u64() % 3) as u32;
                let pick_sign = |r: &mut SplitMix64| match r.next_usize(5) {
                    0 => IncidenceSign::Zero,
                    1 | 2 => IncidenceSign::NegOne,
                    _ => IncidenceSign::PosOne,
                };
                let (ss, ds) = if rng.next_usize(3) != 0 {
                    (IncidenceSign::NegOne, IncidenceSign::PosOne)
                } else {
                    (pick_sign(rng), pick_sign(rng))
                };
                let req_ex = rng.next_usize(4) == 0;
                overlaps.push(OverlapEdge {
                    edge_id: eid,
                    src_chart: src,
                    dst_chart: dst,
                    src_sign: ss,
                    dst_sign: ds,
                    require_explicit_restriction: req_ex,
                });
            }
            let cycles = if rng.next_usize(3) == 0 {
                vec![Cycle3Cell {
                    cycle_id: 1,
                    chart_a: 1,
                    chart_b: 2,
                    chart_c: 3,
                    edge_ab: 10,
                    edge_bc: 11,
                    edge_ca: 12,
                }]
            } else {
                Vec::new()
            };
            PolicyCover {
                required_charts,
                sections,
                overlaps,
                cycles,
            }
        };

        let req_str = if cover.required_charts.is_empty() {
            "-".to_string()
        } else {
            cover
                .required_charts
                .iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let sec_str = if cover.sections.is_empty() {
            "-".to_string()
        } else {
            cover
                .sections
                .iter()
                .map(|s| {
                    let rstr = if s.restrictions.is_empty() {
                        "-".to_string()
                    } else {
                        s.restrictions
                            .iter()
                            .map(|r| format!("{}={}", r.edge_id, format_stalk(r.restricted_stalk)))
                            .collect::<Vec<_>>()
                            .join("/")
                    };
                    format!("{}:{}:{}", s.chart_id, format_stalk(s.stalk), rstr)
                })
                .collect::<Vec<_>>()
                .join(";")
        };
        let ov_str = if cover.overlaps.is_empty() {
            "-".to_string()
        } else {
            cover
                .overlaps
                .iter()
                .map(|o| {
                    format!(
                        "{}:{}:{}:{}:{}:{}",
                        o.edge_id,
                        o.src_chart,
                        o.dst_chart,
                        sign_to_str(o.src_sign),
                        sign_to_str(o.dst_sign),
                        if o.require_explicit_restriction { 1 } else { 0 }
                    )
                })
                .collect::<Vec<_>>()
                .join(";")
        };
        let cyc_str = if cover.cycles.is_empty() {
            "-".to_string()
        } else {
            cover
                .cycles
                .iter()
                .map(|c| {
                    format!(
                        "{}:{}:{}:{}:{}:{}:{}",
                        c.cycle_id,
                        c.chart_a,
                        c.chart_b,
                        c.chart_c,
                        c.edge_ab,
                        c.edge_bc,
                        c.edge_ca
                    )
                })
                .collect::<Vec<_>>()
                .join(";")
        };
        queries.push(format!("SHEAF {req_str}|{sec_str}|{ov_str}|{cyc_str}"));

        let out = match glue_policy_cover(&cover) {
            Ok(glued) => format!("ok:{}:{}", glued.sections.len(), glued.edge_count),
            Err(e) => sheaf_err_str(&e),
        };
        expected.push(out);
    }
    (queries, expected)
}

#[test]
fn compiled_lean_differential_oracle_matches_all_six_rust_kernels_over_12000_vectors(
) -> Result<(), String> {
    let bin = ensure_diff_oracle_binary()?;
    let mut rng = SplitMix64::new(0xAE29_2900_0001u64.wrapping_add(0x1234_5678));

    let (q_smoke, e_smoke) = build_smoke_vectors(&mut rng);
    let (q_admit, e_admit) = build_admit_vectors(&mut rng);
    let (q_disp, e_disp) = build_dispatch_vectors(&mut rng);
    let (q_gapc, e_gapc) = build_gapc_vectors(&mut rng);
    let (q_ucb, e_ucb) = build_ucb_vectors(&mut rng);
    let (q_sheaf, e_sheaf) = build_sheaf_vectors(&mut rng);

    let mut all_queries = Vec::with_capacity(VECTORS_PER_KERNEL * 6);
    let mut all_expected = Vec::with_capacity(VECTORS_PER_KERNEL * 6);
    for (name, (q, e)) in [
        ("smoke", (q_smoke, e_smoke)),
        ("admit", (q_admit, e_admit)),
        ("dispatch", (q_disp, e_disp)),
        ("gapc", (q_gapc, e_gapc)),
        ("ucb", (q_ucb, e_ucb)),
        ("sheaf", (q_sheaf, e_sheaf)),
    ] {
        assert_eq!(
            q.len(),
            VECTORS_PER_KERNEL,
            "kernel {name} must generate exactly {VECTORS_PER_KERNEL} vectors"
        );
        assert_eq!(
            q.len(),
            e.len(),
            "kernel {name} query/expected length mismatch"
        );
        all_queries.extend(q);
        all_expected.extend(e);
    }

    let fault_active = std::env::var("LEAN_AEP29_001_FAULT")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    if fault_active {
        // Inject a semantic Rust-vs-Lean divergence on vector 0 to prove differential oracle refusal.
        all_expected[0] = "sabotaged_fault_mismatch".to_string();
    }

    let actual = run_oracle_batch(&bin, &all_queries)?;
    let mut matched = 0usize;
    let mut first_mismatch: Option<String> = None;
    for (idx, ((q, exp), got)) in all_queries
        .iter()
        .zip(all_expected.iter())
        .zip(actual.iter())
        .enumerate()
    {
        if exp == got {
            matched += 1;
        } else if first_mismatch.is_none() {
            first_mismatch = Some(format!(
                "vector #{idx} mismatch on query={q:?}: rust={exp:?} lean={got:?}"
            ));
        }
    }

    let total = all_queries.len();
    let pct = (matched as f64 / total as f64) * 100.0;
    println!("METRIC differential_vectors_total={total}");
    println!("METRIC differential_vectors_matched_pct={pct:.1}");
    assert_eq!(total, 12_000);
    assert_eq!(
        matched, total,
        "Rust-to-Lean differential parity failed ({matched}/{total}): {:?}",
        first_mismatch
    );
    Ok(())
}

/// Verifies that the compiled native Lean 4 oracle mirrors Rust linear typestate
/// slot consumption across error transitions in `aep-dispatch-gate-kernel`.
#[test]
fn dispatch_gate_linear_slot_consumption_on_error_matches_rust_bit_for_bit() -> Result<(), String> {
    let bin = ensure_diff_oracle_binary()?;
    let sequences = [
        // Deny on evaluateGate consumes pending_proposed so a second evaluate returns MissingPriorState (err:8).
        "DISPATCH P:d1:act1:0;E:0;E:1",
        // Invalid commit eventId=0 consumes pending_admitted so retry returns MissingPriorState (err:8).
        "DISPATCH P:d1:act1:0;E:1;C:0:d1;C:1:d1",
        // Cross-target mint consumes pending_evidence so subsequent mintDockCap returns MissingPriorState (err:8).
        "DISPATCH P:d1:act1:0;E:1;C:1:d1;W:1:d1;D:1:d1",
        // Digest mismatch on mintDockCap consumes pending_evidence linearly.
        "DISPATCH P:d1:act1:0;E:1;C:1:d1;D:1:d2;D:1:d1",
    ];
    let queries: Vec<String> = sequences.iter().map(|s| (*s).to_string()).collect();
    let got = run_oracle_batch(&bin, &queries)?;

    let expected_cases = [
        vec![
            GateAction::Propose {
                payload_digest: "d1".into(),
                action_id: "act1".into(),
                target: DispatchTarget::Dock,
            },
            GateAction::EvaluateAdmit { allow: false },
            GateAction::EvaluateAdmit { allow: true },
        ],
        vec![
            GateAction::Propose {
                payload_digest: "d1".into(),
                action_id: "act1".into(),
                target: DispatchTarget::Dock,
            },
            GateAction::EvaluateAdmit { allow: true },
            GateAction::CommitEvidence {
                event_id: 0,
                committed_payload_digest: "d1".into(),
            },
            GateAction::CommitEvidence {
                event_id: 1,
                committed_payload_digest: "d1".into(),
            },
        ],
        vec![
            GateAction::Propose {
                payload_digest: "d1".into(),
                action_id: "act1".into(),
                target: DispatchTarget::Dock,
            },
            GateAction::EvaluateAdmit { allow: true },
            GateAction::CommitEvidence {
                event_id: 1,
                committed_payload_digest: "d1".into(),
            },
            GateAction::MintCawCap {
                expected_event_id: 1,
                expected_payload_digest: "d1".into(),
            },
            GateAction::MintDockCap {
                expected_event_id: 1,
                expected_payload_digest: "d1".into(),
            },
        ],
        vec![
            GateAction::Propose {
                payload_digest: "d1".into(),
                action_id: "act1".into(),
                target: DispatchTarget::Dock,
            },
            GateAction::EvaluateAdmit { allow: true },
            GateAction::CommitEvidence {
                event_id: 1,
                committed_payload_digest: "d1".into(),
            },
            GateAction::MintDockCap {
                expected_event_id: 1,
                expected_payload_digest: "d2".into(),
            },
            GateAction::MintDockCap {
                expected_event_id: 1,
                expected_payload_digest: "d1".into(),
            },
        ],
    ];

    for (idx, actions) in expected_cases.into_iter().enumerate() {
        let mut st = GateState::initial();
        let mut exp_ops = Vec::new();
        for act in actions {
            match step_gate(&mut st, act) {
                Ok(()) => exp_ops.push(format!(
                    "ok:{}:{}:{}",
                    st.step_count(),
                    st.committed_log().len(),
                    st.emitted_caps().len()
                )),
                Err(e) => exp_ops.push(format!("err:{}", dispatch_err_code(e))),
            }
        }
        let exp = exp_ops.join(";");
        assert_eq!(
            got[idx], exp,
            "linear slot consumption parity mismatch on case #{idx}"
        );
    }
    Ok(())
}
