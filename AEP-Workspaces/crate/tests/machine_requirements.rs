use aep_workspaces::init::{init_topology, InitTemplate};
use aep_workspaces::ledger::WorkState;
use aep_workspaces::machine::{MachineProbe, BYTES_PER_GIB};
use aep_workspaces::manifest::{load_topology, MachineRequirements};
use aep_workspaces::orchestrator::{
    open_work, open_work_with_probe, OpenRequest, RunnerBins, ToolOutput, ToolRunner,
};
use aep_workspaces::{Result, WorkspaceError};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Result<Self> {
        let mut p = std::env::temp_dir();
        let rand_id = aep_workspaces::ident::new_work_id(aep_workspaces::ident::unix_now());
        p.push(format!("aep-wks-mreq-{label}-{rand_id}"));
        fs::create_dir_all(&p).map_err(|source| WorkspaceError::Io {
            path: p.display().to_string(),
            source,
        })?;
        Ok(Self(p))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct RecordingRunner {
    tree_path: PathBuf,
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl RecordingRunner {
    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ToolRunner for RecordingRunner {
    fn run(&self, bin: &str, args: &[String], _cwd: Option<&Path>) -> Result<ToolOutput> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push((bin.to_string(), args.to_vec()));
        }
        let sub = args.first().map(String::as_str).unwrap_or("");
        match (bin, sub) {
            ("aep-ede", "seed") => Ok(ToolOutput {
                exit_code: 0,
                stdout: "draft_id: ede-1795957000-0123456789abcdef0123456789abcdef\n".to_string(),
                stderr: String::new(),
            }),
            ("aep-ede", "path") => Ok(ToolOutput {
                exit_code: 0,
                stdout: format!("{}\n", self.tree_path.display()),
                stderr: String::new(),
            }),
            ("aep-caw", "session") => Ok(ToolOutput {
                exit_code: 0,
                stdout: "session_id: caw-sess-mreq-01\n".to_string(),
                stderr: String::new(),
            }),
            _ => Ok(ToolOutput {
                exit_code: 0,
                stdout: "ok\n".to_string(),
                stderr: String::new(),
            }),
        }
    }
}

struct CountingProbe {
    disk_bytes: Result<u64>,
    ram_bytes: Result<u64>,
    cpu_cores: Result<u64>,
    disk_calls: AtomicUsize,
    ram_calls: AtomicUsize,
    cpu_calls: AtomicUsize,
}

impl CountingProbe {
    fn ok(disk_bytes: u64, ram_bytes: u64, cpu_cores: u64) -> Self {
        Self {
            disk_bytes: Ok(disk_bytes),
            ram_bytes: Ok(ram_bytes),
            cpu_cores: Ok(cpu_cores),
            disk_calls: AtomicUsize::new(0),
            ram_calls: AtomicUsize::new(0),
            cpu_calls: AtomicUsize::new(0),
        }
    }
}

impl MachineProbe for CountingProbe {
    fn free_disk_bytes(&self, _path: &Path) -> Result<u64> {
        self.disk_calls.fetch_add(1, Ordering::SeqCst);
        match &self.disk_bytes {
            Ok(v) => Ok(*v),
            Err(e) => Err(WorkspaceError::PolicyDenied(e.to_string())),
        }
    }

    fn available_ram_bytes(&self) -> Result<u64> {
        self.ram_calls.fetch_add(1, Ordering::SeqCst);
        match &self.ram_bytes {
            Ok(v) => Ok(*v),
            Err(e) => Err(WorkspaceError::PolicyDenied(e.to_string())),
        }
    }

    fn logical_cpu_cores(&self) -> Result<u64> {
        self.cpu_calls.fetch_add(1, Ordering::SeqCst);
        match &self.cpu_cores {
            Ok(v) => Ok(*v),
            Err(e) => Err(WorkspaceError::PolicyDenied(e.to_string())),
        }
    }
}

fn append_to_default_workspace(root: &Path, snippet: &str) -> Result<()> {
    let ws_path = root.join("workspaces/default/workspace.gap");
    let mut raw = fs::read_to_string(&ws_path).map_err(|source| WorkspaceError::Io {
        path: ws_path.display().to_string(),
        source,
    })?;
    raw.push_str(snippet);
    fs::write(&ws_path, raw).map_err(|source| WorkspaceError::Io {
        path: ws_path.display().to_string(),
        source,
    })
}

fn default_open_req<'a>() -> OpenRequest<'a> {
    OpenRequest {
        workspace_id: "default",
        repository: "owner/example-app",
        branch: "main",
        lane: "dev",
        agent_id: "coding-agent",
        owns_paths: Vec::new(),
    }
}

#[test]
fn manifest_validates_machine_requirements_strictly() -> Result<()> {
    // Omitted block defaults to None.
    let d_omitted = TempDir::new("omitted")?;
    init_topology(d_omitted.path(), InitTemplate::Default)?;
    let loaded = load_topology(d_omitted.path())?;
    let (_, ws) = loaded
        .workspaces
        .get("default")
        .ok_or_else(|| WorkspaceError::NotFound {
            kind: "workspace",
            value: "default".to_string(),
        })?;
    assert_eq!(ws.machine_requirements, None);

    // Full valid block parses cleanly.
    let d_valid = TempDir::new("valid")?;
    init_topology(d_valid.path(), InitTemplate::Default)?;
    append_to_default_workspace(
        d_valid.path(),
        "machine_requirements:\n  min_free_disk_gb: 10\n  min_ram_gb: 8\n  min_cpu_cores: 4\n",
    )?;
    let loaded = load_topology(d_valid.path())?;
    let (_, ws) = loaded
        .workspaces
        .get("default")
        .ok_or_else(|| WorkspaceError::NotFound {
            kind: "workspace",
            value: "default".to_string(),
        })?;
    assert_eq!(
        ws.machine_requirements,
        Some(MachineRequirements {
            min_free_disk_gb: Some(10),
            min_ram_gb: Some(8),
            min_cpu_cores: Some(4),
        })
    );

    // Partial single-field block parses cleanly.
    let d_partial = TempDir::new("partial")?;
    init_topology(d_partial.path(), InitTemplate::Default)?;
    append_to_default_workspace(
        d_partial.path(),
        "machine_requirements:\n  min_ram_gb: 999999\n",
    )?;
    let loaded = load_topology(d_partial.path())?;
    let (_, ws) = loaded
        .workspaces
        .get("default")
        .ok_or_else(|| WorkspaceError::NotFound {
            kind: "workspace",
            value: "default".to_string(),
        })?;
    assert_eq!(
        ws.machine_requirements,
        Some(MachineRequirements {
            min_free_disk_gb: None,
            min_ram_gb: Some(999_999),
            min_cpu_cores: None,
        })
    );

    // Every invalid fixture must return Manifest error.
    let invalid_cases = [
        ("empty-map", "machine_requirements: {}\n"),
        ("null-block", "machine_requirements: null\n"),
        ("null-field", "machine_requirements:\n  min_ram_gb: null\n"),
        (
            "zero-disk",
            "machine_requirements:\n  min_free_disk_gb: 0\n",
        ),
        ("zero-ram", "machine_requirements:\n  min_ram_gb: 0\n"),
        ("zero-cpu", "machine_requirements:\n  min_cpu_cores: 0\n"),
        ("negative-ram", "machine_requirements:\n  min_ram_gb: -4\n"),
        ("float-cpu", "machine_requirements:\n  min_cpu_cores: 2.5\n"),
        (
            "string-disk",
            "machine_requirements:\n  min_free_disk_gb: \"10\"\n",
        ),
        ("unknown-key", "machine_requirements:\n  min_gpu_count: 1\n"),
    ];
    for (label, snippet) in invalid_cases {
        let dir = TempDir::new(label)?;
        init_topology(dir.path(), InitTemplate::Default)?;
        append_to_default_workspace(dir.path(), snippet)?;
        let res = load_topology(dir.path());
        assert!(
            matches!(res, Err(WorkspaceError::Manifest { .. })),
            "expected Manifest error for invalid fixture {label}, got {res:?}"
        );
    }
    Ok(())
}

#[test]
fn real_host_unmet_ram_disk_cpu_returns_policy_denied_without_seeding() -> Result<()> {
    let bins = RunnerBins::default();
    let tree = TempDir::new("tree-real")?;

    // Acceptance fixture: requiring 999999 GiB RAM returns PolicyDenied without calling aep-ede seed.
    for (label, snippet, expected_fragment) in [
        (
            "huge-ram",
            "machine_requirements:\n  min_ram_gb: 999999\n",
            "available RAM",
        ),
        (
            "huge-disk",
            "machine_requirements:\n  min_free_disk_gb: 999999\n",
            "free disk space",
        ),
        (
            "huge-cpu",
            "machine_requirements:\n  min_cpu_cores: 999999\n",
            "logical CPU cores",
        ),
    ] {
        let dir = TempDir::new(label)?;
        init_topology(dir.path(), InitTemplate::Default)?;
        append_to_default_workspace(dir.path(), snippet)?;
        let runner = RecordingRunner {
            tree_path: tree.path().to_path_buf(),
            ..Default::default()
        };
        let res = open_work(dir.path(), &default_open_req(), &runner, &bins);
        match res {
            Err(WorkspaceError::PolicyDenied(msg)) => {
                assert!(
                    msg.contains(expected_fragment),
                    "expected '{expected_fragment}' in denial message for {label}, got: {msg}"
                );
            }
            other => {
                return Err(WorkspaceError::PolicyDenied(format!(
                    "expected PolicyDenied for {label}, got {other:?}"
                )));
            }
        }
        assert!(
            runner.calls().is_empty(),
            "aep-ede seed must not be called when {label} fails pre-open check; calls={:?}",
            runner.calls()
        );
    }

    // Real host modest passing fixture succeeds and seeds normally.
    let dir_ok = TempDir::new("real-pass")?;
    init_topology(dir_ok.path(), InitTemplate::Default)?;
    append_to_default_workspace(
        dir_ok.path(),
        "machine_requirements:\n  min_free_disk_gb: 1\n  min_ram_gb: 1\n  min_cpu_cores: 1\n",
    )?;
    let runner_ok = RecordingRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let rec = open_work(dir_ok.path(), &default_open_req(), &runner_ok, &bins)?;
    assert_eq!(rec.state, WorkState::Open);
    assert!(runner_ok
        .calls()
        .iter()
        .any(|(b, a)| b == "aep-ede" && a.first().map(String::as_str) == Some("seed")));
    Ok(())
}

#[test]
fn omitted_block_has_zero_probe_overhead_and_selective_probes_only_query_declared_fields(
) -> Result<()> {
    let bins = RunnerBins::default();
    let tree = TempDir::new("tree-fast")?;

    // Omitted block performs zero probe calls.
    let dir_omitted = TempDir::new("fast-omitted")?;
    init_topology(dir_omitted.path(), InitTemplate::Default)?;
    let runner = RecordingRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let probe = CountingProbe::ok(0, 0, 0);
    let rec = open_work_with_probe(
        dir_omitted.path(),
        &default_open_req(),
        &runner,
        &bins,
        &probe,
    )?;
    assert_eq!(rec.state, WorkState::Open);
    assert_eq!(probe.disk_calls.load(Ordering::SeqCst), 0);
    assert_eq!(probe.ram_calls.load(Ordering::SeqCst), 0);
    assert_eq!(probe.cpu_calls.load(Ordering::SeqCst), 0);

    // Declaring only min_ram_gb probes only RAM (zero disk/CPU probes).
    let dir_ram_only = TempDir::new("ram-only")?;
    init_topology(dir_ram_only.path(), InitTemplate::Default)?;
    append_to_default_workspace(
        dir_ram_only.path(),
        "machine_requirements:\n  min_ram_gb: 8\n",
    )?;
    let runner_ram = RecordingRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let probe_ram = CountingProbe::ok(0, 8 * BYTES_PER_GIB, 0);
    let rec_ram = open_work_with_probe(
        dir_ram_only.path(),
        &default_open_req(),
        &runner_ram,
        &bins,
        &probe_ram,
    )?;
    assert_eq!(rec_ram.state, WorkState::Open);
    assert_eq!(probe_ram.disk_calls.load(Ordering::SeqCst), 0);
    assert_eq!(probe_ram.ram_calls.load(Ordering::SeqCst), 1);
    assert_eq!(probe_ram.cpu_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn boundary_conditions_and_probe_errors_deny_before_seed() -> Result<()> {
    let bins = RunnerBins::default();
    let tree = TempDir::new("tree-bound")?;
    let dir = TempDir::new("bound")?;
    init_topology(dir.path(), InitTemplate::Default)?;
    append_to_default_workspace(
        dir.path(),
        "machine_requirements:\n  min_free_disk_gb: 10\n  min_ram_gb: 16\n  min_cpu_cores: 4\n",
    )?;

    // Exact boundary succeeds.
    let runner_exact = RecordingRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let probe_exact = CountingProbe::ok(10 * BYTES_PER_GIB, 16 * BYTES_PER_GIB, 4);
    let rec = open_work_with_probe(
        dir.path(),
        &default_open_req(),
        &runner_exact,
        &bins,
        &probe_exact,
    )?;
    assert_eq!(rec.state, WorkState::Open);

    // One byte or one core below threshold fails before seed and reports all deficits.
    let runner_short = RecordingRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let probe_short = CountingProbe::ok(10 * BYTES_PER_GIB - 1, 16 * BYTES_PER_GIB - 1, 3);
    let err = open_work_with_probe(
        dir.path(),
        &default_open_req(),
        &runner_short,
        &bins,
        &probe_short,
    );
    match err {
        Err(WorkspaceError::PolicyDenied(msg)) => {
            assert!(
                msg.contains("free disk space"),
                "missing disk deficit: {msg}"
            );
            assert!(msg.contains("available RAM"), "missing RAM deficit: {msg}");
            assert!(
                msg.contains("logical CPU cores"),
                "missing CPU deficit: {msg}"
            );
        }
        other => {
            return Err(WorkspaceError::PolicyDenied(format!(
                "expected PolicyDenied for boundary deficit, got {other:?}"
            )));
        }
    }
    assert!(runner_short.calls().is_empty());

    // Probe failure evaluates to DENY on miss before seed.
    let runner_fail = RecordingRunner {
        tree_path: tree.path().to_path_buf(),
        ..Default::default()
    };
    let probe_fail = CountingProbe {
        disk_bytes: Err(WorkspaceError::PolicyDenied(
            "disk probe failed".to_string(),
        )),
        ram_bytes: Ok(32 * BYTES_PER_GIB),
        cpu_cores: Ok(8),
        disk_calls: AtomicUsize::new(0),
        ram_calls: AtomicUsize::new(0),
        cpu_calls: AtomicUsize::new(0),
    };
    assert!(matches!(
        open_work_with_probe(
            dir.path(),
            &default_open_req(),
            &runner_fail,
            &bins,
            &probe_fail
        ),
        Err(WorkspaceError::PolicyDenied(_))
    ));
    assert!(runner_fail.calls().is_empty());
    Ok(())
}

#[test]
fn shipped_workspace_default_gap_parses_with_machine_requirements_in_rust() -> Result<()> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ref_gap =
        manifest_dir.join("../../AEP-Components/gap/policies/reference/workspace-default.gap");
    let raw = fs::read_to_string(&ref_gap).map_err(|source| WorkspaceError::Io {
        path: ref_gap.display().to_string(),
        source,
    })?;

    let d = TempDir::new("ref-gap")?;
    let ws_file = d.path().join("workspaces/default/workspace.gap");
    if let Some(parent) = ws_file.parent() {
        fs::create_dir_all(parent).map_err(|source| WorkspaceError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }
    fs::write(d.path().join("aep-workspaces.gap"), &raw).map_err(|source| WorkspaceError::Io {
        path: "aep-workspaces.gap".to_string(),
        source,
    })?;
    fs::write(&ws_file, &raw).map_err(|source| WorkspaceError::Io {
        path: ws_file.display().to_string(),
        source,
    })?;

    let loaded = load_topology(d.path())?;
    let (_, ws) = loaded
        .workspaces
        .get("default")
        .ok_or_else(|| WorkspaceError::NotFound {
            kind: "workspace",
            value: "default".to_string(),
        })?;
    assert_eq!(
        ws.machine_requirements,
        Some(MachineRequirements {
            min_free_disk_gb: Some(2),
            min_ram_gb: Some(1),
            min_cpu_cores: Some(1),
        })
    );
    Ok(())
}
