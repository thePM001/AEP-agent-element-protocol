//! Optional local machine pre-open capacity guard for AEP 2.9 Workspaces.
//!
//! Evaluates local free disk space, available memory and logical CPU cores
//! strictly when `machine_requirements` is declared in `workspace.gap`, using
//! zero `unsafe` code and zero external dependencies.

use crate::manifest::MachineRequirements;
use crate::{Result, WorkspaceError};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Number of bytes in one gibibyte (`1024^3`).
pub const BYTES_PER_GIB: u64 = 1_073_741_824;

/// Abstraction over local machine capacity probes (real host in production, deterministic in tests).
pub trait MachineProbe {
    /// Available disk space in bytes on the filesystem backing `path`.
    fn free_disk_bytes(&self, path: &Path) -> Result<u64>;
    /// Available host memory in bytes.
    fn available_ram_bytes(&self) -> Result<u64>;
    /// Logical CPU core count available to this process.
    fn logical_cpu_cores(&self) -> Result<u64>;
}

/// Real local host capacity probe using OS facilities with zero `unsafe` code.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemMachineProbe;

impl MachineProbe for SystemMachineProbe {
    fn free_disk_bytes(&self, path: &Path) -> Result<u64> {
        probe_free_disk_bytes(path)
    }

    fn available_ram_bytes(&self) -> Result<u64> {
        probe_available_ram_bytes()
    }

    fn logical_cpu_cores(&self) -> Result<u64> {
        let count = std::thread::available_parallelism().map_err(|e| {
            WorkspaceError::PolicyDenied(format!(
                "machine_requirements probe failed to determine logical CPU cores: {e}"
            ))
        })?;
        Ok(count.get() as u64)
    }
}

/// Validate declared `machine_requirements` against the local machine before calling `aep-ede seed`.
///
/// Only probes resources whose corresponding thresholds are declared.
pub fn check_machine_requirements(
    workspace_id: &str,
    reqs: &MachineRequirements,
    ledger_dir: &Path,
    probe: &dyn MachineProbe,
) -> Result<()> {
    let mut deficits = Vec::new();
    let gib_u128 = u128::from(BYTES_PER_GIB);

    if let Some(min_disk_gb) = reqs.min_free_disk_gb {
        let avail_bytes = probe.free_disk_bytes(ledger_dir)?;
        let required_bytes = u128::from(min_disk_gb) * gib_u128;
        if u128::from(avail_bytes) < required_bytes {
            deficits.push(format!(
                "free disk space at {} is {} GiB (required >= {min_disk_gb} GiB)",
                ledger_dir.display(),
                format_gib(avail_bytes)
            ));
        }
    }

    if let Some(min_ram_gb) = reqs.min_ram_gb {
        let avail_bytes = probe.available_ram_bytes()?;
        let required_bytes = u128::from(min_ram_gb) * gib_u128;
        if u128::from(avail_bytes) < required_bytes {
            deficits.push(format!(
                "available RAM is {} GiB (required >= {min_ram_gb} GiB)",
                format_gib(avail_bytes)
            ));
        }
    }

    if let Some(min_cores) = reqs.min_cpu_cores {
        let avail_cores = probe.logical_cpu_cores()?;
        if avail_cores < min_cores {
            deficits.push(format!(
                "logical CPU cores is {avail_cores} (required >= {min_cores})"
            ));
        }
    }

    if !deficits.is_empty() {
        return Err(WorkspaceError::PolicyDenied(format!(
            "workspace {workspace_id} machine_requirements not met: {}",
            deficits.join("; ")
        )));
    }
    Ok(())
}

/// Format a byte count in GiB with two decimal digits using exact integer math.
pub fn format_gib(bytes: u64) -> String {
    let whole = bytes / BYTES_PER_GIB;
    let hundredths = (u128::from(bytes % BYTES_PER_GIB) * 100) / u128::from(BYTES_PER_GIB);
    format!("{whole}.{hundredths:02}")
}

/// Resolve `path` or its nearest existing ancestor directory for filesystem capacity queries.
pub fn resolve_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let candidate = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| PathBuf::from("."))
    };
    for anc in candidate.ancestors() {
        if anc.exists() {
            return Some(anc.to_path_buf());
        }
    }
    None
}

/// Parse GNU `stat -f -c '%a %S'` output (`<avail_blocks> <block_size>`) into available bytes.
pub fn parse_stat_fs_available_bytes(stdout: &str) -> Option<u64> {
    let mut parts = stdout.split_whitespace();
    let avail_blocks: u64 = parts.next()?.parse().ok()?;
    let block_size: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || block_size == 0 {
        return None;
    }
    avail_blocks.checked_mul(block_size)
}

/// Parse POSIX `df -Pk` output into available bytes.
///
/// Locates the `Capacity` percentage token (`<n>%` or `-%`) preceded by three integer columns
/// (`1024-blocks`, `Used`, `Available`) so spaces in filesystem names or mount points are safe.
pub fn parse_df_pk_available_bytes(stdout: &str) -> Option<u64> {
    let mut lines = stdout.lines().map(str::trim).filter(|l| !l.is_empty());
    let _header = lines.next()?;
    let data_line = lines.next()?;
    let tokens: Vec<&str> = data_line.split_whitespace().collect();
    for idx in 3..tokens.len() {
        let tok = tokens[idx];
        let is_pct = tok.ends_with('%')
            && tok.len() >= 2
            && (tok == "-%" || tok[..tok.len() - 1].bytes().all(|b| b.is_ascii_digit()));
        if !is_pct {
            continue;
        }
        let total_ok = tokens[idx - 3].parse::<u64>().is_ok();
        let used_ok = tokens[idx - 2].parse::<u64>().is_ok();
        if let (true, true, Ok(avail_kib)) = (total_ok, used_ok, tokens[idx - 1].parse::<u64>()) {
            return avail_kib.checked_mul(1024);
        }
    }
    None
}

/// Parse Linux `/proc/meminfo` text into available memory bytes (`MemAvailable`, fallback `MemFree`).
pub fn parse_meminfo_available_bytes(raw: &str) -> Option<u64> {
    let mut mem_available = None;
    let mut mem_free = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            mem_available = parse_meminfo_value_bytes(rest);
            if mem_available.is_some() {
                break;
            }
        } else if let Some(rest) = line.strip_prefix("MemFree:") {
            mem_free = parse_meminfo_value_bytes(rest);
        }
    }
    mem_available.or(mem_free)
}

fn parse_meminfo_value_bytes(rest: &str) -> Option<u64> {
    let mut parts = rest.split_whitespace();
    let value: u64 = parts.next()?.parse().ok()?;
    let unit = parts.next().unwrap_or("B");
    let multiplier: u64 = match unit {
        "B" => 1,
        "kB" | "KB" | "KiB" => 1024,
        "MB" | "MiB" => 1024 * 1024,
        "GB" | "GiB" => BYTES_PER_GIB,
        _ => return None,
    };
    value.checked_mul(multiplier)
}

fn run_first_available(candidates: &[&str], args: &[&std::ffi::OsStr]) -> Option<String> {
    for bin in candidates {
        if let Ok(out) = Command::new(bin)
            .env_clear()
            .env("LC_ALL", "C")
            .args(args)
            .output()
        {
            if out.status.success() {
                return Some(String::from_utf8_lossy(&out.stdout).to_string());
            }
        }
    }
    None
}

fn probe_free_disk_bytes(path: &Path) -> Result<u64> {
    let target = resolve_existing_ancestor(path).ok_or_else(|| {
        WorkspaceError::PolicyDenied(format!(
            "machine_requirements probe could not resolve existing path for {}",
            path.display()
        ))
    })?;

    #[cfg(target_os = "linux")]
    {
        let stat_args = [
            std::ffi::OsStr::new("-f"),
            std::ffi::OsStr::new("-c"),
            std::ffi::OsStr::new("%a %S"),
            std::ffi::OsStr::new("--"),
            target.as_os_str(),
        ];
        if let Some(stdout) = run_first_available(&["/usr/bin/stat", "/bin/stat"], &stat_args) {
            if let Some(bytes) = parse_stat_fs_available_bytes(&stdout) {
                return Ok(bytes);
            }
        }
    }

    let df_args = [
        std::ffi::OsStr::new("-Pk"),
        std::ffi::OsStr::new("--"),
        target.as_os_str(),
    ];
    if let Some(stdout) = run_first_available(&["/usr/bin/df", "/bin/df"], &df_args) {
        if let Some(bytes) = parse_df_pk_available_bytes(&stdout) {
            return Ok(bytes);
        }
    }

    Err(WorkspaceError::PolicyDenied(format!(
        "machine_requirements probe failed to determine free disk space for {}",
        path.display()
    )))
}

fn probe_available_ram_bytes() -> Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/proc/meminfo").map_err(|e| {
            WorkspaceError::PolicyDenied(format!(
                "machine_requirements probe failed to read /proc/meminfo: {e}"
            ))
        })?;
        parse_meminfo_available_bytes(&raw).ok_or_else(|| {
            WorkspaceError::PolicyDenied(
                "machine_requirements probe failed to parse available RAM from /proc/meminfo"
                    .to_string(),
            )
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(WorkspaceError::PolicyDenied(
            "machine_requirements RAM probe is not supported on this platform".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_available_and_fallback_memfree() {
        let sample = "\
MemTotal:       65568948 kB\n\
MemFree:         8137068 kB\n\
MemAvailable:   49904396 kB\n";
        assert_eq!(
            parse_meminfo_available_bytes(sample),
            Some(49_904_396 * 1024)
        );

        let no_avail = "MemTotal: 16384 kB\nMemFree: 4096 kB\n";
        assert_eq!(parse_meminfo_available_bytes(no_avail), Some(4096 * 1024));

        assert_eq!(
            parse_meminfo_available_bytes("MemAvailable: nope kB\n"),
            None
        );
        assert_eq!(
            parse_meminfo_available_bytes("MemAvailable: 100 XB\n"),
            None
        );
        assert_eq!(parse_meminfo_available_bytes(""), None);
    }

    #[test]
    fn parses_stat_and_df_outputs_including_spaced_paths() {
        assert_eq!(
            parse_stat_fs_available_bytes("171463073 4096\n"),
            Some(171_463_073 * 4096)
        );
        assert_eq!(parse_stat_fs_available_bytes("100 0\n"), None);
        assert_eq!(parse_stat_fs_available_bytes("bad"), None);

        let df_standard = "\
Filesystem     1024-blocks      Used Available Capacity Mounted on\n\
/dev/md3         919652204 186010488 685852292      22% /\n";
        assert_eq!(
            parse_df_pk_available_bytes(df_standard),
            Some(685_852_292 * 1024)
        );

        let df_spaces = "\
Filesystem 1024-blocks Used Available Capacity Mounted on\n\
//server/my share 100000 20000 80000 20% /mnt/my drive\n";
        assert_eq!(parse_df_pk_available_bytes(df_spaces), Some(80_000 * 1024));

        assert_eq!(parse_df_pk_available_bytes("header only\n"), None);
    }

    #[test]
    fn formats_gib_deterministically() {
        assert_eq!(format_gib(0), "0.00");
        assert_eq!(format_gib(BYTES_PER_GIB), "1.00");
        assert_eq!(format_gib(BYTES_PER_GIB + BYTES_PER_GIB / 2), "1.50");
    }
}
