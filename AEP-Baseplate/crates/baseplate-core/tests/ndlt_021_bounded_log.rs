use std::fs::{self, File};
use std::io::Write;
use std::sync::Arc;
use std::thread;

use baseplate_core::{
    Home, DEFAULT_LOG_MAX_BYTES, DEFAULT_LOG_MAX_ROTATED, DEFAULT_LOG_TAIL_MAX_BYTES,
};
use tempfile::TempDir;

#[test]
fn default_limits_are_bounded_and_clamped() {
    let dir = TempDir::new().expect("tempdir");
    let home = Home::open(dir.path()).expect("open home");
    assert_eq!(home.log_max_bytes(), DEFAULT_LOG_MAX_BYTES);
    assert_eq!(home.log_max_rotated(), DEFAULT_LOG_MAX_ROTATED);
    assert_eq!(DEFAULT_LOG_MAX_BYTES, 10 * 1024 * 1024);
    assert_eq!(DEFAULT_LOG_MAX_ROTATED, 5);
    assert_eq!(DEFAULT_LOG_TAIL_MAX_BYTES, 2 * 1024 * 1024);

    let clamped = home.with_log_limits(0, 0);
    assert_eq!(clamped.log_max_bytes(), 64);
    assert_eq!(clamped.log_max_rotated(), 0);
}

#[test]
fn rotation_caps_disk_usage_and_prunes_stale_archives() {
    let dir = TempDir::new().expect("tempdir");
    let max_bytes = 512u64;
    let max_rotated = 3usize;
    let cap_total = (1 + max_rotated as u64) * max_bytes;
    let home = Home::open(dir.path())
        .expect("open")
        .with_log_limits(max_bytes, max_rotated);

    // Plant a stale numbered archive beyond max_rotated to verify pruning during rotation.
    let stale = dir.path().join("logs").join("nodelet.log.9");
    fs::write(&stale, b"stale-archive\n").expect("write stale");

    for i in 0..400u32 {
        home.log(
            "nodelet",
            &format!("event-{i:04} payload-data-for-rotation-check"),
        );
        let usage = home.log_usage_bytes("nodelet");
        assert!(
            usage <= cap_total,
            "usage {usage} exceeded cap {cap_total} at iteration {i}"
        );
    }

    assert!(!stale.exists(), "stale .log.9 archive must be pruned");
    assert!(!dir.path().join("logs").join("nodelet.log.4").exists());
    for idx in 1..=max_rotated {
        let p = dir.path().join("logs").join(format!("nodelet.log.{idx}"));
        let meta = fs::metadata(&p).expect("rotated segment exists");
        assert!(meta.len() <= max_bytes);
    }
    let active = fs::metadata(dir.path().join("logs").join("nodelet.log")).expect("active");
    assert!(active.len() <= max_bytes);

    if std::env::var("AEP_NDLT021_FAULT").as_deref() == Ok("1") {
        let bloat = dir.path().join("logs").join("nodelet.log");
        fs::write(&bloat, vec![b'X'; (cap_total + 1024) as usize]).expect("write bloat");
        assert!(
            home.log_usage_bytes("nodelet") <= cap_total,
            "fault injected: unrotated bloated log exceeded cap"
        );
    }
}

#[test]
fn zero_rotated_truncates_in_place_and_keeps_latest_lines() {
    let dir = TempDir::new().expect("tempdir");
    let home = Home::open(dir.path())
        .expect("open")
        .with_log_limits(256, 0);
    for i in 0..80u32 {
        home.log("single", &format!("seq={i:03} body"));
    }
    assert!(!dir.path().join("logs").join("single.log.1").exists());
    assert!(home.log_usage_bytes("single") <= 256);
    let tail = home.log_tail("single", 5);
    assert!(!tail.is_empty());
    assert!(tail.last().expect("last").contains("seq=079"));
}

#[test]
fn oversized_utf8_line_is_truncated_and_newlines_sanitized() {
    let dir = TempDir::new().expect("tempdir");
    let home = Home::open(dir.path())
        .expect("open")
        .with_log_limits(128, 2);
    let big = "alpha\nbeta\rgamma-".to_string() + &"€".repeat(300);
    home.log("utf8app", &big);
    let active = dir.path().join("logs").join("utf8app.log");
    let raw = fs::read(&active).expect("read");
    assert!(raw.len() <= 128);
    assert_eq!(raw.last().copied(), Some(b'\n'));
    let text = String::from_utf8(raw).expect("valid utf8 after truncation");
    assert_eq!(text.lines().count(), 1);
    assert!(text.contains("alpha beta gamma-"));
}

#[test]
fn log_tail_preserves_chronological_order_across_rotations() {
    let dir = TempDir::new().expect("tempdir");
    let home = Home::open(dir.path())
        .expect("open")
        .with_log_limits(200, 4);
    for i in 0..45u32 {
        home.log("chron", &format!("row-{i:03}"));
    }
    let tail = home.log_tail("chron", 20);
    assert_eq!(tail.len(), 20);
    for (offset, line) in tail.iter().enumerate() {
        let expected = format!("row-{:03}", 25 + offset);
        assert!(line.ends_with(&expected), "got {line}, expected {expected}");
    }
    assert!(home.log_tail("chron", 0).is_empty());
}

#[test]
fn log_tail_bounded_reads_only_tail_on_large_file() {
    let dir = TempDir::new().expect("tempdir");
    let home = Home::open(dir.path()).expect("open");
    let path = dir.path().join("logs").join("large.log");
    {
        let mut f = File::create(&path).expect("create");
        // Write ~6 MiB of structured 64-byte lines.
        for i in 0..100_000u32 {
            writeln!(
                f,
                "1700000000 line-{i:06} payload-0123456789abcdef0123456789ab"
            )
            .expect("write");
        }
    }
    let tail = home.log_tail_bounded("large", 25, 64 * 1024);
    assert_eq!(tail.len(), 25);
    assert!(tail[0].contains("line-099975"));
    assert!(tail[24].contains("line-099999"));

    // Tight byte budget of 128 bytes caps returned lines without scanning full file.
    let tiny = home.log_tail_bounded("large", 25, 128);
    assert!(!tiny.is_empty() && tiny.len() <= 2);
    assert!(tiny.last().expect("last").contains("line-099999"));
}

#[test]
fn log_tail_bounded_across_rotated_segments_respects_budget() {
    let dir = TempDir::new().expect("tempdir");
    let home = Home::open(dir.path())
        .expect("open")
        .with_log_limits(200, 4);
    assert!(home.log_tail("missing", 10).is_empty());
    assert_eq!(home.log_usage_bytes("missing"), 0);
    for i in 0..60u32 {
        home.log("multi", &format!("entry-{i:03}-text"));
    }
    let full = home.log_tail("multi", 500);
    let capped = home.log_tail_bounded("multi", 500, 250);
    assert!(capped.len() < full.len());
    assert!(!capped.is_empty());
    assert_eq!(capped.last(), full.last());
}

#[test]
fn concurrent_log_writes_respect_total_cap() {
    let dir = TempDir::new().expect("tempdir");
    let home = Arc::new(
        Home::open(dir.path())
            .expect("open")
            .with_log_limits(512, 3),
    );
    let cap_total = 4 * 512u64;
    let mut handles = Vec::new();
    for tid in 0..6u32 {
        let h = Arc::clone(&home);
        handles.push(thread::spawn(move || {
            for i in 0..120u32 {
                h.log("conc", &format!("t{tid}-msg-{i:03}"));
            }
        }));
    }
    for h in handles {
        h.join().expect("join");
    }
    assert!(home.log_usage_bytes("conc") <= cap_total);
    let tail = home.log_tail("conc", 10);
    assert_eq!(tail.len(), 10);
}

#[test]
fn rejects_traversal_names_and_symlinks() {
    let dir = TempDir::new().expect("tempdir");
    let home = Home::open(dir.path()).expect("open");
    for bad in ["", ".", "..", "../escape", "a/b", "a\\b", "bad\0name"] {
        home.log(bad, "should-not-write");
        assert!(home.log_tail(bad, 5).is_empty());
        assert_eq!(home.log_usage_bytes(bad), 0);
    }
    assert!(!dir.path().join("escape.log").exists());

    #[cfg(unix)]
    {
        let target = dir.path().join("victim.txt");
        fs::write(&target, b"untouched").expect("write victim");
        let link = dir.path().join("logs").join("sym.log");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        home.log("sym", "overwrite-attempt");
        assert_eq!(fs::read(&target).expect("read"), b"untouched");
        assert!(home.log_tail("sym", 5).is_empty());
    }
}
