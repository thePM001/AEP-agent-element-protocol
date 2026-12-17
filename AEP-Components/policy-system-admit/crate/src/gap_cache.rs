//! Bounded `(len, mtime_ns)` stamp cache for `AEP-Policy-System` GAP file loading.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use crate::LoadedGap;

type GapDirStamp = Vec<(String, u64, u128)>;
type CacheSlot = Option<(PathBuf, GapDirStamp, Vec<LoadedGap>)>;

fn gap_dir_stamp(files: &[(String, PathBuf)]) -> GapDirStamp {
    files
        .iter()
        .map(|(stem, p)| {
            let (len, ns) = fs::metadata(p)
                .ok()
                .map(|m| {
                    let ns = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    (m.len(), ns)
                })
                .unwrap_or((0, 0));
            (stem.clone(), len, ns)
        })
        .collect()
}

pub(crate) fn load_or_parse<F>(
    dir: &Path,
    files: Vec<(String, PathBuf)>,
    parse_all: F,
) -> Result<Vec<LoadedGap>, String>
where
    F: FnOnce(Vec<(String, PathBuf)>) -> Result<Vec<LoadedGap>, String>,
{
    static CACHE: OnceLock<Mutex<CacheSlot>> = OnceLock::new();
    let stamp = gap_dir_stamp(&files);
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ref cached_dir, ref cached_stamp, ref gaps)) = *guard {
            if cached_dir == dir && cached_stamp == &stamp {
                return Ok(gaps.clone());
            }
        }
    }
    let out = parse_all(files)?;
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((dir.to_path_buf(), stamp, out.clone()));
    }
    Ok(out)
}
