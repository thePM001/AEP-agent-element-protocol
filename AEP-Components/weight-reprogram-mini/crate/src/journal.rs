//! Deterministic uncompressed binary rollback journal for `weight-reprogram-mini`.
//!
//! Stores exact pre-edit and post-edit bit patterns (or full raw pre-edit tensor bytes
//! when a dense edit exceeds the policy threshold) alongside `sha256_base` and
//! `sha256_candidate`, guaranteeing 0-bit-drift rollback verified by SHA-256 identity.

use crate::precision::TensorDtype;
use crate::safetensors::{
    sha256_bytes, sha256_hex, validate_safe_file_path, SafetensorsArchive, SafetensorsError,
};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// 8-byte magic header identifying an uncompressed AEP 2.9 mini rollback journal v1.
pub const JOURNAL_MAGIC: &[u8; 8] = b"AEPWMRJ1";

#[derive(Debug, Error)]
pub enum JournalError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("safetensors error: {0}")]
    Safetensors(#[from] SafetensorsError),
    #[error("invalid journal magic header")]
    InvalidMagic,
    #[error("corrupted or truncated rollback journal: {0}")]
    Corrupted(String),
    #[error("journal integrity SHA-256 mismatch (tampered rollback journal)")]
    IntegrityMismatch,
    #[error("candidate digest mismatch before rollback: expected {expected}, found {actual}")]
    CandidateDigestMismatch { expected: String, actual: String },
    #[error(
        "restored checkpoint digest mismatch after rollback: expected {expected}, found {actual}"
    )]
    RestoreDigestMismatch { expected: String, actual: String },
    #[error("base/candidate archive mismatch on tensor `{0}`")]
    TensorMismatch(String),
}

/// One elementwise change captured in sparse journal mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseElementDelta {
    pub flat_index: u64,
    pub old_bits: u32,
    pub new_bits: u32,
}

/// Storage mode for one modified tensor inside `RollbackJournal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalEntryMode {
    Sparse(Vec<SparseElementDelta>),
    DenseSnapshot {
        old_bytes: Vec<u8>,
        new_bytes: Vec<u8>,
    },
}

/// Exact reversible diff record for one tensor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalTensorPatch {
    pub tensor_name: String,
    pub dtype: TensorDtype,
    pub mode: JournalEntryMode,
}

/// Complete uncompressed binary rollback journal for one staged weight edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackJournal {
    pub sha256_base: String,
    pub sha256_candidate: String,
    pub patches: Vec<JournalTensorPatch>,
}

impl RollbackJournal {
    /// Compute a reversible uncompressed rollback journal from `base` and `candidate` archives.
    ///
    /// Switches automatically to `DenseSnapshot` for any tensor whose modified element ratio
    /// exceeds `dense_snapshot_ratio_threshold`.
    pub fn diff(
        base: &SafetensorsArchive,
        candidate: &SafetensorsArchive,
        dense_snapshot_ratio_threshold: f64,
    ) -> Result<Self, JournalError> {
        let sha256_base = base.sha256_hex()?;
        let sha256_candidate = candidate.sha256_hex()?;

        if base.tensors.len() != candidate.tensors.len() {
            return Err(JournalError::TensorMismatch(
                "tensor count differs between base and candidate".into(),
            ));
        }

        let mut patches = Vec::new();
        for (name, base_t) in &base.tensors {
            let cand_t = candidate
                .tensors
                .get(name)
                .ok_or_else(|| JournalError::TensorMismatch(name.clone()))?;
            if base_t.dtype != cand_t.dtype || base_t.shape != cand_t.shape {
                return Err(JournalError::TensorMismatch(name.clone()));
            }
            if base_t.data == cand_t.data {
                continue;
            }

            let num_elems = base_t.num_elements();
            let mut sparse = Vec::new();
            for idx in 0..num_elems {
                let old_bits = base_t.get_raw_bits(idx)?;
                let new_bits = cand_t.get_raw_bits(idx)?;
                if old_bits != new_bits {
                    sparse.push(SparseElementDelta {
                        flat_index: idx as u64,
                        old_bits,
                        new_bits,
                    });
                }
            }

            let ratio = if num_elems == 0 {
                0.0
            } else {
                (sparse.len() as f64) / (num_elems as f64)
            };
            let mode = if ratio > dense_snapshot_ratio_threshold {
                JournalEntryMode::DenseSnapshot {
                    old_bytes: base_t.data.clone(),
                    new_bytes: cand_t.data.clone(),
                }
            } else {
                JournalEntryMode::Sparse(sparse)
            };

            patches.push(JournalTensorPatch {
                tensor_name: name.clone(),
                dtype: base_t.dtype,
                mode,
            });
        }

        Ok(Self {
            sha256_base,
            sha256_candidate,
            patches,
        })
    }

    /// Apply forward deltas from this journal onto `archive`, verifying `sha256_candidate`.
    pub fn apply_forward(&self, archive: &mut SafetensorsArchive) -> Result<(), JournalError> {
        let actual_base = archive.sha256_hex()?;
        if actual_base != self.sha256_base {
            return Err(JournalError::CandidateDigestMismatch {
                expected: self.sha256_base.clone(),
                actual: actual_base,
            });
        }
        for patch in &self.patches {
            let tensor = archive.tensor_mut(&patch.tensor_name)?;
            if tensor.dtype != patch.dtype {
                return Err(JournalError::TensorMismatch(patch.tensor_name.clone()));
            }
            match &patch.mode {
                JournalEntryMode::Sparse(entries) => {
                    for delta in entries {
                        let idx = usize::try_from(delta.flat_index).map_err(|_| {
                            JournalError::Corrupted("flat_index overflows usize".into())
                        })?;
                        tensor.set_raw_bits(idx, delta.new_bits)?;
                    }
                }
                JournalEntryMode::DenseSnapshot { new_bytes, .. } => {
                    if tensor.data.len() != new_bytes.len() {
                        return Err(JournalError::TensorMismatch(patch.tensor_name.clone()));
                    }
                    tensor.data.copy_from_slice(new_bytes);
                }
            }
        }
        let actual_cand = archive.sha256_hex()?;
        if actual_cand != self.sha256_candidate {
            return Err(JournalError::CandidateDigestMismatch {
                expected: self.sha256_candidate.clone(),
                actual: actual_cand,
            });
        }
        Ok(())
    }

    /// Reapply `old_bits` / `old_bytes` in reverse order and verify `sha256 == sha256_base` (0 bit drift).
    pub fn rollback(&self, archive: &mut SafetensorsArchive) -> Result<(), JournalError> {
        let actual_cand = archive.sha256_hex()?;
        if actual_cand != self.sha256_candidate {
            return Err(JournalError::CandidateDigestMismatch {
                expected: self.sha256_candidate.clone(),
                actual: actual_cand,
            });
        }

        for patch in self.patches.iter().rev() {
            let tensor = archive.tensor_mut(&patch.tensor_name)?;
            if tensor.dtype != patch.dtype {
                return Err(JournalError::TensorMismatch(patch.tensor_name.clone()));
            }
            match &patch.mode {
                JournalEntryMode::Sparse(entries) => {
                    for delta in entries.iter().rev() {
                        let idx = usize::try_from(delta.flat_index).map_err(|_| {
                            JournalError::Corrupted("flat_index overflows usize".into())
                        })?;
                        tensor.set_raw_bits(idx, delta.old_bits)?;
                    }
                }
                JournalEntryMode::DenseSnapshot { old_bytes, .. } => {
                    if tensor.data.len() != old_bytes.len() {
                        return Err(JournalError::TensorMismatch(patch.tensor_name.clone()));
                    }
                    tensor.data.copy_from_slice(old_bytes);
                }
            }
        }

        let restored = archive.sha256_hex()?;
        if restored != self.sha256_base {
            return Err(JournalError::RestoreDigestMismatch {
                expected: self.sha256_base.clone(),
                actual: restored,
            });
        }
        Ok(())
    }

    /// Serialize into deterministic uncompressed binary format with trailing 32-byte SHA-256 seal.
    pub fn to_bytes(&self) -> Result<Vec<u8>, JournalError> {
        let base_raw = decode_hex32(&self.sha256_base)?;
        let cand_raw = decode_hex32(&self.sha256_candidate)?;

        let mut buf = Vec::with_capacity(8 + 32 + 32 + 4 + 32);
        buf.extend_from_slice(JOURNAL_MAGIC);
        buf.extend_from_slice(&base_raw);
        buf.extend_from_slice(&cand_raw);
        let patch_count = u32::try_from(self.patches.len())
            .map_err(|_| JournalError::Corrupted("too many tensor patches".into()))?;
        buf.extend_from_slice(&patch_count.to_le_bytes());

        for patch in &self.patches {
            let name_bytes = patch.tensor_name.as_bytes();
            let name_len = u32::try_from(name_bytes.len())
                .map_err(|_| JournalError::Corrupted("tensor name too long".into()))?;
            buf.extend_from_slice(&name_len.to_le_bytes());
            buf.extend_from_slice(name_bytes);
            buf.push(patch.dtype.code());

            match &patch.mode {
                JournalEntryMode::Sparse(entries) => {
                    buf.push(1);
                    let count = u64::try_from(entries.len())
                        .map_err(|_| JournalError::Corrupted("sparse len overflow".into()))?;
                    buf.extend_from_slice(&count.to_le_bytes());
                    for e in entries {
                        buf.extend_from_slice(&e.flat_index.to_le_bytes());
                        buf.extend_from_slice(&e.old_bits.to_le_bytes());
                        buf.extend_from_slice(&e.new_bits.to_le_bytes());
                    }
                }
                JournalEntryMode::DenseSnapshot {
                    old_bytes,
                    new_bytes,
                } => {
                    buf.push(2);
                    let byte_len = u64::try_from(old_bytes.len())
                        .map_err(|_| JournalError::Corrupted("dense len overflow".into()))?;
                    if old_bytes.len() != new_bytes.len() {
                        return Err(JournalError::Corrupted(
                            "dense old_bytes and new_bytes lengths differ".into(),
                        ));
                    }
                    buf.extend_from_slice(&byte_len.to_le_bytes());
                    buf.extend_from_slice(old_bytes);
                    buf.extend_from_slice(new_bytes);
                }
            }
        }

        let trailer = sha256_bytes(&buf);
        buf.extend_from_slice(&trailer);
        Ok(buf)
    }

    /// Deserialize and verify trailing SHA-256 seal before exposing any rollback patches.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, JournalError> {
        if bytes.len() < 8 + 32 + 32 + 4 + 32 {
            return Err(JournalError::Corrupted(
                "journal shorter than header + trailer".into(),
            ));
        }
        let body_len = bytes.len() - 32;
        let body = &bytes[..body_len];
        let trailer = &bytes[body_len..];
        let computed = sha256_bytes(body);
        if computed.as_slice() != trailer {
            return Err(JournalError::IntegrityMismatch);
        }

        if &body[0..8] != JOURNAL_MAGIC {
            return Err(JournalError::InvalidMagic);
        }
        let mut cursor = 8usize;
        let sha256_base = hex::encode(take_slice(body, &mut cursor, 32)?);
        let sha256_candidate = hex::encode(take_slice(body, &mut cursor, 32)?);
        let patch_count = take_u32(body, &mut cursor)? as usize;

        let mut patches = Vec::with_capacity(patch_count.min(1024));
        for _ in 0..patch_count {
            let name_len = take_u32(body, &mut cursor)? as usize;
            let name_bytes = take_slice(body, &mut cursor, name_len)?;
            let tensor_name = std::str::from_utf8(name_bytes)
                .map_err(|e| JournalError::Corrupted(e.to_string()))?
                .to_owned();
            let dtype_code = take_u8(body, &mut cursor)?;
            let dtype = TensorDtype::from_code(dtype_code)
                .ok_or_else(|| JournalError::Corrupted(format!("bad dtype code {dtype_code}")))?;
            let mode_tag = take_u8(body, &mut cursor)?;

            let mode = match mode_tag {
                1 => {
                    let count_u64 = take_u64(body, &mut cursor)?;
                    let count = usize::try_from(count_u64)
                        .map_err(|_| JournalError::Corrupted("sparse count overflow".into()))?;
                    let mut entries = Vec::with_capacity(count.min(65_536));
                    for _ in 0..count {
                        let flat_index = take_u64(body, &mut cursor)?;
                        let old_bits = take_u32(body, &mut cursor)?;
                        let new_bits = take_u32(body, &mut cursor)?;
                        entries.push(SparseElementDelta {
                            flat_index,
                            old_bits,
                            new_bits,
                        });
                    }
                    JournalEntryMode::Sparse(entries)
                }
                2 => {
                    let byte_len_u64 = take_u64(body, &mut cursor)?;
                    let byte_len = usize::try_from(byte_len_u64)
                        .map_err(|_| JournalError::Corrupted("dense len overflow".into()))?;
                    let old_bytes = take_slice(body, &mut cursor, byte_len)?.to_vec();
                    let new_bytes = take_slice(body, &mut cursor, byte_len)?.to_vec();
                    JournalEntryMode::DenseSnapshot {
                        old_bytes,
                        new_bytes,
                    }
                }
                other => {
                    return Err(JournalError::Corrupted(format!(
                        "unsupported journal mode tag {other}"
                    )));
                }
            };

            patches.push(JournalTensorPatch {
                tensor_name,
                dtype,
                mode,
            });
        }

        if cursor != body.len() {
            return Err(JournalError::Corrupted(format!(
                "trailing unparsed bytes in journal body: {}",
                body.len() - cursor
            )));
        }

        Ok(Self {
            sha256_base,
            sha256_candidate,
            patches,
        })
    }

    /// Write journal to disk safely without symlink traversal, returning journal SHA-256 hex.
    pub fn write_file(&self, path: &Path) -> Result<String, JournalError> {
        validate_safe_file_path(path, false)?;
        let bytes = self.to_bytes()?;
        let digest = sha256_hex(&bytes);
        fs::write(path, &bytes)?;
        Ok(digest)
    }

    /// Read and verify journal from disk safely without symlink traversal.
    pub fn read_file(path: &Path) -> Result<Self, JournalError> {
        validate_safe_file_path(path, true)?;
        let bytes = fs::read(path)?;
        Self::from_bytes(&bytes)
    }

    /// Count total modified elements recorded across all tensors.
    pub fn total_modified_elements(&self) -> usize {
        self.patches.iter().fold(0usize, |acc, p| {
            let n = match &p.mode {
                JournalEntryMode::Sparse(entries) => entries.len(),
                JournalEntryMode::DenseSnapshot {
                    old_bytes,
                    new_bytes,
                } => {
                    let w = p.dtype.byte_width();
                    old_bytes
                        .chunks_exact(w)
                        .zip(new_bytes.chunks_exact(w))
                        .filter(|(a, b)| a != b)
                        .count()
                }
            };
            acc.saturating_add(n)
        })
    }
}

/// Count exact differing bits between two equal-length byte buffers (returns `usize::MAX` if lengths differ).
pub fn bit_drift_count(a: &[u8], b: &[u8]) -> usize {
    if a.len() != b.len() {
        return usize::MAX;
    }
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x ^ y).count_ones() as usize)
        .sum()
}

fn decode_hex32(hex_str: &str) -> Result<[u8; 32], JournalError> {
    let raw = hex::decode(hex_str).map_err(|e| JournalError::Corrupted(e.to_string()))?;
    raw.try_into()
        .map_err(|_| JournalError::Corrupted("expected 32-byte SHA-256 hex digest".into()))
}

fn take_slice<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], JournalError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| JournalError::Corrupted("cursor overflow".into()))?;
    if end > buf.len() {
        return Err(JournalError::Corrupted("unexpected EOF in journal".into()));
    }
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn take_u8(buf: &[u8], cursor: &mut usize) -> Result<u8, JournalError> {
    Ok(take_slice(buf, cursor, 1)?[0])
}

fn take_u32(buf: &[u8], cursor: &mut usize) -> Result<u32, JournalError> {
    let s = take_slice(buf, cursor, 4)?;
    let arr: [u8; 4] = s
        .try_into()
        .map_err(|_| JournalError::Corrupted("failed u32 decode".into()))?;
    Ok(u32::from_le_bytes(arr))
}

fn take_u64(buf: &[u8], cursor: &mut usize) -> Result<u64, JournalError> {
    let s = take_slice(buf, cursor, 8)?;
    let arr: [u8; 8] = s
        .try_into()
        .map_err(|_| JournalError::Corrupted("failed u64 decode".into()))?;
    Ok(u64::from_le_bytes(arr))
}
