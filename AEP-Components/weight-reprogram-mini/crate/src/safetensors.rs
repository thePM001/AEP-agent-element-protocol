//! Pure-Rust `#![forbid(unsafe_code)]` Safetensors reader and writer.
//!
//! Enforces strict header length caps, monotonic non-overlapping data offsets,
//! exact dtype byte-width alignment and zero symlink traversal on file I/O.

use crate::precision::{decode_scalar, encode_scalar, read_raw_bits, write_raw_bits, TensorDtype};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path};
use thiserror::Error;

/// Strict upper bound on Safetensors JSON header length (32 MiB).
pub const MAX_HEADER_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum SafetensorsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("DENY on miss: unsafe or symlinked checkpoint path `{0}`")]
    UnsafePath(String),
    #[error("checkpoint file exceeds user policy max_checkpoint_bytes ({actual} > {limit})")]
    CheckpointTooLarge { actual: u64, limit: u64 },
    #[error("truncated safetensors buffer: expected at least {needed} bytes, found {actual}")]
    Truncated { needed: usize, actual: usize },
    #[error("safetensors header exceeds cap ({actual} > {MAX_HEADER_BYTES})")]
    HeaderTooLarge { actual: u64 },
    #[error("invalid safetensors UTF-8/JSON header: {0}")]
    InvalidHeader(String),
    #[error("unsupported or invalid tensor dtype `{0}`")]
    UnsupportedDtype(String),
    #[error("invalid tensor `{name}` shape or byte offsets: {reason}")]
    InvalidTensorLayout { name: String, reason: String },
    #[error("overlapping tensor byte ranges between `{first}` and `{second}`")]
    OverlappingOffsets { first: String, second: String },
    #[error("tensor `{0}` not found in safetensors archive")]
    TensorNotFound(String),
    #[error("element index {index} out of bounds for tensor `{name}` (len {len})")]
    IndexOutOfBounds {
        name: String,
        index: usize,
        len: usize,
    },
    #[error("tensor `{0}` contains non-finite scalar (NaN or Inf)")]
    NonFiniteTensor(String),
}

/// One parsed tensor stored inside a `SafetensorsArchive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorRecord {
    pub name: String,
    pub dtype: TensorDtype,
    pub shape: Vec<usize>,
    pub data: Vec<u8>,
}

impl TensorRecord {
    /// Construct a `TensorRecord` from an `f32` slice, encoding into `dtype` with exact shape verification.
    pub fn from_f32_slice(
        name: impl Into<String>,
        dtype: TensorDtype,
        shape: Vec<usize>,
        values: &[f32],
    ) -> Result<Self, SafetensorsError> {
        let name = name.into();
        let expected_elems = shape
            .iter()
            .copied()
            .try_fold(1usize, |acc, d| acc.checked_mul(d))
            .ok_or_else(|| SafetensorsError::InvalidTensorLayout {
                name: name.clone(),
                reason: "shape element count overflow".into(),
            })?;
        if values.len() != expected_elems {
            return Err(SafetensorsError::InvalidTensorLayout {
                name,
                reason: format!(
                    "values len {} mismatches shape element count {}",
                    values.len(),
                    expected_elems
                ),
            });
        }
        let w = dtype.byte_width();
        let mut data = Vec::with_capacity(expected_elems.saturating_mul(w));
        for &v in values {
            let (enc, len) = encode_scalar(dtype, v);
            data.extend_from_slice(&enc[..len]);
        }
        Ok(Self {
            name,
            dtype,
            shape,
            data,
        })
    }

    /// Verify every scalar in this tensor is finite (rejects `NaN` and `Inf`).
    pub fn all_finite(&self) -> bool {
        let w = self.dtype.byte_width();
        let count = self.data.len() / w;
        for i in 0..count {
            let start = i * w;
            match decode_scalar(self.dtype, &self.data[start..start + w]) {
                Some(v) if v.is_finite() => {}
                _ => return false,
            }
        }
        true
    }

    /// Total scalar element count across all dimensions.
    pub fn num_elements(&self) -> usize {
        self.shape
            .iter()
            .copied()
            .fold(1usize, |acc, d| acc.saturating_mul(d))
    }

    /// Decode every scalar into an `f32` vector.
    pub fn to_f32_vec(&self) -> Vec<f32> {
        let w = self.dtype.byte_width();
        let count = self.data.len() / w;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let start = i * w;
            if let Some(v) = decode_scalar(self.dtype, &self.data[start..start + w]) {
                out.push(v);
            }
        }
        out
    }

    /// Read raw bit pattern at `flat_index`.
    pub fn get_raw_bits(&self, flat_index: usize) -> Result<u32, SafetensorsError> {
        let count = self.num_elements();
        if flat_index >= count {
            return Err(SafetensorsError::IndexOutOfBounds {
                name: self.name.clone(),
                index: flat_index,
                len: count,
            });
        }
        let w = self.dtype.byte_width();
        let start = flat_index * w;
        read_raw_bits(self.dtype, &self.data[start..start + w]).ok_or_else(|| {
            SafetensorsError::IndexOutOfBounds {
                name: self.name.clone(),
                index: flat_index,
                len: count,
            }
        })
    }

    /// Write raw bit pattern at `flat_index`.
    pub fn set_raw_bits(
        &mut self,
        flat_index: usize,
        raw_bits: u32,
    ) -> Result<(), SafetensorsError> {
        let count = self.num_elements();
        if flat_index >= count {
            return Err(SafetensorsError::IndexOutOfBounds {
                name: self.name.clone(),
                index: flat_index,
                len: count,
            });
        }
        let w = self.dtype.byte_width();
        let start = flat_index * w;
        if !write_raw_bits(self.dtype, raw_bits, &mut self.data[start..start + w]) {
            return Err(SafetensorsError::IndexOutOfBounds {
                name: self.name.clone(),
                index: flat_index,
                len: count,
            });
        }
        Ok(())
    }

    /// Encode and write one `f32` value at `flat_index`, returning `(old_bits, new_bits)`.
    pub fn set_f32(
        &mut self,
        flat_index: usize,
        value: f32,
    ) -> Result<(u32, u32), SafetensorsError> {
        let old_bits = self.get_raw_bits(flat_index)?;
        let (encoded, len) = encode_scalar(self.dtype, value);
        let new_bits = read_raw_bits(self.dtype, &encoded[..len]).ok_or_else(|| {
            SafetensorsError::InvalidTensorLayout {
                name: self.name.clone(),
                reason: "failed to encode scalar bit pattern".into(),
            }
        })?;
        self.set_raw_bits(flat_index, new_bits)?;
        Ok((old_bits, new_bits))
    }
}

/// In-memory deterministic Safetensors archive with sorted tensor table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetensorsArchive {
    pub metadata: BTreeMap<String, String>,
    pub tensors: BTreeMap<String, TensorRecord>,
}

impl SafetensorsArchive {
    /// Construct an archive from sorted tensors and optional `__metadata__`.
    pub fn new(
        metadata: BTreeMap<String, String>,
        tensors: BTreeMap<String, TensorRecord>,
    ) -> Self {
        Self { metadata, tensors }
    }

    /// Total scalar parameter count across all tensors in the archive.
    pub fn total_parameters(&self) -> usize {
        self.tensors
            .values()
            .fold(0usize, |acc, t| acc.saturating_add(t.num_elements()))
    }

    /// Verify every scalar across every tensor in the archive is finite.
    pub fn validate_all_finite(&self) -> Result<(), SafetensorsError> {
        for (name, tensor) in &self.tensors {
            if !tensor.all_finite() {
                return Err(SafetensorsError::NonFiniteTensor(name.clone()));
            }
        }
        Ok(())
    }

    /// Read and validate a Safetensors file from disk, rejecting symlinks and path traversal.
    pub fn read_file(
        path: &Path,
        max_checkpoint_bytes: Option<u64>,
    ) -> Result<Self, SafetensorsError> {
        validate_safe_file_path(path, true)?;
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() {
            return Err(SafetensorsError::UnsafePath(path.display().to_string()));
        }
        if let Some(limit) = max_checkpoint_bytes {
            if meta.len() > limit {
                return Err(SafetensorsError::CheckpointTooLarge {
                    actual: meta.len(),
                    limit,
                });
            }
        }
        let bytes = fs::read(path)?;
        Self::from_bytes(&bytes)
    }

    /// Write canonical deterministic Safetensors bytes to disk, refusing symlinks and `..` traversal.
    pub fn write_file(&self, path: &Path) -> Result<String, SafetensorsError> {
        validate_safe_file_path(path, false)?;
        let bytes = self.to_bytes()?;
        let digest = sha256_hex(&bytes);
        fs::write(path, &bytes)?;
        Ok(digest)
    }

    /// Parse a Safetensors byte slice strictly without unsafe casts.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SafetensorsError> {
        if bytes.len() < 8 {
            return Err(SafetensorsError::Truncated {
                needed: 8,
                actual: bytes.len(),
            });
        }
        let header_len_bytes: [u8; 8] =
            bytes[0..8]
                .try_into()
                .map_err(|_| SafetensorsError::Truncated {
                    needed: 8,
                    actual: bytes.len(),
                })?;
        let header_len_u64 = u64::from_le_bytes(header_len_bytes);
        if header_len_u64 > MAX_HEADER_BYTES as u64 {
            return Err(SafetensorsError::HeaderTooLarge {
                actual: header_len_u64,
            });
        }
        let header_len =
            usize::try_from(header_len_u64).map_err(|_| SafetensorsError::HeaderTooLarge {
                actual: header_len_u64,
            })?;
        let data_origin =
            8usize
                .checked_add(header_len)
                .ok_or(SafetensorsError::HeaderTooLarge {
                    actual: header_len_u64,
                })?;
        if bytes.len() < data_origin {
            return Err(SafetensorsError::Truncated {
                needed: data_origin,
                actual: bytes.len(),
            });
        }

        let header_str = std::str::from_utf8(&bytes[8..data_origin])
            .map_err(|e| SafetensorsError::InvalidHeader(e.to_string()))?;
        let parsed: Value = serde_json::from_str(header_str)
            .map_err(|e| SafetensorsError::InvalidHeader(e.to_string()))?;
        let header_obj = parsed.as_object().ok_or_else(|| {
            SafetensorsError::InvalidHeader("header must be a JSON object".into())
        })?;

        let data_slice = &bytes[data_origin..];
        let mut metadata = BTreeMap::new();
        let mut tensors = BTreeMap::new();
        let mut ranges: Vec<(usize, usize, String)> = Vec::new();

        for (key, val) in header_obj {
            if key == "__metadata__" {
                let meta_obj = val.as_object().ok_or_else(|| {
                    SafetensorsError::InvalidHeader("__metadata__ must be an object".into())
                })?;
                for (mk, mv) in meta_obj {
                    let ms = mv.as_str().ok_or_else(|| {
                        SafetensorsError::InvalidHeader(format!(
                            "__metadata__.{mk} must be a string"
                        ))
                    })?;
                    metadata.insert(mk.clone(), ms.to_owned());
                }
                continue;
            }

            let entry = val
                .as_object()
                .ok_or_else(|| SafetensorsError::InvalidTensorLayout {
                    name: key.clone(),
                    reason: "tensor descriptor must be a JSON object".into(),
                })?;
            let dtype_tag = entry
                .get("dtype")
                .and_then(Value::as_str)
                .ok_or_else(|| SafetensorsError::UnsupportedDtype("<missing>".into()))?;
            let dtype = TensorDtype::from_tag(dtype_tag)
                .ok_or_else(|| SafetensorsError::UnsupportedDtype(dtype_tag.to_owned()))?;

            let shape_arr = entry
                .get("shape")
                .and_then(Value::as_array)
                .ok_or_else(|| SafetensorsError::InvalidTensorLayout {
                    name: key.clone(),
                    reason: "missing shape array".into(),
                })?;
            let mut shape = Vec::with_capacity(shape_arr.len());
            let mut num_elems = 1usize;
            for dim_val in shape_arr {
                let d_u64 =
                    dim_val
                        .as_u64()
                        .ok_or_else(|| SafetensorsError::InvalidTensorLayout {
                            name: key.clone(),
                            reason: "shape dimensions must be non-negative integers".into(),
                        })?;
                let d =
                    usize::try_from(d_u64).map_err(|_| SafetensorsError::InvalidTensorLayout {
                        name: key.clone(),
                        reason: "shape dimension overflows usize".into(),
                    })?;
                num_elems = num_elems.checked_mul(d).ok_or_else(|| {
                    SafetensorsError::InvalidTensorLayout {
                        name: key.clone(),
                        reason: "element count overflow".into(),
                    }
                })?;
                shape.push(d);
            }

            let offsets = entry
                .get("data_offsets")
                .and_then(Value::as_array)
                .filter(|a| a.len() == 2)
                .ok_or_else(|| SafetensorsError::InvalidTensorLayout {
                    name: key.clone(),
                    reason: "data_offsets must be a 2-element array".into(),
                })?;
            let begin = offsets[0]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| SafetensorsError::InvalidTensorLayout {
                    name: key.clone(),
                    reason: "invalid begin offset".into(),
                })?;
            let end = offsets[1]
                .as_u64()
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| SafetensorsError::InvalidTensorLayout {
                    name: key.clone(),
                    reason: "invalid end offset".into(),
                })?;
            if begin > end || end > data_slice.len() {
                return Err(SafetensorsError::InvalidTensorLayout {
                    name: key.clone(),
                    reason: format!(
                        "offset range [{begin}, {end}) out of bounds for payload len {}",
                        data_slice.len()
                    ),
                });
            }
            let expected_bytes = num_elems.checked_mul(dtype.byte_width()).ok_or_else(|| {
                SafetensorsError::InvalidTensorLayout {
                    name: key.clone(),
                    reason: "byte size overflow".into(),
                }
            })?;
            if end - begin != expected_bytes {
                return Err(SafetensorsError::InvalidTensorLayout {
                    name: key.clone(),
                    reason: format!(
                        "byte span {} does not match expected {}",
                        end - begin,
                        expected_bytes
                    ),
                });
            }

            ranges.push((begin, end, key.clone()));
            tensors.insert(
                key.clone(),
                TensorRecord {
                    name: key.clone(),
                    dtype,
                    shape,
                    data: data_slice[begin..end].to_vec(),
                },
            );
        }

        // Verify strictly non-overlapping tensor slices.
        ranges.sort_by_key(|(b, e, _)| (*b, *e));
        for pair in ranges.windows(2) {
            let (_, prev_end, ref prev_name) = pair[0];
            let (next_begin, _, ref next_name) = pair[1];
            if next_begin < prev_end {
                return Err(SafetensorsError::OverlappingOffsets {
                    first: prev_name.clone(),
                    second: next_name.clone(),
                });
            }
        }

        Ok(Self { metadata, tensors })
    }

    /// Serialize into canonical deterministic Safetensors bytes (sorted tensor keys, 8-byte aligned header).
    pub fn to_bytes(&self) -> Result<Vec<u8>, SafetensorsError> {
        let mut header_map = Map::new();
        if !self.metadata.is_empty() {
            let mut m = Map::new();
            for (k, v) in &self.metadata {
                m.insert(k.clone(), Value::String(v.clone()));
            }
            header_map.insert("__metadata__".into(), Value::Object(m));
        }

        let mut offset = 0usize;
        for (name, tensor) in &self.tensors {
            let expected = tensor
                .num_elements()
                .checked_mul(tensor.dtype.byte_width())
                .ok_or_else(|| SafetensorsError::InvalidTensorLayout {
                    name: name.clone(),
                    reason: "tensor byte size overflow".into(),
                })?;
            if tensor.data.len() != expected {
                return Err(SafetensorsError::InvalidTensorLayout {
                    name: name.clone(),
                    reason: format!(
                        "buffer length {} mismatches shape byte width {}",
                        tensor.data.len(),
                        expected
                    ),
                });
            }
            let end = offset.checked_add(expected).ok_or_else(|| {
                SafetensorsError::InvalidTensorLayout {
                    name: name.clone(),
                    reason: "archive payload offset overflow".into(),
                }
            })?;
            let mut desc = Map::new();
            desc.insert("dtype".into(), Value::String(tensor.dtype.as_tag().into()));
            desc.insert(
                "shape".into(),
                Value::Array(
                    tensor
                        .shape
                        .iter()
                        .map(|d| Value::Number((*d as u64).into()))
                        .collect(),
                ),
            );
            desc.insert(
                "data_offsets".into(),
                Value::Array(vec![
                    Value::Number((offset as u64).into()),
                    Value::Number((end as u64).into()),
                ]),
            );
            header_map.insert(name.clone(), Value::Object(desc));
            offset = end;
        }

        let mut header_bytes = serde_json::to_vec(&Value::Object(header_map))
            .map_err(|e| SafetensorsError::InvalidHeader(e.to_string()))?;
        let remainder = header_bytes.len() % 8;
        if remainder != 0 {
            header_bytes.resize(header_bytes.len() + (8 - remainder), b' ');
        }
        if header_bytes.len() > MAX_HEADER_BYTES {
            return Err(SafetensorsError::HeaderTooLarge {
                actual: header_bytes.len() as u64,
            });
        }

        let mut out = Vec::with_capacity(8 + header_bytes.len() + offset);
        out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&header_bytes);
        for tensor in self.tensors.values() {
            out.extend_from_slice(&tensor.data);
        }
        Ok(out)
    }

    /// Compute canonical SHA-256 hex digest of this archive's serialized bytes.
    pub fn sha256_hex(&self) -> Result<String, SafetensorsError> {
        let bytes = self.to_bytes()?;
        Ok(sha256_hex(&bytes))
    }

    /// Immutable tensor lookup.
    pub fn tensor(&self, name: &str) -> Result<&TensorRecord, SafetensorsError> {
        self.tensors
            .get(name)
            .ok_or_else(|| SafetensorsError::TensorNotFound(name.to_owned()))
    }

    /// Mutable tensor lookup.
    pub fn tensor_mut(&mut self, name: &str) -> Result<&mut TensorRecord, SafetensorsError> {
        self.tensors
            .get_mut(name)
            .ok_or_else(|| SafetensorsError::TensorNotFound(name.to_owned()))
    }
}

/// Reject parent-directory traversal (`..`) and symlinks on the target path or any existing ancestor.
pub fn validate_safe_file_path(path: &Path, must_exist: bool) -> Result<(), SafetensorsError> {
    if path.as_os_str().is_empty() {
        return Err(SafetensorsError::UnsafePath("<empty>".into()));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(SafetensorsError::UnsafePath(path.display().to_string()));
        }
    }
    if must_exist {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(SafetensorsError::UnsafePath(path.display().to_string()));
        }
    } else if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(SafetensorsError::UnsafePath(path.display().to_string()));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(meta) = fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() {
                    return Err(SafetensorsError::UnsafePath(parent.display().to_string()));
                }
            }
        }
    }
    Ok(())
}

/// Compute SHA-256 raw 32-byte digest.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute lowercase hex SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256_bytes(bytes))
}

/// Hash a file directly after rejecting symlinks and path traversal.
pub fn sha256_file_no_symlink(path: &Path) -> Result<String, SafetensorsError> {
    validate_safe_file_path(path, true)?;
    let bytes = fs::read(path)?;
    Ok(sha256_hex(&bytes))
}
