//! Pure-Rust IEEE 754 `F32`, `F16` (binary16) and `BF16` scalar codecs.
//!
//! Zero `unsafe` code and zero external floating-point crates.

use serde::{Deserialize, Serialize};

/// Supported Safetensors scalar element types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TensorDtype {
    F32,
    F16,
    BF16,
}

impl TensorDtype {
    /// Parse a canonical Safetensors dtype tag.
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "F32" => Some(Self::F32),
            "F16" => Some(Self::F16),
            "BF16" => Some(Self::BF16),
            _ => None,
        }
    }

    /// Canonical Safetensors dtype tag.
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::F32 => "F32",
            Self::F16 => "F16",
            Self::BF16 => "BF16",
        }
    }

    /// Byte width of one scalar element.
    pub fn byte_width(self) -> usize {
        match self {
            Self::F32 => 4,
            Self::F16 | Self::BF16 => 2,
        }
    }

    /// Compact discriminant used in binary rollback journals.
    pub fn code(self) -> u8 {
        match self {
            Self::F32 => 1,
            Self::F16 => 2,
            Self::BF16 => 3,
        }
    }

    /// Decode compact discriminant from binary rollback journals.
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::F32),
            2 => Some(Self::F16),
            3 => Some(Self::BF16),
            _ => None,
        }
    }
}

/// True iff `value` is finite and either zero or a normal `f32` (rejects NaN, Inf and subnormals).
pub fn is_finite_normal_or_zero(value: f32) -> bool {
    value.is_finite() && (value == 0.0 || value.is_normal())
}

/// Convert a single-precision `f32` to IEEE 754 `BF16` bits (round-to-nearest-even).
pub fn bf16_from_f32(value: f32) -> u16 {
    let bits = value.to_bits();
    let exp = bits & 0x7f80_0000;
    let frac = bits & 0x007f_ffff;
    if exp == 0x7f80_0000 && frac != 0 {
        return ((bits >> 16) as u16) | 0x0040;
    }
    let lsb = (bits >> 16) & 1;
    let rounding_bias = 0x7fff_u32.wrapping_add(lsb);
    (bits.wrapping_add(rounding_bias) >> 16) as u16
}

/// Convert `BF16` bits to `f32`.
pub fn bf16_to_f32(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// Convert `f32` to IEEE 754 binary16 (`F16`) bits (round-to-nearest-even).
pub fn f16_from_f32(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;

    if exp == 255 {
        if mant == 0 {
            return sign | 0x7c00;
        }
        let payload = ((mant >> 13) as u16) | 0x0200;
        return sign | 0x7c00 | payload;
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7c00;
    }
    if unbiased < -24 {
        return sign;
    }
    if unbiased < -14 {
        // Subnormal binary16 path with round-to-nearest-even.
        let full_mant = mant | 0x0080_0000;
        let shift = (-14 - unbiased + 13) as u32;
        let half_mant = full_mant >> shift;
        let rem = full_mant & ((1u32 << shift) - 1);
        let halfway = 1u32 << (shift - 1);
        let rounded = if rem > halfway || (rem == halfway && (half_mant & 1) != 0) {
            half_mant + 1
        } else {
            half_mant
        };
        return sign | (rounded as u16);
    }

    let half_exp = ((unbiased + 15) as u16) << 10;
    let half_mant = (mant >> 13) as u16;
    let rem = mant & 0x1fff;
    let rounded_mant = if rem > 0x1000 || (rem == 0x1000 && (half_mant & 1) != 0) {
        half_mant + 1
    } else {
        half_mant
    };
    if rounded_mant == 0x0400 {
        let next_exp = ((unbiased + 16) as u16) << 10;
        if next_exp >= 0x7c00 {
            return sign | 0x7c00;
        }
        return sign | next_exp;
    }
    sign | half_exp | rounded_mant
}

/// Convert IEEE 754 binary16 (`F16`) bits to `f32`.
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = u32::from((bits >> 10) & 0x1f);
    let mant = u32::from(bits & 0x03ff);

    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        // Normalize subnormal binary16 value.
        let mut m = mant;
        let mut e: i32 = -14;
        while (m & 0x0400) == 0 {
            m <<= 1;
            e -= 1;
        }
        m &= 0x03ff;
        let f_exp = ((e + 127) as u32) << 23;
        return f32::from_bits(sign | f_exp | (m << 13));
    }
    if exp == 31 {
        let f_mant = if mant == 0 {
            0
        } else {
            (mant << 13) | 0x0040_0000
        };
        return f32::from_bits(sign | 0x7f80_0000 | f_mant);
    }

    let f_exp = (exp + 112) << 23;
    f32::from_bits(sign | f_exp | (mant << 13))
}

/// Decode one scalar element from raw little-endian bytes into `f32`.
pub fn decode_scalar(dtype: TensorDtype, bytes: &[u8]) -> Option<f32> {
    match dtype {
        TensorDtype::F32 => {
            let arr: [u8; 4] = bytes.get(0..4)?.try_into().ok()?;
            Some(f32::from_le_bytes(arr))
        }
        TensorDtype::F16 => {
            let arr: [u8; 2] = bytes.get(0..2)?.try_into().ok()?;
            Some(f16_to_f32(u16::from_le_bytes(arr)))
        }
        TensorDtype::BF16 => {
            let arr: [u8; 2] = bytes.get(0..2)?.try_into().ok()?;
            Some(bf16_to_f32(u16::from_le_bytes(arr)))
        }
    }
}

/// Encode an `f32` scalar into canonical little-endian bytes (returns up to 4 bytes + active length).
pub fn encode_scalar(dtype: TensorDtype, value: f32) -> ([u8; 4], usize) {
    match dtype {
        TensorDtype::F32 => (value.to_le_bytes(), 4),
        TensorDtype::F16 => {
            let b = f16_from_f32(value).to_le_bytes();
            ([b[0], b[1], 0, 0], 2)
        }
        TensorDtype::BF16 => {
            let b = bf16_from_f32(value).to_le_bytes();
            ([b[0], b[1], 0, 0], 2)
        }
    }
}

/// Read raw element bit pattern widened to `u32` (exact bit identity for journal storage).
pub fn read_raw_bits(dtype: TensorDtype, bytes: &[u8]) -> Option<u32> {
    match dtype {
        TensorDtype::F32 => {
            let arr: [u8; 4] = bytes.get(0..4)?.try_into().ok()?;
            Some(u32::from_le_bytes(arr))
        }
        TensorDtype::F16 | TensorDtype::BF16 => {
            let arr: [u8; 2] = bytes.get(0..2)?.try_into().ok()?;
            Some(u32::from(u16::from_le_bytes(arr)))
        }
    }
}

/// Write raw element bit pattern back into little-endian bytes (exact 0-bit-drift restore).
pub fn write_raw_bits(dtype: TensorDtype, raw_bits: u32, dest: &mut [u8]) -> bool {
    match dtype {
        TensorDtype::F32 => {
            if dest.len() < 4 {
                return false;
            }
            dest[0..4].copy_from_slice(&raw_bits.to_le_bytes());
            true
        }
        TensorDtype::F16 | TensorDtype::BF16 => {
            if dest.len() < 2 {
                return false;
            }
            dest[0..2].copy_from_slice(&(raw_bits as u16).to_le_bytes());
            true
        }
    }
}
