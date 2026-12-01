//! POTOMITAN mesh packet wire format (Yggdrasil-inspired switch payload).
//! This crate ships a mesh packet plane.

use thiserror::Error;

/// Four-byte magic on every POTOMITAN datagram.
pub const PACKET_MAGIC: [u8; 4] = *b"POTM";
/// Wire version 1 (unsigned legacy) and version 2 (ML-DSA-65 authenticated).
pub const PACKET_VERSION: u8 = 1;
pub const PACKET_VERSION_AUTH: u8 = 2;
/// Max ML-DSA-65 detached signature size on wire.
pub const MAX_SIGNATURE_LEN: usize = 8192;
/// Default hop budget for a newly injected packet.
pub const DEFAULT_HOP_LIMIT: u8 = 16;
/// Max UTF-8 bytes in a node id.
pub const MAX_NODE_ID_LEN: usize = 255;
/// Max payload bytes on the packet plane.
pub const MAX_PAYLOAD_LEN: usize = 65535;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PacketError {
    #[error("bad magic")]
    BadMagic,
    #[error("unsupported packet version")]
    Version,
    #[error("truncated packet")]
    Truncated,
    #[error("node id too long")]
    IdTooLong,
    #[error("payload too long")]
    PayloadTooLong,
    #[error("node id is not utf8")]
    IdNotUtf8,
    #[error("empty node id")]
    EmptyId,
    #[error("signature invalid or too long")]
    Signature,
}

/// One mesh datagram: src, dst, hop budget, seq, payload and optional ML-DSA-65 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshPacket {
    pub version: u8,
    pub hop_limit: u8,
    pub seq: u64,
    pub src: String,
    pub dst: String,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

impl MeshPacket {
    pub fn new(
        src: impl Into<String>,
        dst: impl Into<String>,
        payload: Vec<u8>,
    ) -> Result<Self, PacketError> {
        let src = src.into();
        let dst = dst.into();
        Self::check_ids(&src, &dst)?;
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(PacketError::PayloadTooLong);
        }
        Ok(Self {
            version: PACKET_VERSION,
            hop_limit: DEFAULT_HOP_LIMIT,
            seq: 0,
            src,
            dst,
            payload,
            signature: Vec::new(),
        })
    }

    /// Canonical bytes covered by the origin ML-DSA-65 signature (excludes hop_limit so
    /// intermediate routers can decrement hop_limit without invalidating origin auth).
    pub fn signing_bytes(&self) -> Vec<u8> {
        let src = self.src.as_bytes();
        let dst = self.dst.as_bytes();
        let mut buf =
            Vec::with_capacity(24 + 8 + 2 + src.len() + 2 + dst.len() + 4 + self.payload.len());
        buf.extend_from_slice(b"aep.potomitan.pkt.v2\0");
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf.extend_from_slice(&(src.len() as u16).to_be_bytes());
        buf.extend_from_slice(src);
        buf.extend_from_slice(&(dst.len() as u16).to_be_bytes());
        buf.extend_from_slice(dst);
        buf.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// Sign this packet with an ML-DSA-65 keypair and upgrade wire version to `PACKET_VERSION_AUTH`.
    pub fn sign_with(
        &mut self,
        signer: &aep_lattice_crypto::SignKeypair,
    ) -> Result<(), PacketError> {
        let sig = aep_lattice_crypto::mldsa65_sign_detached(&self.signing_bytes(), signer)
            .map_err(|_| PacketError::Signature)?;
        if sig.is_empty() || sig.len() > MAX_SIGNATURE_LEN {
            return Err(PacketError::Signature);
        }
        self.version = PACKET_VERSION_AUTH;
        self.signature = sig;
        Ok(())
    }

    /// Verify this packet's detached ML-DSA-65 signature against `public_key`.
    pub fn verify_with(&self, public_key: &[u8]) -> bool {
        if self.version != PACKET_VERSION_AUTH || self.signature.is_empty() {
            return false;
        }
        aep_lattice_crypto::mldsa65_verify_detached(
            &self.signing_bytes(),
            &self.signature,
            public_key,
        )
        .is_ok()
    }

    fn check_ids(src: &str, dst: &str) -> Result<(), PacketError> {
        if src.is_empty() || dst.is_empty() {
            return Err(PacketError::EmptyId);
        }
        if src.len() > MAX_NODE_ID_LEN || dst.len() > MAX_NODE_ID_LEN {
            return Err(PacketError::IdTooLong);
        }
        Ok(())
    }

    pub fn hop_limit_allows_forward(&self) -> bool {
        hop_limit_allows_forward(self.hop_limit)
    }

    pub fn decrement_hop(&mut self) -> Result<(), PacketError> {
        if self.hop_limit == 0 {
            return Err(PacketError::Truncated);
        }
        self.hop_limit -= 1;
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, PacketError> {
        let effective_version = if !self.signature.is_empty() {
            PACKET_VERSION_AUTH
        } else {
            self.version
        };
        if effective_version != PACKET_VERSION && effective_version != PACKET_VERSION_AUTH {
            return Err(PacketError::Version);
        }
        Self::check_ids(&self.src, &self.dst)?;
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(PacketError::PayloadTooLong);
        }
        if self.signature.len() > MAX_SIGNATURE_LEN {
            return Err(PacketError::Signature);
        }
        let src = self.src.as_bytes();
        let dst = self.dst.as_bytes();
        let extra_sig = if effective_version == PACKET_VERSION_AUTH {
            2 + self.signature.len()
        } else {
            0
        };
        let mut out = Vec::with_capacity(
            4 + 1 + 1 + 8 + 1 + src.len() + 1 + dst.len() + 2 + self.payload.len() + extra_sig,
        );
        out.extend_from_slice(&PACKET_MAGIC);
        out.push(effective_version);
        out.push(self.hop_limit);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.push(src.len() as u8);
        out.extend_from_slice(src);
        out.push(dst.len() as u8);
        out.extend_from_slice(dst);
        let plen = self.payload.len() as u16;
        out.extend_from_slice(&plen.to_be_bytes());
        out.extend_from_slice(&self.payload);
        if effective_version == PACKET_VERSION_AUTH {
            let slen = self.signature.len() as u16;
            out.extend_from_slice(&slen.to_be_bytes());
            out.extend_from_slice(&self.signature);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PacketError> {
        if bytes.len() < 4 + 1 + 1 + 8 + 1 + 1 + 2 {
            return Err(PacketError::Truncated);
        }
        if bytes[0..4] != PACKET_MAGIC {
            return Err(PacketError::BadMagic);
        }
        let version = bytes[4];
        if version != PACKET_VERSION && version != PACKET_VERSION_AUTH {
            return Err(PacketError::Version);
        }
        let hop_limit = bytes[5];
        let seq = u64::from_be_bytes(
            bytes[6..14]
                .try_into()
                .map_err(|_| PacketError::Truncated)?,
        );
        let mut i = 14usize;
        let src_len = bytes[i] as usize;
        i += 1;
        if bytes.len() < i + src_len + 1 {
            return Err(PacketError::Truncated);
        }
        let src =
            std::str::from_utf8(&bytes[i..i + src_len]).map_err(|_| PacketError::IdNotUtf8)?;
        i += src_len;
        let dst_len = bytes[i] as usize;
        i += 1;
        if bytes.len() < i + dst_len + 2 {
            return Err(PacketError::Truncated);
        }
        let dst =
            std::str::from_utf8(&bytes[i..i + dst_len]).map_err(|_| PacketError::IdNotUtf8)?;
        i += dst_len;
        let plen = u16::from_be_bytes(
            bytes[i..i + 2]
                .try_into()
                .map_err(|_| PacketError::Truncated)?,
        ) as usize;
        i += 2;
        if plen > MAX_PAYLOAD_LEN || bytes.len() < i + plen {
            return Err(PacketError::Truncated);
        }
        let payload = bytes[i..i + plen].to_vec();
        i += plen;
        let signature = if version == PACKET_VERSION_AUTH {
            if bytes.len() < i + 2 {
                return Err(PacketError::Truncated);
            }
            let slen = u16::from_be_bytes(
                bytes[i..i + 2]
                    .try_into()
                    .map_err(|_| PacketError::Truncated)?,
            ) as usize;
            i += 2;
            if slen == 0 || slen > MAX_SIGNATURE_LEN || bytes.len() != i + slen {
                return Err(PacketError::Signature);
            }
            bytes[i..i + slen].to_vec()
        } else {
            if bytes.len() != i {
                return Err(PacketError::Truncated);
            }
            Vec::new()
        };
        Self::check_ids(src, dst)?;
        Ok(Self {
            version,
            hop_limit,
            seq,
            src: src.to_string(),
            dst: dst.to_string(),
            payload,
            signature,
        })
    }
}

pub fn hop_limit_allows_forward(hop_limit: u8) -> bool {
    hop_limit > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let mut pkt = MeshPacket::new("node-a", "node-b", b"hello-mesh".to_vec()).expect("new");
        pkt.seq = 42;
        pkt.hop_limit = 9;
        let wire = pkt.encode().expect("encode");
        assert_eq!(&wire[0..4], &PACKET_MAGIC);
        let back = MeshPacket::decode(&wire).expect("decode");
        assert_eq!(back, pkt);
    }

    #[test]
    fn refuse_bad_magic() {
        let err = MeshPacket::decode(b"XXXX\x01\x01\x00\x00\x00\x00\x00\x00\x00\x01a\x01b\x00\x00")
            .expect_err("magic");
        assert_eq!(err, PacketError::BadMagic);
    }

    #[test]
    fn hop_limit_zero_does_not_forward() {
        assert!(!hop_limit_allows_forward(0));
        assert!(hop_limit_allows_forward(1));
        let pkt = MeshPacket::new("a", "b", vec![]).expect("new");
        assert!(pkt.hop_limit_allows_forward());
    }

    #[test]
    fn refuse_empty_ids() {
        assert_eq!(
            MeshPacket::new("", "b", vec![]).expect_err("empty"),
            PacketError::EmptyId
        );
    }
}
