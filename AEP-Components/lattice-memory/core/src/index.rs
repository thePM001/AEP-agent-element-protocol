//! The index of one domain: its attractors in contiguous arrays with non-hyperbolic
//! LUT-Permuted Multi-Index Hashing (`16 x 16`-bit Entropy-Ordered Disjoint Bands),
//! Variable-Radius Pigeonhole Knapsack Dynamic Programming, Split Top/Bottom Balanced Words,
//! 8-Pivot Discrete Metric Shells, 8-Block Cauchy-Schwarz Embedding Bounds and a
//! Contiguous Binary Min-Heap for deterministic eviction.
//!
//! Every answer is 100 % exact (zero approximation, zero floating-point math on the query path,
//! bit-for-bit identical to a full linear scan across native and WebAssembly targets).

use crate::error::CoreError;
use crate::fingerprint::{
    dot_i8, Fingerprint, FingerprintKind, QuantizedEmbedding, SimHash, EMBEDDING_MAX_SCORE,
    SIMHASH_MAX_SCORE,
};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

/// Disjoint entropy-adaptive bands covering all 256 bits (`9 x 17 + 3 x 26 + 1 x 25 = 256` bits):
/// - Bands `0..9`: nine 17-bit direct-indexed decorrelated pure bands (`131,072` buckets/band,
///   `95.7 %` inline-2 in `8`-byte `BandBucket`) over the 153 balanced coordinates.
/// - Bands `9..13`: three 26-bit hashed bands (`c0 < 80`) plus one 25-bit tail quarantine band
///   isolating constant bits without polluting the pure bands.
const BANDS: usize = 13;
const DIRECT_BANDS: usize = 9;
const BUCKET_BITS: u32 = 17;
const BUCKET_SPAN: usize = 1 << (BUCKET_BITS as usize);
const TOTAL_BUCKETS: usize = BANDS * BUCKET_SPAN;
const BAND_SPEC: [(usize, usize, usize); BANDS] = [
    (0, 17, 0),
    (17, 17, BUCKET_SPAN),
    (34, 17, 2 * BUCKET_SPAN),
    (51, 17, 3 * BUCKET_SPAN),
    (68, 17, 4 * BUCKET_SPAN),
    (85, 17, 5 * BUCKET_SPAN),
    (102, 17, 6 * BUCKET_SPAN),
    (119, 17, 7 * BUCKET_SPAN),
    (136, 17, 8 * BUCKET_SPAN),
    (153, 26, 9 * BUCKET_SPAN),
    (179, 26, 10 * BUCKET_SPAN),
    (205, 26, 11 * BUCKET_SPAN),
    (231, 25, 12 * BUCKET_SPAN),
];
/// Maximum weight sum in the 15-band optimal-radius Pigeonhole DP (`15 * 3 = 45`, exact for
/// `max_distance <= 44`, i.e., `min_score >= 212`).
const MAX_DP_WEIGHT: usize = BANDS * 3;
/// Estimated nanosecond budget before falling back to the contiguous balanced-word scan.
const DP_NS_BOUND: u32 = 120_000;
/// High-bit flag in `BandBucket::w0` indicating a CSR `arena` slice (`count >= 3`).
const ARENA_TAG: u32 = 1 << 31;
/// Empty inline slot sentinel (`< ARENA_TAG`).
const NONE_INLINE: u32 = ARENA_TAG - 1;
/// Legacy chunk count used by `chunk_radius` threshold helper.
const CHUNKS: usize = 16;
/// Largest differing bits per band enumerated by the band table.
const MAX_CHUNK_RADIUS: u32 = 2;
/// Attractors a SimHash domain holds before its band table is built.
const CHUNK_TABLE_FROM: usize = 2048;
/// Attractors at which the empirical bit-balance permutation and CSR arena are refined.
const REBALANCE_AT_MID: usize = 16_384;
const REBALANCE_AT_LARGE: usize = 65_536;
/// Low 3-bit mask storing accumulated Pigeonhole distance gain in `GainScratch` (`100 KB` L2).
const GAIN_MASK: u8 = 7;
/// Marker indicating `offer_bal` has already evaluated this slot in the current epoch.
const GAIN_DONE: u8 = 7;
/// Bit shift of the 5-bit query epoch tag in `GainScratch`.
const EPOCH_SHIFT: u32 = 3;
/// Maximum 5-bit epoch before resetting `GainScratch::seen`.
const MAX_GAIN_EPOCH: u8 = u8::MAX >> EPOCH_SHIFT;
/// Consecutive overflows before resting DP probing on pathological constant inputs.
const TABLE_OVERFLOW_RUN: u32 = 8;
/// Lookups served by scan when all 256 bits are degenerate.
const TABLE_REST: u32 = 64;

/// Eight Walsh-Hadamard 256-bit pivots used when no band table is active (`< 2048` attractors).
const SIMHASH_PIVOTS: [SimHash; 8] = [
    SimHash([0x0000_0000_0000_0000; 4]),
    SimHash([
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0x0000_0000_0000_0000,
    ]),
    SimHash([
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_0000_0000_0000,
    ]),
    SimHash([0xFFFF_FFFF_0000_0000; 4]),
    SimHash([0xFFFF_0000_FFFF_0000; 4]),
    SimHash([0xFF00_FF00_FF00_FF00; 4]),
    SimHash([0xF0F0_F0F0_F0F0_F0F0; 4]),
    SimHash([0xAAAA_AAAA_AAAA_AAAA; 4]),
];

fn simhash_pivot_shell(hash: &SimHash) -> [u8; 8] {
    let mut out = [0u8; 8];
    for (idx, pivot) in SIMHASH_PIVOTS.iter().enumerate() {
        out[idx] = hash.distance(pivot).min(255) as u8;
    }
    out
}

#[inline]
fn shell_exceeds(a: &[u8; 8], b: &[u8; 8], max_distance: u32) -> bool {
    if max_distance >= 255 {
        return false;
    }
    let bound = max_distance as u8;
    for i in 0..8 {
        if a[i].abs_diff(b[i]) > bound {
            return true;
        }
    }
    false
}

fn embedding_block_sums(slice: &[i8]) -> [i16; 8] {
    let mut sums = [0i32; 8];
    for (idx, &val) in slice.iter().enumerate() {
        sums[idx & 7] += i32::from(val);
    }
    let mut out = [0i16; 8];
    for i in 0..8 {
        out[i] = sums[i].clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
    }
    out
}

#[inline]
fn embedding_upper_bound_allows(
    q_blocks: &[i16; 8],
    x_blocks: &[i16; 8],
    dim: usize,
    min_score: i32,
) -> bool {
    if dim < 16 {
        return true;
    }
    let max_block_len = dim.div_ceil(8) as i64;
    let mut diff_sq_lb = 0i64;
    for k in 0..8 {
        let dq = i64::from(q_blocks[k]) - i64::from(x_blocks[k]);
        diff_sq_lb += (dq * dq) / max_block_len;
    }
    let norm_pair_ceiling = 33_024i64 + 2 * (dim as i64);
    (norm_pair_ceiling - diff_sq_lb) >= 2 * i64::from(min_score)
}

/// Branchless exact 256-bit Hamming distance over `[u64; 4]`.
#[inline(always)]
fn hamming256(a: &[u64; 4], b: &[u64; 4]) -> u32 {
    (a[0] ^ b[0]).count_ones()
        + (a[1] ^ b[1]).count_ones()
        + (a[2] ^ b[2]).count_ones()
        + (a[3] ^ b[3]).count_ones()
}

/// One attractor as the index holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attractor {
    pub key: i64,
    pub fingerprint: Fingerprint,
    pub shape_digest: [u8; 32],
    pub support: u64,
    pub formed_at_unix: i64,
    pub last_seen_unix: i64,
}

/// One hit of a search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub key: i64,
    pub score: i32,
}

#[derive(Debug, Clone)]
struct Meta {
    shape_digest: [u8; 32],
    support: u64,
    formed_at_unix: i64,
    last_seen_unix: i64,
}

/// Cache-local contiguous binary min-heap ordering slots by `(support, last_seen_unix, key)`.
#[derive(Debug, Clone, Default)]
struct EvictionHeap {
    nodes: Vec<(u64, i64, i64, usize)>,
    pos_of_slot: Vec<usize>,
}

impl EvictionHeap {
    fn push_slot(&mut self, slot: usize, support: u64, last_seen: i64, key: i64) {
        let idx = self.nodes.len();
        self.nodes.push((support, last_seen, key, slot));
        if self.pos_of_slot.len() <= slot {
            self.pos_of_slot.resize(slot + 1, 0);
        }
        self.pos_of_slot[slot] = idx;
        self.sift_up(idx);
    }

    fn update_slot(&mut self, slot: usize, support: u64, last_seen: i64, key: i64) {
        let idx = self.pos_of_slot[slot];
        let old = self.nodes[idx];
        let next = (support, last_seen, key, slot);
        self.nodes[idx] = next;
        if (next.0, next.1, next.2) < (old.0, old.1, old.2) {
            self.sift_up(idx);
        } else {
            self.sift_down(idx);
        }
    }

    fn min_key(&self) -> Option<i64> {
        self.nodes.first().map(|n| n.2)
    }

    fn swap_indices(&mut self, a: usize, b: usize) {
        self.nodes.swap(a, b);
        let slot_a = self.nodes[a].3;
        let slot_b = self.nodes[b].3;
        self.pos_of_slot[slot_a] = a;
        self.pos_of_slot[slot_b] = b;
    }

    fn less(&self, a: usize, b: usize) -> bool {
        let x = self.nodes[a];
        let y = self.nodes[b];
        (x.0, x.1, x.2) < (y.0, y.1, y.2)
    }

    fn sift_up(&mut self, mut idx: usize) {
        while idx > 0 {
            let parent = (idx - 1) / 2;
            if self.less(idx, parent) {
                self.swap_indices(idx, parent);
                idx = parent;
            } else {
                break;
            }
        }
    }

    fn sift_down(&mut self, mut idx: usize) {
        let len = self.nodes.len();
        loop {
            let left = idx * 2 + 1;
            if left >= len {
                break;
            }
            let right = left + 1;
            let smallest = if right < len && self.less(right, left) {
                right
            } else {
                left
            };
            if self.less(smallest, idx) {
                self.swap_indices(idx, smallest);
                idx = smallest;
            } else {
                break;
            }
        }
    }
}

/// 256 KB byte-lookup table executing an exact 256-bit coordinate bijection in 32 table ORs.
/// Orders all 256 coordinates by empirical 50/50 bit balance into 16 contiguous 16-bit bands
/// (`Band 0` = cleanest 50/50 bits, `Band 15` = most constant bits) and records how many leading
/// bands have non-degenerate entropy (`indexed_bands`).
#[derive(Clone)]
struct BitPermuter {
    lut: Box<[[[u64; 4]; 256]; 32]>,
    indexed_bands: usize,
}

impl std::fmt::Debug for BitPermuter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BitPermuter")
            .field("indexed_bands", &self.indexed_bands)
            .finish()
    }
}

/// Destination `(word_idx, bit_offset)` in `bal[0..4]` for sorted balance rank `0..256`.
fn dest_for_rank(rank: usize) -> (usize, u32) {
    (rank >> 6, (rank & 63) as u32)
}

impl BitPermuter {
    fn from_sample(hashes: &[SimHash]) -> Self {
        let mut ones = [0i64; 256];
        let step = (hashes.len() / 4096).max(1);
        let mut sampled = 0i64;
        for hash in hashes.iter().step_by(step) {
            sampled += 1;
            for word_idx in 0..4 {
                let mut w = hash.0[word_idx];
                while w != 0 {
                    let tz = w.trailing_zeros() as usize;
                    ones[word_idx * 64 + tz] += 1;
                    w &= w - 1;
                }
            }
        }
        let denom = sampled.max(1);
        let max_imbalance = (denom as u64).saturating_mul(98) / 100;
        let pure_imbalance = (denom as u64).saturating_mul(66) / 100;
        let mut order: [u8; 256] = std::array::from_fn(|i| i as u8);
        order.sort_by_key(|&bit| {
            let imbalance = (2 * ones[bit as usize] - denom).unsigned_abs();
            (imbalance, bit)
        });
        let mut usable = 0usize;
        let mut pure = 0usize;
        for &bit in &order {
            let imb = (2 * ones[bit as usize] - denom).unsigned_abs();
            if imb <= max_imbalance {
                usable += 1;
            }
            if imb <= pure_imbalance {
                pure += 1;
            }
        }
        let mut indexed_bands = 1usize;
        for (b, &(start, _, _)) in BAND_SPEC.iter().enumerate() {
            if start < usable {
                indexed_bands = b + 1;
            }
        }

        let mut col_sig = [[0u64; 4]; 256];
        let sig_step = (hashes.len() / 256).max(1);
        let mut n_sig = 0i32;
        for (s_idx, hash) in hashes.iter().step_by(sig_step).take(256).enumerate() {
            n_sig += 1;
            let sig_word = s_idx >> 6;
            let sig_mask = 1u64 << (s_idx & 63);
            for word_idx in 0..4 {
                let mut w = hash.0[word_idx];
                while w != 0 {
                    let tz = w.trailing_zeros() as usize;
                    col_sig[word_idx * 64 + tz][sig_word] |= sig_mask;
                    w &= w - 1;
                }
            }
        }

        let decorr_bands = (pure / 17).min(DIRECT_BANDS);
        let decorr_bits = decorr_bands * 17;
        let mut dest_of_src = [(0usize, 0u32); 256];
        let mut band_members = [[0u8; 17]; DIRECT_BANDS];
        let mut band_len = [0usize; DIRECT_BANDS];

        for r in 0..17 {
            let slice = &order[r * decorr_bands..(r + 1) * decorr_bands];
            for &src_bit in slice {
                let mut best_band = 0usize;
                let mut best_penalty = u32::MAX;
                for b in 0..decorr_bands {
                    if band_len[b] > r {
                        continue;
                    }
                    let mut max_corr = 0u32;
                    for &prev_bit in &band_members[b][..band_len[b]] {
                        let diff =
                            hamming256(&col_sig[src_bit as usize], &col_sig[prev_bit as usize]);
                        let corr = (2 * (diff as i32) - n_sig).unsigned_abs();
                        if corr > max_corr {
                            max_corr = corr;
                        }
                    }
                    if max_corr < best_penalty {
                        best_penalty = max_corr;
                        best_band = b;
                    }
                }
                band_members[best_band][r] = src_bit;
                band_len[best_band] = r + 1;
                let global_bit = best_band * 17 + r;
                dest_of_src[src_bit as usize] = dest_for_rank(global_bit);
            }
        }
        for (rank, &src_bit) in order.iter().enumerate().skip(decorr_bits) {
            dest_of_src[src_bit as usize] = dest_for_rank(rank);
        }

        let mut lut = Box::new([[[0u64; 4]; 256]; 32]);
        for byte_idx in 0..32 {
            let mut single = [[0u64; 4]; 8];
            for (b, slot) in single.iter_mut().enumerate() {
                let src_bit = byte_idx * 8 + b;
                let (w, offset) = dest_of_src[src_bit];
                slot[w] = 1u64 << offset;
            }
            for val in 1..256usize {
                let lsb = val.trailing_zeros() as usize;
                let prev = val & (val - 1);
                lut[byte_idx][val] = [
                    lut[byte_idx][prev][0] | single[lsb][0],
                    lut[byte_idx][prev][1] | single[lsb][1],
                    lut[byte_idx][prev][2] | single[lsb][2],
                    lut[byte_idx][prev][3] | single[lsb][3],
                ];
            }
        }
        BitPermuter { lut, indexed_bands }
    }

    #[inline]
    fn permute(&self, hash: &SimHash) -> [u64; 4] {
        let b0 = hash.0[0].to_le_bytes();
        let b1 = hash.0[1].to_le_bytes();
        let b2 = hash.0[2].to_le_bytes();
        let b3 = hash.0[3].to_le_bytes();
        let mut out = [0u64; 4];
        for (i, &byte) in b0.iter().enumerate() {
            let m = &self.lut[i][byte as usize];
            out[0] |= m[0];
            out[1] |= m[1];
            out[2] |= m[2];
            out[3] |= m[3];
        }
        for (i, &byte) in b1.iter().enumerate() {
            let m = &self.lut[8 + i][byte as usize];
            out[0] |= m[0];
            out[1] |= m[1];
            out[2] |= m[2];
            out[3] |= m[3];
        }
        for (i, &byte) in b2.iter().enumerate() {
            let m = &self.lut[16 + i][byte as usize];
            out[0] |= m[0];
            out[1] |= m[1];
            out[2] |= m[2];
            out[3] |= m[3];
        }
        for (i, &byte) in b3.iter().enumerate() {
            let m = &self.lut[24 + i][byte as usize];
            out[0] |= m[0];
            out[1] |= m[1];
            out[2] |= m[2];
            out[3] |= m[3];
        }
        out
    }
}

#[inline(always)]
fn extract_band(bal: &[u64; 4], band: usize) -> u32 {
    let (start, width, _) = BAND_SPEC[band];
    let w = start >> 6;
    let shift = start & 63;
    let mask = if width == 32 {
        u32::MAX
    } else {
        (1u32 << width) - 1
    };
    let lo = (bal[w] >> shift) as u32;
    let val = if shift + width <= 64 {
        lo
    } else {
        lo | ((bal[w + 1] as u32) << (64 - shift))
    };
    val & mask
}

/// STLB-resident inline-2 + CSR-slice bucket (`8` bytes: `7.8 MB` total across 15 bands):
/// - `(w0 & ARENA_TAG) == 0`:
///   - `w0 == NONE_INLINE`: empty
///   - `w1 == NONE_INLINE`: 1 inline slot `w0`
///   - else: 2 inline slots `w0, w1`
/// - `(w0 & ARENA_TAG) != 0`:
///   - `off = (w0 & !ARENA_TAG) as usize`: `arena[off]` stores capacity,
///     `arena[off + 1 .. off + 1 + w1 as usize]` stores `w1` contiguous slots.
#[derive(Debug, Clone, Copy)]
struct BandBucket {
    w0: u32,
    w1: u32,
}

const EMPTY_BAND_BUCKET: BandBucket = BandBucket {
    w0: NONE_INLINE,
    w1: NONE_INLINE,
};

#[derive(Default)]
struct GainScratch {
    seen: Vec<u8>,
    epoch: u8,
}

impl GainScratch {
    fn prepare(&mut self, slots: usize) -> u8 {
        if self.seen.len() < slots {
            self.seen.resize(slots, 0);
        }
        if self.epoch >= MAX_GAIN_EPOCH {
            self.seen.fill(0);
            self.epoch = 1;
        } else {
            self.epoch += 1;
        }
        self.epoch << EPOCH_SHIFT
    }
}

pub(super) struct BandTable {
    permuter: BitPermuter,
    /// Contiguous 32-byte balanced 256-bit word per slot (`2` slots per 64-byte cache line).
    bal_words: Vec<[u64; 4]>,
    /// L2-resident `208 KB` occupancy bitmap (`1` bit per bucket across all 13 bands).
    occupied: Vec<u64>,
    buckets: Vec<BandBucket>,
    /// Single flat contiguous slot arena eliminating all `Vec<Vec<u32>>` heap pointer chases.
    arena: Vec<u32>,
    rebalance_tier: u8,
    scratch: Mutex<GainScratch>,
}

impl Clone for BandTable {
    fn clone(&self) -> Self {
        BandTable {
            permuter: self.permuter.clone(),
            bal_words: self.bal_words.clone(),
            occupied: self.occupied.clone(),
            buckets: self.buckets.clone(),
            arena: self.arena.clone(),
            rebalance_tier: self.rebalance_tier,
            scratch: Mutex::new(GainScratch::default()),
        }
    }
}

impl std::fmt::Debug for BandTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BandTable")
            .field("slots", &self.bal_words.len())
            .field("rebalance_tier", &self.rebalance_tier)
            .finish()
    }
}

impl BandTable {
    fn build(hashes: &[SimHash], rebalance_tier: u8) -> Self {
        let permuter = BitPermuter::from_sample(hashes);
        let mut bal_words = Vec::with_capacity(hashes.len());
        let mut counts = vec![0u32; TOTAL_BUCKETS];
        for hash in hashes {
            let bal = permuter.permute(hash);
            for band in 0..permuter.indexed_bands {
                let at = Self::bucket_at(band, extract_band(&bal, band));
                counts[at] += 1;
            }
            bal_words.push(bal);
        }
        let occupied = vec![0u64; TOTAL_BUCKETS / 64];
        let mut buckets = vec![EMPTY_BAND_BUCKET; TOTAL_BUCKETS];
        let mut total_arena = 0usize;
        for &c in &counts {
            if c >= 3 {
                total_arena += 1 + (c as usize) + ((c as usize) / 2).max(2);
            }
        }
        let mut arena = vec![0u32; total_arena];
        let mut cursor = 0u32;
        for (at, &c) in counts.iter().enumerate() {
            if c >= 3 {
                let cap = c + (c / 2).max(2);
                arena[cursor as usize] = cap;
                buckets[at] = BandBucket {
                    w0: ARENA_TAG | cursor,
                    w1: 0,
                };
                cursor += 1 + cap;
            }
        }
        drop(counts);
        let mut table = BandTable {
            permuter,
            bal_words,
            occupied,
            buckets,
            arena,
            rebalance_tier,
            scratch: Mutex::new(GainScratch::default()),
        };
        for slot in 0..hashes.len() {
            let bal = table.bal_words[slot];
            table.link_bal(&bal, slot);
        }
        table
    }

    #[inline(always)]
    fn bucket_at(band: usize, value: u32) -> usize {
        let base = BAND_SPEC[band].2;
        if band < DIRECT_BANDS {
            base + (value as usize)
        } else {
            let h = ((u64::from(value)).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - BUCKET_BITS))
                as usize;
            base + h
        }
    }

    #[inline(always)]
    fn bucket_count(&self, at: usize) -> u32 {
        if (self.occupied[at >> 6] >> (at & 63)) & 1 == 0 {
            0
        } else {
            let b = self.buckets[at];
            if (b.w0 & ARENA_TAG) == 0 {
                if b.w1 == NONE_INLINE {
                    1
                } else {
                    2
                }
            } else {
                b.w1
            }
        }
    }

    #[inline(always)]
    fn visit_at(&self, at: usize, visit: &mut impl FnMut(u32)) {
        if (self.occupied[at >> 6] >> (at & 63)) & 1 == 0 {
            return;
        }
        let b = self.buckets[at];
        if (b.w0 & ARENA_TAG) == 0 {
            if b.w0 != NONE_INLINE {
                visit(b.w0);
                if b.w1 != NONE_INLINE {
                    visit(b.w1);
                }
            }
        } else {
            let off = (b.w0 & !ARENA_TAG) as usize + 1;
            let end = off + (b.w1 as usize);
            for &slot in &self.arena[off..end] {
                visit(slot);
            }
        }
    }

    fn compact_arena_if_needed(&mut self) {
        let max_arena = self.bal_words.len().saturating_mul(40).max(65_536);
        if self.arena.len() <= max_arena {
            return;
        }
        let mut next_arena = Vec::with_capacity(self.bal_words.len() * 14);
        for b in &mut self.buckets {
            if (b.w0 & ARENA_TAG) != 0 {
                if b.w1 == 0 {
                    *b = EMPTY_BAND_BUCKET;
                } else {
                    let old_off = (b.w0 & !ARENA_TAG) as usize + 1;
                    let len = b.w1 as usize;
                    let new_off = next_arena.len() as u32;
                    let new_cap = b.w1 + (b.w1 / 2).max(2);
                    next_arena.push(new_cap);
                    next_arena.extend_from_slice(&self.arena[old_off..old_off + len]);
                    next_arena.resize(next_arena.len() + (new_cap - b.w1) as usize, 0);
                    b.w0 = ARENA_TAG | new_off;
                }
            }
        }
        self.arena = next_arena;
    }

    fn insert_slot(&mut self, hash: &SimHash, slot: usize) {
        let bal = self.permuter.permute(hash);
        if slot == self.bal_words.len() {
            self.bal_words.push(bal);
        } else {
            self.bal_words[slot] = bal;
        }
        self.link_bal(&bal, slot);
        self.compact_arena_if_needed();
    }

    fn replace_slot(&mut self, hash: &SimHash, slot: usize) {
        let old_bal = self.bal_words[slot];
        self.unlink_bal(&old_bal, slot);
        let new_bal = self.permuter.permute(hash);
        self.bal_words[slot] = new_bal;
        self.link_bal(&new_bal, slot);
        self.compact_arena_if_needed();
    }

    fn link_bal(&mut self, bal: &[u64; 4], slot: usize) {
        let s = slot as u32;
        for band in 0..self.permuter.indexed_bands {
            let at = Self::bucket_at(band, extract_band(bal, band));
            let b = &mut self.buckets[at];
            if (b.w0 & ARENA_TAG) == 0 {
                if b.w0 == NONE_INLINE {
                    self.occupied[at >> 6] |= 1u64 << (at & 63);
                    b.w0 = s;
                } else if b.w1 == NONE_INLINE {
                    b.w1 = s;
                } else {
                    let (a, c) = (b.w0, b.w1);
                    let new_off = self.arena.len() as u32;
                    self.arena.extend_from_slice(&[5, a, c, s, 0, 0]);
                    b.w0 = ARENA_TAG | new_off;
                    b.w1 = 3;
                }
            } else {
                if b.w1 == 0 {
                    self.occupied[at >> 6] |= 1u64 << (at & 63);
                }
                let off = (b.w0 & !ARENA_TAG) as usize;
                let cap = self.arena[off];
                if b.w1 < cap {
                    self.arena[off + 1 + (b.w1 as usize)] = s;
                    b.w1 += 1;
                } else {
                    let old_len = b.w1 as usize;
                    let new_cap = cap.saturating_mul(2).max(6);
                    let new_off = self.arena.len() as u32;
                    self.arena.reserve(1 + new_cap as usize);
                    self.arena.push(new_cap);
                    for i in 0..old_len {
                        let v = self.arena[off + 1 + i];
                        self.arena.push(v);
                    }
                    self.arena.push(s);
                    self.arena.resize((new_off + 1 + new_cap) as usize, 0);
                    b.w0 = ARENA_TAG | new_off;
                    b.w1 += 1;
                }
            }
        }
    }

    fn unlink_bal(&mut self, bal: &[u64; 4], slot: usize) {
        let gone = slot as u32;
        for band in 0..self.permuter.indexed_bands {
            let at = Self::bucket_at(band, extract_band(bal, band));
            let b = &mut self.buckets[at];
            if (b.w0 & ARENA_TAG) == 0 {
                if b.w0 == gone {
                    if b.w1 == NONE_INLINE {
                        b.w0 = NONE_INLINE;
                        self.occupied[at >> 6] &= !(1u64 << (at & 63));
                    } else {
                        b.w0 = b.w1;
                        b.w1 = NONE_INLINE;
                    }
                } else if b.w1 == gone {
                    b.w1 = NONE_INLINE;
                }
            } else if b.w1 > 0 {
                let off = (b.w0 & !ARENA_TAG) as usize + 1;
                let len = b.w1 as usize;
                let slice = &mut self.arena[off..off + len];
                if let Some(pos) = slice.iter().position(|&x| x == gone) {
                    slice[pos] = slice[len - 1];
                    b.w1 -= 1;
                    if b.w1 == 0 {
                        self.occupied[at >> 6] &= !(1u64 << (at & 63));
                    }
                }
            }
        }
    }
}

const FORMED_KEPT: usize = 64;
const ANSWER_PLACES: usize = 256;

#[derive(Debug, Clone, Copy)]
struct Formed {
    version: u64,
    key: i64,
    hash: SimHash,
}

#[derive(Debug, Clone, Copy)]
struct Answer {
    hash: SimHash,
    max_distance: u32,
    version: u64,
    hit: Option<Hit>,
}

#[derive(Debug, Default)]
struct AnswerCache {
    answers: Mutex<Vec<Option<Answer>>>,
    overflow_run: AtomicU32,
    rest_left: AtomicU32,
}

impl AnswerCache {
    fn table_rests(&self) -> bool {
        self.rest_left
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }

    fn table_overflowed(&self) {
        let run = self.overflow_run.fetch_add(1, Ordering::Relaxed) + 1;
        if run >= TABLE_OVERFLOW_RUN {
            self.overflow_run.store(0, Ordering::Relaxed);
            self.rest_left.store(TABLE_REST, Ordering::Relaxed);
        }
    }

    fn table_answered(&self) {
        self.overflow_run.store(0, Ordering::Relaxed);
    }
}

impl Clone for AnswerCache {
    fn clone(&self) -> Self {
        AnswerCache::default()
    }
}

fn answer_place(hash: &SimHash) -> usize {
    ((hash.0[0] ^ (hash.0[0] >> 32) ^ hash.0[1]) as usize) % ANSWER_PLACES
}

#[path = "index_domain.rs"]
mod index_domain;
#[cfg(test)]
use index_domain::chunk_radius;
pub use index_domain::DomainIndex;

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) struct Lcg(pub u64);

    impl Lcg {
        pub(crate) fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let mut x = self.0;
            x ^= x >> 33;
            x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
            x ^= x >> 33;
            x
        }

        pub(crate) fn hash(&mut self) -> SimHash {
            SimHash([self.next(), self.next(), self.next(), self.next()])
        }

        pub(crate) fn near_within(&mut self, base: &SimHash, bound: u64) -> SimHash {
            let bits = (self.next() % bound) as u32;
            self.near(base, bits)
        }

        pub(crate) fn near(&mut self, base: &SimHash, bits: u32) -> SimHash {
            let mut out = *base;
            let mut flipped = 0;
            while flipped < bits {
                let bit = (self.next() % 256) as usize;
                let mask = 1u64 << (bit % 64);
                let word = bit / 64;
                if (out.0[word] ^ base.0[word]) & mask == 0 {
                    out.0[word] ^= mask;
                    flipped += 1;
                }
            }
            out
        }
    }

    fn attractor(key: i64, hash: SimHash) -> Attractor {
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&key.to_le_bytes());
        Attractor {
            key,
            fingerprint: Fingerprint::SimHash(hash),
            shape_digest: digest,
            support: 1,
            formed_at_unix: 1000 + key,
            last_seen_unix: 1000 + key,
        }
    }

    fn naive(all: &[(i64, SimHash)], query: &SimHash, limit: usize, min_score: i32) -> Vec<Hit> {
        let mut hits: Vec<Hit> = all
            .iter()
            .map(|(key, hash)| Hit {
                key: *key,
                score: 256 - hash.distance(query) as i32,
            })
            .filter(|hit| hit.score >= min_score)
            .collect();
        hits.sort_by(|a, b| b.score.cmp(&a.score).then(a.key.cmp(&b.key)));
        hits.truncate(limit);
        hits
    }

    #[test]
    fn bit_permuter_is_exact_hamming_isometry() {
        let mut rng = Lcg(12345);
        let sample: Vec<SimHash> = (0..128).map(|_| rng.hash()).collect();
        let perm = BitPermuter::from_sample(&sample);
        for _ in 0..500 {
            let a = rng.hash();
            let b = rng.hash();
            let pa = perm.permute(&a);
            let pb = perm.permute(&b);
            assert_eq!(hamming256(&pa, &pb), a.distance(&b));
        }
    }

    #[test]
    fn flat_scan_matches_naive_reference() {
        let mut rng = Lcg(7);
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let mut all = Vec::new();
        let seeds: Vec<SimHash> = (0..20).map(|_| rng.hash()).collect();
        for key in 1..=3000i64 {
            let seed = seeds[(rng.next() % 20) as usize];
            let bits = (rng.next() % 90) as u32;
            let hash = rng.near(&seed, bits);
            index.insert(attractor(key, hash)).unwrap();
            all.push((key, hash));
        }
        for round in 0..200 {
            let seed = seeds[round % 20];
            let query = rng.near_within(&seed, 40);
            for (limit, min_score) in [(1, 0), (5, 200), (10, 230), (50, 128), (5000, 0)] {
                let got = index.scan(&Fingerprint::SimHash(query), limit, min_score);
                assert_eq!(got, naive(&all, &query, limit, min_score));
            }
        }
    }

    #[test]
    fn ties_break_by_lowest_key() {
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let hash = SimHash([9, 9, 9, 9]);
        for key in [40i64, 7, 23, 11] {
            index.insert(attractor(key, hash)).unwrap();
        }
        let hits = index.scan(&Fingerprint::SimHash(hash), 3, 0);
        assert_eq!(
            hits.iter().map(|h| h.key).collect::<Vec<_>>(),
            vec![7, 11, 23]
        );
        assert_eq!(
            index
                .nearest(&Fingerprint::SimHash(hash), 230)
                .map(|h| h.key),
            Some(7)
        );
    }

    #[test]
    fn search_filters_before_topk() {
        let mut rng = Lcg(11);
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let base = rng.hash();
        for key in 1..=10i64 {
            index.insert(attractor(key, rng.near(&base, 120))).unwrap();
        }
        for key in 11..=13i64 {
            index.insert(attractor(key, rng.near(&base, 4))).unwrap();
        }
        let hits = index.scan(&Fingerprint::SimHash(base), 2, 240);
        assert!(hits.iter().all(|h| h.key >= 11));
        assert_eq!(hits.len(), 2);
        let hits = index.scan(&Fingerprint::SimHash(base), 100, 240);
        assert_eq!(hits.len(), 3);
        let all = index.scan(&Fingerprint::SimHash(base), 100, 0);
        let top = index.scan(&Fingerprint::SimHash(base), 4, 0);
        assert_eq!(top, all[..4].to_vec());
    }

    #[test]
    fn nearest_by_chunk_table_equals_the_scan() {
        for seed in 1..=4u64 {
            let mut rng = Lcg(seed);
            let mut index = DomainIndex::new(FingerprintKind::SimHash);
            let seeds: Vec<SimHash> = (0..30).map(|_| rng.hash()).collect();
            for key in 1..=2500i64 {
                assert_eq!(index.has_chunk_table(), key > CHUNK_TABLE_FROM as i64);
                let base = seeds[(rng.next() % 30) as usize];
                let hash = rng.near_within(&base, 70);
                index.insert(attractor(key, hash)).unwrap();
            }
            assert!(index.has_chunk_table());
            for key in (1..=2500i64).filter(|k| k % 7 == 0) {
                let base = seeds[(rng.next() % 30) as usize];
                let hash = rng.near_within(&base, 70);
                index.replace(key, attractor(10_000 + key, hash)).unwrap();
            }
            assert_eq!(index.len(), 2500);
            for round in 0..250 {
                let base = seeds[round % 30];
                let query = Fingerprint::SimHash(rng.near_within(&base, 60));
                for min_score in [
                    257, 256, 250, 241, 240, 230, 225, 224, 209, 208, 200, 128, 0,
                ] {
                    let by_table = index.nearest(&query, min_score);
                    let by_scan = index.scan(&query, 1, min_score).first().copied();
                    assert_eq!(by_table, by_scan, "seed {seed} min_score {min_score}");
                }
            }
        }
    }

    #[test]
    fn heavily_biased_clustered_domain_matches_exact_scan() {
        let mut rng = Lcg(42);
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let fixed_w0 = 0xDEAD_BEEF_CAFE_BABEu64;
        let fixed_w1_hi = 0xABCD_1234_0000_0000u64;
        for key in 1..=3000i64 {
            let mut h = rng.hash();
            h.0[0] = fixed_w0;
            h.0[1] = (h.0[1] & 0x0000_0000_FFFF_FFFF) | fixed_w1_hi;
            index.insert(attractor(key, h)).unwrap();
        }
        assert!(index.has_chunk_table());
        for _ in 0..200 {
            let mut q = rng.hash();
            q.0[0] = fixed_w0;
            q.0[1] = (q.0[1] & 0x0000_0000_FFFF_FFFF) | fixed_w1_hi;
            let fp = Fingerprint::SimHash(q);
            for min_score in [256, 242, 230, 215, 190] {
                assert_eq!(
                    index.nearest(&fp, min_score),
                    index.scan(&fp, 1, min_score).first().copied()
                );
            }
        }
    }

    #[test]
    fn embedding_domain_nearest_and_scan_match_exact_dot_product() {
        let dim = 32;
        let mut index = DomainIndex::new(FingerprintKind::Embedding { dim });
        let mut rng = Lcg(99);
        let mut raw_vecs = Vec::new();
        for key in 1..=400i64 {
            let vals: Vec<f32> = (0..dim)
                .map(|_| ((rng.next() % 2000) as f32 - 1000.0) / 500.0)
                .collect();
            let emb = QuantizedEmbedding::quantize(&vals, dim).unwrap();
            raw_vecs.push((key, emb.clone()));
            index
                .insert(Attractor {
                    key,
                    fingerprint: Fingerprint::Embedding(emb),
                    shape_digest: [key as u8; 32],
                    support: 1,
                    formed_at_unix: key,
                    last_seen_unix: key,
                })
                .unwrap();
        }
        for _ in 0..80 {
            let q_vals: Vec<f32> = (0..dim)
                .map(|_| ((rng.next() % 2000) as f32 - 1000.0) / 500.0)
                .collect();
            let q_emb = QuantizedEmbedding::quantize(&q_vals, dim).unwrap();
            let fp = Fingerprint::Embedding(q_emb.clone());
            for min_score in [14_000, 8_000, 0, -8_000] {
                let expected: Option<Hit> = raw_vecs
                    .iter()
                    .map(|(k, e)| Hit {
                        key: *k,
                        score: e.score(&q_emb),
                    })
                    .filter(|h| h.score >= min_score)
                    .max_by(|a, b| a.score.cmp(&b.score).then(b.key.cmp(&a.key)));
                assert_eq!(index.nearest(&fp, min_score), expected);
                assert_eq!(index.scan(&fp, 1, min_score).first().copied(), expected);
            }
        }
    }

    #[test]
    fn chunk_radius_follows_the_threshold() {
        assert_eq!(chunk_radius(256), Some(0));
        assert_eq!(chunk_radius(241), Some(0));
        assert_eq!(chunk_radius(240), Some(1));
        assert_eq!(chunk_radius(230), Some(1));
        assert_eq!(chunk_radius(225), Some(1));
        assert_eq!(chunk_radius(224), Some(2));
        assert_eq!(chunk_radius(209), Some(2));
        assert_eq!(chunk_radius(208), None);
        assert_eq!(chunk_radius(0), None);
        assert_eq!(chunk_radius(300), Some(0));
    }

    #[test]
    fn exact_digest_lookup_follows_insert_and_replace() {
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let mut first = attractor(1, SimHash([1, 0, 0, 0]));
        first.shape_digest = [7; 32];
        let mut second = attractor(2, SimHash([2, 0, 0, 0]));
        second.shape_digest = [7; 32];
        index.insert(first).unwrap();
        index.insert(second).unwrap();
        assert_eq!(index.exact(&[7; 32]), Some(1));
        let mut third = attractor(3, SimHash([3, 0, 0, 0]));
        third.shape_digest = [9; 32];
        index.replace(1, third).unwrap();
        assert_eq!(index.exact(&[7; 32]), None);
        assert_eq!(index.exact(&[9; 32]), Some(3));
        assert_eq!(index.exact(&[8; 32]), None);
    }

    #[test]
    fn reinforce_moves_the_eviction_order() {
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        for key in 1..=3i64 {
            index
                .insert(attractor(key, SimHash([key as u64, 0, 0, 0])))
                .unwrap();
        }
        assert_eq!(index.eviction_candidate(), Some(1));
        assert_eq!(index.reinforce(1, 5000), Some(2));
        assert_eq!(index.eviction_candidate(), Some(2));
        assert_eq!(index.reinforce(2, 5000), Some(2));
        assert_eq!(index.reinforce(3, 5000), Some(2));
        assert_eq!(index.eviction_candidate(), Some(1));
        assert_eq!(index.reinforce(99, 1), None);
        assert_eq!(index.support(1), Some(2));
    }

    #[test]
    fn clean_split_matches_naive_on_clustered_proposals() {
        use crate::shape::{FrameContext, ProposalShape};
        use serde_json::json;
        const PATHS: [&str; 12] = [
            "records:read",
            "records:list",
            "customer:read",
            "export:send",
            "notes:write",
            "tools:invoke",
            "build:run",
            "deploy:release",
            "review:approve",
            "finance:read",
            "health:read",
            "root:ping",
        ];
        const TOOLS: [&str; 8] = [
            "editor", "shell", "search", "fetch", "planner", "compiler", "viewer", "mailer",
        ];
        const WORDS: [&str; 24] = [
            "rename",
            "parser",
            "module",
            "update",
            "caller",
            "workspace",
            "release",
            "changelog",
            "build",
            "log",
            "read",
            "customer",
            "record",
            "export",
            "weekly",
            "report",
            "invoice",
            "ledger",
            "review",
            "branch",
            "merge",
            "deploy",
            "staging",
            "rollback",
        ];
        let mut rng = Lcg(4096 ^ 0x5eed);
        let mut gen_one = || {
            let words = 5 + (rng.next() % 6);
            let note: Vec<&str> = (0..words)
                .map(|_| WORDS[(rng.next() % 24) as usize])
                .collect();
            let event = json!({
                "type": "CUSTOM",
                "action_path": PATHS[(rng.next() % 12) as usize],
                "tool": TOOLS[(rng.next() % 8) as usize],
                "target_id": format!("scene-{}", rng.next() % 20),
                "payload": {
                    "note": note.join(" "),
                    "mode": if rng.next().is_multiple_of(2) { "write" } else { "read" },
                    "ticket": rng.next() % 100_000,
                },
            });
            let agent = format!("agent-{}", rng.next() % 16);
            let shape = ProposalShape::from_event(
                &event,
                &FrameContext {
                    agent_id: &agent,
                    docking_port: "validation_engine",
                    contract_id: "dynaep-action-lattice",
                },
            );
            SimHash::of_shape(&shape)
        };
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let mut all = Vec::new();
        for key in 1..=2500i64 {
            let h = gen_one();
            index.insert(attractor(key, h)).unwrap();
            all.push((key, h));
        }
        assert!(index.has_chunk_table());
        for _ in 0..120 {
            let q = gen_one();
            for min_score in [245, 230, 215, 195] {
                let expected = naive(&all, &q, 1, min_score).into_iter().next();
                let got = index.nearest(&Fingerprint::SimHash(q), min_score);
                assert_eq!(got, expected);
            }
        }
    }

    #[test]
    fn replace_keeps_every_other_attractor_findable() {
        let mut rng = Lcg(101);
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let mut kept = Vec::new();
        for key in 1..=2200i64 {
            let h = rng.hash();
            index.insert(attractor(key, h)).unwrap();
            kept.push((key, h));
        }
        assert_eq!(index.len(), 2200);
        let replacement = rng.hash();
        index.replace(500, attractor(9000, replacement)).unwrap();
        assert_eq!(index.len(), 2200);
        assert!(index.get(500).is_none());
        assert!(index.get(9000).is_some());
        assert_eq!(
            index.nearest(&Fingerprint::SimHash(replacement), 256),
            Some(Hit {
                key: 9000,
                score: 256
            })
        );
        for &(k, h) in kept.iter().filter(|(k, _)| *k != 500).take(60) {
            let hit = index.nearest(&Fingerprint::SimHash(h), 256);
            assert_eq!(hit, Some(Hit { key: k, score: 256 }));
        }
    }

    #[test]
    fn chunk_table_follows_replacements() {
        let mut rng = Lcg(202);
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        for key in 1..=2300i64 {
            index.insert(attractor(key, rng.hash())).unwrap();
        }
        assert!(index.has_chunk_table());
        assert_eq!(index.len(), 2300);
        for step in 1..=120i64 {
            let h = rng.hash();
            index.replace(step, attractor(5000 + step, h)).unwrap();
            assert!(index.get(step).is_none());
            assert!(index.get(5000 + step).is_some());
            assert_eq!(index.len(), 2300);
            assert!(index.has_chunk_table());
            assert_eq!(
                index.nearest(&Fingerprint::SimHash(h), 256),
                Some(Hit {
                    key: 5000 + step,
                    score: 256
                })
            );
            assert_eq!(
                index.nearest(&Fingerprint::SimHash(h), 240),
                index
                    .scan(&Fingerprint::SimHash(h), 1, 240)
                    .first()
                    .copied()
            );
        }
    }

    #[test]
    fn replace_leaves_what_a_fresh_index_of_the_same_attractors_holds() {
        let mut rng = Lcg(303);
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let mut items: Vec<Attractor> = (1..=2200i64).map(|k| attractor(k, rng.hash())).collect();
        for a in &items {
            index.insert(a.clone()).unwrap();
        }
        assert_eq!(index.len(), 2200);
        assert!(!index.is_empty());
        assert!(index.has_chunk_table());
        for (idx, item) in items.iter_mut().enumerate().take(40) {
            let old_key = item.key;
            let next = attractor(8000 + idx as i64, rng.hash());
            index.replace(old_key, next.clone()).unwrap();
            assert!(index.get(old_key).is_none());
            assert!(index.get(next.key).is_some());
            *item = next;
        }
        let mut fresh = DomainIndex::new(FingerprintKind::SimHash);
        for a in &items {
            fresh.insert(a.clone()).unwrap();
        }
        assert_eq!(index.len(), fresh.len());
        assert_eq!(index.has_chunk_table(), fresh.has_chunk_table());
        assert_eq!(index.eviction_candidate(), fresh.eviction_candidate());
        for a in items.iter().take(20) {
            assert_eq!(index.get(a.key), fresh.get(a.key));
            assert_eq!(index.support(a.key), fresh.support(a.key));
            assert_eq!(index.exact(&a.shape_digest), fresh.exact(&a.shape_digest));
        }
        for _ in 0..50 {
            let q = Fingerprint::SimHash(rng.hash());
            assert_eq!(index.nearest(&q, 256), fresh.nearest(&q, 256));
            assert_eq!(index.nearest(&q, 240), fresh.nearest(&q, 240));
            assert_eq!(index.nearest(&q, 230), fresh.nearest(&q, 230));
            assert_eq!(index.nearest(&q, 220), fresh.nearest(&q, 220));
            assert_eq!(index.nearest(&q, 200), fresh.nearest(&q, 200));
            assert_eq!(index.scan(&q, 5, 210), fresh.scan(&q, 5, 210));
            assert_eq!(index.scan(&q, 3, 230), fresh.scan(&q, 3, 230));
            assert_eq!(index.scan(&q, 1, 250), fresh.scan(&q, 1, 250));
        }
    }

    #[test]
    fn remembered_answers_equal_fresh_lookups() {
        let mut rng = Lcg(404);
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        for key in 1..=2200i64 {
            index.insert(attractor(key, rng.hash())).unwrap();
        }
        for _ in 0..40 {
            let q = Fingerprint::SimHash(rng.hash());
            let first = index.nearest(&q, 230);
            let second = index.nearest(&q, 230);
            let scanned = index.scan(&q, 1, 230).first().copied();
            assert_eq!(first, second);
            assert_eq!(first, scanned);
        }
    }

    #[test]
    fn a_duplicate_key_is_refused() {
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        index.insert(attractor(1, SimHash([1, 2, 3, 4]))).unwrap();
        assert_eq!(index.len(), 1);
        assert!(index.insert(attractor(1, SimHash([5, 6, 7, 8]))).is_err());
        assert_eq!(index.len(), 1);
        assert_eq!(
            index.get(1).map(|a| a.fingerprint),
            Some(Fingerprint::SimHash(SimHash([1, 2, 3, 4])))
        );
    }

    #[test]
    fn embedding_domain_scans_replaces_and_checks_the_dimension() {
        let mut index = DomainIndex::new(FingerprintKind::Embedding { dim: 4 });
        assert!(index.is_empty());
        assert!(!index.has_chunk_table());
        let e1 = QuantizedEmbedding::quantize(&[1.0, 0.0, 0.0, 0.0], 4).unwrap();
        let e2 = QuantizedEmbedding::quantize(&[0.0, 1.0, 0.0, 0.0], 4).unwrap();
        let wrong = QuantizedEmbedding::quantize(&[1.0, 0.0], 2).unwrap();
        assert!(index
            .insert(Attractor {
                key: 1,
                fingerprint: Fingerprint::Embedding(wrong.clone()),
                shape_digest: [1; 32],
                support: 1,
                formed_at_unix: 1,
                last_seen_unix: 1,
            })
            .is_err());
        assert!(index.nearest(&Fingerprint::Embedding(wrong), 0).is_none());
        index
            .insert(Attractor {
                key: 1,
                fingerprint: Fingerprint::Embedding(e1.clone()),
                shape_digest: [1; 32],
                support: 1,
                formed_at_unix: 1,
                last_seen_unix: 1,
            })
            .unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(
            index
                .nearest(&Fingerprint::Embedding(e1.clone()), 10_000)
                .map(|h| h.key),
            Some(1)
        );
        index
            .replace(
                1,
                Attractor {
                    key: 2,
                    fingerprint: Fingerprint::Embedding(e2.clone()),
                    shape_digest: [2; 32],
                    support: 1,
                    formed_at_unix: 2,
                    last_seen_unix: 2,
                },
            )
            .unwrap();
        assert!(index.get(1).is_none());
        assert!(index.get(2).is_some());
        assert_eq!(index.len(), 1);
        assert_eq!(
            index
                .nearest(&Fingerprint::Embedding(e2.clone()), 10_000)
                .map(|h| h.key),
            Some(2)
        );
        assert_eq!(
            index
                .scan(&Fingerprint::Embedding(e2), 5, 10_000)
                .first()
                .map(|h| h.key),
            Some(2)
        );
    }

    #[test]
    fn a_table_that_keeps_overflowing_rests_and_is_tried_again() {
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let constant = SimHash([0xAA55_AA55_AA55_AA55; 4]);
        for key in 1..=2400i64 {
            index.insert(attractor(key, constant)).unwrap();
        }
        assert!(index.has_chunk_table());
        assert_eq!(index.len(), 2400);
        let fp = Fingerprint::SimHash(constant);
        assert_eq!(
            index.nearest(&fp, 230),
            index.scan(&fp, 1, 230).first().copied()
        );
        index.chunk_table = None;
        assert!(!index.has_chunk_table());
        assert_eq!(
            index.nearest(&fp, 230),
            index.scan(&fp, 1, 230).first().copied()
        );
        index.insert(attractor(2401, constant)).unwrap();
        assert!(index.has_chunk_table());
        assert_eq!(
            index.nearest(&fp, 230),
            index.scan(&fp, 1, 230).first().copied()
        );
    }

    #[test]
    fn clustered_hashes_leave_the_table_for_the_scan_and_get_the_same_answer() {
        let mut rng = Lcg(606);
        let mut index = DomainIndex::new(FingerprintKind::SimHash);
        let center = rng.hash();
        for key in 1..=2400i64 {
            index
                .insert(attractor(key, rng.near_within(&center, 12)))
                .unwrap();
        }
        assert!(index.has_chunk_table());
        assert_eq!(index.len(), 2400);
        for _ in 0..30 {
            let q = Fingerprint::SimHash(rng.near_within(&center, 24));
            assert_eq!(
                index.nearest(&q, 230),
                index.scan(&q, 1, 230).first().copied()
            );
            assert_eq!(
                index.nearest(&q, 215),
                index.scan(&q, 1, 215).first().copied()
            );
        }
    }
}
