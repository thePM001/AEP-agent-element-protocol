//! The exact-match memo: stored results of checks that are pure, with optional
//! GAP v1.3 policy-digest and wall-set-digest scoping and 16-shard `RwLock` concurrency.
//!
//! A check is pure when its result depends on nothing but the bytes it reads from the
//! proposal and on active policy/rule tables whose SHA-256 digests are bound into the
//! memo key. A check that reads the clock, a budget, a counter, a file or any other
//! mutable state never enters the memo.
//!
//! Similarity plays no part here: an input that is merely close to an earlier one is a
//! miss.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};

/// Entries a memo holds before the oldest one is dropped.
pub const DEFAULT_MEMO_CAPACITY: usize = 8192;
/// Bytes of rows a memo holds before the oldest entries are dropped.
pub const DEFAULT_MEMO_BYTES: usize = 16 * 1024 * 1024;
/// Number of independent `RwLock` shards in [`ShardedExactMemo`].
pub const MEMO_SHARDS: usize = 16;

const KEY_TAG: &[u8] = b"aep.lattice-memory.memo.v2";
const SCOPED_KEY_TAG: &[u8] = b"aep.lattice-memory.memo.scoped.v3";

/// Active policy and wall-set digest scope bound into [`MemoKey::of_scoped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MemoPolicyScope {
    pub gap_policy_digest: [u8; 32],
    pub wall_set_digest: [u8; 32],
}

impl MemoPolicyScope {
    /// Construct a deterministic scope from a GAP bundle SHA-256 and sorted wall IDs.
    pub fn from_walls(gap_policy_digest: [u8; 32], wall_ids: &[String]) -> Self {
        let mut sorted: Vec<&str> = wall_ids.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        sorted.dedup();
        let mut hasher = Sha256::new();
        hasher.update(b"aep.lattice-memory.wall-set.v1");
        for wall in sorted {
            hasher.update((wall.len() as u64).to_le_bytes());
            hasher.update(wall.as_bytes());
        }
        MemoPolicyScope {
            gap_policy_digest,
            wall_set_digest: hasher.finalize().into(),
        }
    }
}

/// The key of one memo entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MemoKey([u8; 32]);

impl MemoKey {
    /// The key of the rows a family of checks computes for `input` against compiled-in
    /// static rules. The family name is framed by its length, so no two different pairs
    /// give the same key bytes.
    pub fn of(family: &str, input: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(KEY_TAG);
        hasher.update((family.len() as u64).to_le_bytes());
        hasher.update(family.as_bytes());
        hasher.update(input);
        MemoKey(hasher.finalize().into())
    }

    /// Policy-scoped memo key binding `gap_policy_digest` and `wall_set_digest`.
    /// Any change to the active GAP v1.3 instruction set or compiled wall topology
    /// yields a distinct SHA-256 key, preventing stale-policy memo replay across
    /// live policy reloads.
    pub fn of_scoped(
        family: &str,
        gap_policy_digest: &[u8; 32],
        wall_set_digest: &[u8; 32],
        input: &[u8],
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(SCOPED_KEY_TAG);
        hasher.update(gap_policy_digest);
        hasher.update(wall_set_digest);
        hasher.update((family.len() as u64).to_le_bytes());
        hasher.update(family.as_bytes());
        hasher.update(input);
        MemoKey(hasher.finalize().into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn shard_index(&self) -> usize {
        (self.0[0] as usize) % MEMO_SHARDS
    }
}

/// The result of one check as the memo keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WallRow {
    pub id: String,
    pub family: String,
    pub closed: bool,
    pub reason: String,
}

/// The bytes one stored row set counts for.
fn bytes_of(rows: &[WallRow]) -> usize {
    rows.iter()
        .map(|row| 64 + row.id.len() + row.family.len() + row.reason.len())
        .sum()
}

/// A bounded map from memo keys to rows. When it is full the oldest entries leave.
#[derive(Debug)]
pub struct ExactMemo {
    capacity: usize,
    max_bytes: usize,
    bytes: usize,
    rows: HashMap<MemoKey, Arc<[WallRow]>>,
    order: VecDeque<MemoKey>,
}

impl ExactMemo {
    /// A memo of at most `capacity` entries and `max_bytes` bytes of rows. A bound of
    /// zero stores nothing.
    pub fn new(capacity: usize, max_bytes: usize) -> Self {
        ExactMemo {
            capacity,
            max_bytes,
            bytes: 0,
            rows: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Clear all cached entries.
    pub fn clear(&mut self) {
        self.rows.clear();
        self.order.clear();
        self.bytes = 0;
    }

    /// The rows stored under exactly this key.
    pub fn get(&self, key: &MemoKey) -> Option<Arc<[WallRow]>> {
        self.rows.get(key).cloned()
    }

    /// Store the rows of a pure check. The first rows stored under a key remain: a
    /// pure check gives the same rows every time, so a second insert has nothing to add.
    /// Rows that alone exceed the byte bound are not stored. Returns true when the
    /// rows were stored.
    pub fn insert(&mut self, key: MemoKey, rows: Vec<WallRow>) -> bool {
        let size = bytes_of(&rows);
        if self.capacity == 0 || size > self.max_bytes || self.rows.contains_key(&key) {
            return false;
        }
        while self.rows.len() >= self.capacity || self.bytes + size > self.max_bytes {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(gone) = self.rows.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(bytes_of(&gone));
            }
        }
        self.bytes += size;
        self.rows.insert(key, rows.into());
        self.order.push_back(key);
        true
    }
}

/// Contention-free 16-shard `RwLock` wrapper over [`ExactMemo`] with atomic active
/// GAP policy and wall-set digest scope binding.
#[derive(Debug)]
pub struct ShardedExactMemo {
    shards: [RwLock<ExactMemo>; MEMO_SHARDS],
    scope: RwLock<MemoPolicyScope>,
}

impl ShardedExactMemo {
    /// Partition `total_capacity` and `total_max_bytes` across 16 shards.
    pub fn new(total_capacity: usize, total_max_bytes: usize) -> Self {
        Self::with_scope(total_capacity, total_max_bytes, MemoPolicyScope::default())
    }

    /// Create a sharded memo initialized with an explicit policy and wall-set scope.
    pub fn with_scope(
        total_capacity: usize,
        total_max_bytes: usize,
        scope: MemoPolicyScope,
    ) -> Self {
        let per_cap = if total_capacity == 0 {
            0
        } else {
            total_capacity.div_ceil(MEMO_SHARDS)
        };
        let per_bytes = if total_max_bytes == 0 {
            0
        } else {
            total_max_bytes.div_ceil(MEMO_SHARDS)
        };
        let shards = std::array::from_fn(|_| RwLock::new(ExactMemo::new(per_cap, per_bytes)));
        ShardedExactMemo {
            shards,
            scope: RwLock::new(scope),
        }
    }

    pub fn policy_scope(&self) -> MemoPolicyScope {
        match self.scope.read() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    /// Rotate the active GAP policy and wall-set digest scope. When either digest
    /// changes, all shards are cleared so stale scope entries cannot linger in memory.
    pub fn set_policy_scope(&self, next: MemoPolicyScope) {
        let changed = {
            let mut guard = match self.scope.write() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if *guard == next {
                false
            } else {
                *guard = next;
                true
            }
        };
        if changed {
            self.clear();
        }
    }

    /// Compute the scoped [`MemoKey`] under the currently active [`MemoPolicyScope`].
    pub fn scoped_key(&self, family: &str, input: &[u8]) -> MemoKey {
        let scope = self.policy_scope();
        MemoKey::of_scoped(
            family,
            &scope.gap_policy_digest,
            &scope.wall_set_digest,
            input,
        )
    }

    pub fn get(&self, key: &MemoKey) -> Option<Arc<[WallRow]>> {
        let shard = &self.shards[key.shard_index()];
        match shard.read() {
            Ok(guard) => guard.get(key),
            Err(poisoned) => poisoned.into_inner().get(key),
        }
    }

    pub fn get_scoped(&self, family: &str, input: &[u8]) -> Option<Arc<[WallRow]>> {
        let key = self.scoped_key(family, input);
        self.get(&key)
    }

    pub fn insert(&self, key: MemoKey, rows: Vec<WallRow>) -> bool {
        let shard = &self.shards[key.shard_index()];
        match shard.write() {
            Ok(mut guard) => guard.insert(key, rows),
            Err(poisoned) => poisoned.into_inner().insert(key, rows),
        }
    }

    pub fn insert_scoped(&self, family: &str, input: &[u8], rows: Vec<WallRow>) -> bool {
        let key = self.scoped_key(family, input);
        self.insert(key, rows)
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            match shard.write() {
                Ok(mut guard) => guard.clear(),
                Err(poisoned) => poisoned.into_inner().clear(),
            }
        }
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| match s.read() {
                Ok(g) => g.len(),
                Err(p) => p.into_inner().len(),
            })
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| match s.read() {
                Ok(g) => g.bytes(),
                Err(p) => p.into_inner().bytes(),
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, closed: bool) -> WallRow {
        WallRow {
            id: id.to_string(),
            family: String::from("writing"),
            closed,
            reason: if closed {
                String::from("rule closed")
            } else {
                String::new()
            },
        }
    }

    #[test]
    fn exact_match_hits_and_near_match_misses() {
        let mut memo = ExactMemo::new(16, 4096);
        let key = MemoKey::of("writing", b"exact input");
        assert!(memo.insert(key, vec![row("writing:a", false)]));
        assert!(memo.get(&key).is_some());
        assert!(memo.get(&MemoKey::of("writing", b"exact input.")).is_none());
        assert!(memo.get(&MemoKey::of("other", b"exact input")).is_none());
    }

    #[test]
    fn scoped_memo_isolates_policy_and_wall_set_reloads() {
        let scope_v1 = MemoPolicyScope {
            gap_policy_digest: [0x11; 32],
            wall_set_digest: [0x22; 32],
        };
        let scope_v2 = MemoPolicyScope {
            gap_policy_digest: [0x33; 32],
            wall_set_digest: [0x22; 32],
        };
        let memo = ShardedExactMemo::with_scope(64, 65536, scope_v1);
        assert!(memo.insert_scoped("gapdsl", b"payload", vec![row("gap:r1", false)]));
        assert_eq!(
            memo.get_scoped("gapdsl", b"payload").map(|r| r.len()),
            Some(1)
        );

        // Rotating GAP policy digest invalidates old rows and produces a distinct key.
        let k1 = MemoKey::of_scoped("gapdsl", &[0x11; 32], &[0x22; 32], b"payload");
        let k2 = MemoKey::of_scoped("gapdsl", &[0x33; 32], &[0x22; 32], b"payload");
        assert_ne!(k1, k2);

        memo.set_policy_scope(scope_v2);
        assert!(memo.get_scoped("gapdsl", b"payload").is_none());
        assert!(memo.is_empty());
    }

    #[test]
    fn capacity_and_byte_bounds_evict_oldest_entries() {
        let mut memo = ExactMemo::new(2, 512);
        let k1 = MemoKey::of("writing", b"one");
        let k2 = MemoKey::of("writing", b"two");
        let k3 = MemoKey::of("writing", b"three");
        assert!(memo.insert(k1, vec![row("w:1", false)]));
        assert!(memo.insert(k2, vec![row("w:2", true)]));
        assert!(memo.insert(k3, vec![row("w:3", false)]));
        assert!(memo.get(&k1).is_none());
        assert!(memo.get(&k2).is_some());
        assert!(memo.get(&k3).is_some());
        assert!(memo.bytes() <= 512);
    }

    #[test]
    fn a_stored_entry_is_replayed_only_for_byte_identical_input() {
        let mut memo = ExactMemo::new(8, 4096);
        assert!(memo.is_empty());
        let k1 = MemoKey::of("writing", b"alpha beta");
        let k2 = MemoKey::of("writing", b"alpha beta ");
        let k3 = MemoKey::of("writing", b"ALPHA BETA");
        let k4 = MemoKey::of("other", b"alpha beta");
        assert!(memo.insert(k1, vec![row("writing:clean", false)]));
        assert_eq!(memo.len(), 1);
        assert!(!memo.is_empty());
        assert!(memo.get(&k1).is_some());
        assert!(memo.get(&k2).is_none());
        assert!(memo.get(&k3).is_none());
        assert!(memo.get(&k4).is_none());
    }

    #[test]
    fn the_family_name_is_framed_by_its_length() {
        let a = MemoKey::of("ab", b"cd");
        let b = MemoKey::of("abc", b"d");
        let c = MemoKey::of("a", b"bcd");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
        let sa = MemoKey::of_scoped("ab", &[1; 32], &[2; 32], b"cd");
        let sb = MemoKey::of_scoped("abc", &[1; 32], &[2; 32], b"d");
        assert_ne!(sa, sb);
    }

    #[test]
    fn the_first_rows_of_a_key_remain() {
        let mut memo = ExactMemo::new(8, 4096);
        let key = MemoKey::of("writing", b"same");
        assert!(memo.insert(key, vec![row("w:first", false)]));
        let before_bytes = memo.bytes();
        assert!(!memo.insert(key, vec![row("w:second", true)]));
        assert_eq!(memo.len(), 1);
        assert_eq!(memo.bytes(), before_bytes);
        assert_eq!(memo.get(&key).unwrap()[0].id, "w:first");
        assert!(!memo.get(&key).unwrap()[0].closed);
    }

    #[test]
    fn the_oldest_entry_leaves_when_the_memo_is_full() {
        let mut memo = ExactMemo::new(2, 4096);
        let k1 = MemoKey::of("writing", b"first");
        let k2 = MemoKey::of("writing", b"second");
        let k3 = MemoKey::of("writing", b"third");
        assert!(memo.insert(k1, vec![row("w:1", false)]));
        assert_eq!(memo.len(), 1);
        assert!(memo.insert(k2, vec![row("w:2", false)]));
        assert_eq!(memo.len(), 2);
        assert!(memo.insert(k3, vec![row("w:3", false)]));
        assert_eq!(memo.len(), 2);
        assert!(memo.get(&k1).is_none());
        assert!(memo.get(&k2).is_some());
        assert!(memo.get(&k3).is_some());
    }

    #[test]
    fn the_bytes_of_the_rows_are_bounded() {
        let mut memo = ExactMemo::new(16, 160);
        let big = WallRow {
            id: String::from("writing:oversized"),
            family: String::from("writing"),
            closed: true,
            reason: "x".repeat(200),
        };
        assert!(!memo.insert(MemoKey::of("writing", b"big"), vec![big]));
        assert!(memo.is_empty());
        assert_eq!(memo.bytes(), 0);

        let small_a = WallRow {
            id: String::from("w:a"),
            family: String::from("writing"),
            closed: false,
            reason: "y".repeat(30),
        };
        let small_b = WallRow {
            id: String::from("w:b"),
            family: String::from("writing"),
            closed: false,
            reason: "z".repeat(30),
        };
        let small_c = WallRow {
            id: String::from("w:c"),
            family: String::from("writing"),
            closed: false,
            reason: "w".repeat(30),
        };
        let ka = MemoKey::of("writing", b"a");
        let kb = MemoKey::of("writing", b"b");
        let kc = MemoKey::of("writing", b"c");
        assert!(memo.insert(ka, vec![small_a]));
        assert!(memo.bytes() <= 160);
        assert!(memo.insert(kb, vec![small_b]));
        assert!(memo.bytes() <= 160);
        assert!(memo.insert(kc, vec![small_c]));
        assert!(memo.bytes() <= 160);
        assert!(memo.get(&ka).is_none());
        assert!(memo.get(&kc).is_some());
    }

    #[test]
    fn a_memo_of_capacity_zero_stores_nothing() {
        let mut zero_cap = ExactMemo::new(0, 4096);
        assert!(!zero_cap.insert(MemoKey::of("writing", b"a"), vec![row("w:1", false)]));
        assert!(zero_cap.is_empty());
        assert_eq!(zero_cap.bytes(), 0);
        let mut zero_bytes = ExactMemo::new(16, 0);
        assert!(!zero_bytes.insert(MemoKey::of("writing", b"a"), vec![row("w:1", false)]));
        assert!(zero_bytes.is_empty());
        let zero_sharded = ShardedExactMemo::new(0, 4096);
        assert!(!zero_sharded.insert_scoped("writing", b"a", vec![row("w:1", false)]));
        assert!(zero_sharded.is_empty());
    }
}
