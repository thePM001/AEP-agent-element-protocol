use super::*;

/// The attractors of one domain.
#[derive(Debug, Clone)]
pub struct DomainIndex {
    kind: FingerprintKind,
    keys: Vec<i64>,
    meta: Vec<Meta>,
    hashes: Vec<SimHash>,
    pivot_shells: Vec<[u8; 8]>,
    vectors: Vec<i8>,
    emb_blocks: Vec<[i16; 8]>,
    slot_of: HashMap<i64, usize>,
    by_digest: HashMap<[u8; 32], i64>,
    eviction: EvictionHeap,
    pub(super) chunk_table: Option<BandTable>,
    lookup_table: bool,
    version: u64,
    formed: VecDeque<Formed>,
    formed_dropped: u64,
    answers: AnswerCache,
}

impl DomainIndex {
    pub fn new(kind: FingerprintKind) -> Self {
        DomainIndex {
            kind,
            keys: Vec::new(),
            meta: Vec::new(),
            hashes: Vec::new(),
            pivot_shells: Vec::new(),
            vectors: Vec::new(),
            emb_blocks: Vec::new(),
            slot_of: HashMap::new(),
            by_digest: HashMap::new(),
            eviction: EvictionHeap::default(),
            chunk_table: None,
            lookup_table: true,
            version: 0,
            formed: VecDeque::new(),
            formed_dropped: 0,
            answers: AnswerCache::default(),
        }
    }

    pub fn kind(&self) -> FingerprintKind {
        self.kind
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn contains(&self, key: i64) -> bool {
        self.slot_of.contains_key(&key)
    }

    pub(crate) fn check_kind(&self, domain: &str, fp: &Fingerprint) -> Result<(), CoreError> {
        if self.kind != fp.kind() {
            return Err(CoreError::KindMismatch {
                domain: domain.to_string(),
                expected: self.kind.name(),
                got: fp.kind().name(),
            });
        }
        Ok(())
    }

    fn joined(&mut self, attractor: &Attractor) {
        self.version = self.version.saturating_add(1);
        if let Fingerprint::SimHash(hash) = &attractor.fingerprint {
            if self.formed.len() >= FORMED_KEPT {
                if let Some(gone) = self.formed.pop_front() {
                    self.formed_dropped = gone.version;
                }
            }
            self.formed.push_back(Formed {
                version: self.version,
                key: attractor.key,
                hash: *hash,
            });
        }
    }

    pub fn insert(&mut self, attractor: Attractor) -> Result<(), CoreError> {
        if self.slot_of.contains_key(&attractor.key) {
            return Err(CoreError::invalid(
                "attractor key",
                format!("key {} is already in the index", attractor.key),
            ));
        }
        self.check_kind("", &attractor.fingerprint)?;
        let slot = self.keys.len();
        match &attractor.fingerprint {
            Fingerprint::SimHash(hash) => {
                self.hashes.push(*hash);
                let shell = if self.chunk_table.is_some() {
                    [0u8; 8]
                } else {
                    simhash_pivot_shell(hash)
                };
                self.pivot_shells.push(shell);
                match self.chunk_table.as_mut() {
                    Some(table) => {
                        let len = self.hashes.len();
                        if table.rebalance_tier == 0 && len == REBALANCE_AT_MID {
                            self.chunk_table = Some(BandTable::build(&self.hashes, 1));
                        } else if table.rebalance_tier < 2 && len == REBALANCE_AT_LARGE {
                            self.chunk_table = Some(BandTable::build(&self.hashes, 2));
                        } else {
                            table.insert_slot(hash, slot);
                        }
                    }
                    None => {
                        if self.lookup_table && self.hashes.len() >= CHUNK_TABLE_FROM {
                            let tier = if self.hashes.len() >= REBALANCE_AT_LARGE {
                                2
                            } else if self.hashes.len() >= REBALANCE_AT_MID {
                                1
                            } else {
                                0
                            };
                            self.chunk_table = Some(BandTable::build(&self.hashes, tier));
                        }
                    }
                }
            }
            Fingerprint::Embedding(embedding) => {
                self.emb_blocks
                    .push(embedding_block_sums(embedding.as_slice()));
                self.vectors.extend_from_slice(embedding.as_slice());
            }
        }
        self.keys.push(attractor.key);
        self.slot_of.insert(attractor.key, slot);
        self.by_digest
            .entry(attractor.shape_digest)
            .or_insert(attractor.key);
        self.eviction.push_slot(
            slot,
            attractor.support,
            attractor.last_seen_unix,
            attractor.key,
        );
        self.joined(&attractor);
        self.meta.push(Meta {
            shape_digest: attractor.shape_digest,
            support: attractor.support,
            formed_at_unix: attractor.formed_at_unix,
            last_seen_unix: attractor.last_seen_unix,
        });
        Ok(())
    }

    pub fn replace(&mut self, evicted: i64, attractor: Attractor) -> Result<(), CoreError> {
        let Some(&slot) = self.slot_of.get(&evicted) else {
            return self.insert(attractor);
        };
        if self.slot_of.contains_key(&attractor.key) {
            return Err(CoreError::invalid(
                "attractor key",
                format!("key {} is already in the index", attractor.key),
            ));
        }
        self.check_kind("", &attractor.fingerprint)?;
        let old_digest = self.meta[slot].shape_digest;
        if self.by_digest.get(&old_digest) == Some(&evicted) {
            self.by_digest.remove(&old_digest);
        }
        self.slot_of.remove(&evicted);
        match &attractor.fingerprint {
            Fingerprint::SimHash(hash) => {
                if let Some(table) = self.chunk_table.as_mut() {
                    table.replace_slot(hash, slot);
                } else {
                    self.pivot_shells[slot] = simhash_pivot_shell(hash);
                }
                self.hashes[slot] = *hash;
            }
            Fingerprint::Embedding(embedding) => {
                let dim = embedding.dim();
                self.emb_blocks[slot] = embedding_block_sums(embedding.as_slice());
                self.vectors[slot * dim..slot * dim + dim].copy_from_slice(embedding.as_slice());
            }
        }
        self.keys[slot] = attractor.key;
        self.slot_of.insert(attractor.key, slot);
        self.by_digest
            .entry(attractor.shape_digest)
            .or_insert(attractor.key);
        self.eviction.update_slot(
            slot,
            attractor.support,
            attractor.last_seen_unix,
            attractor.key,
        );
        self.joined(&attractor);
        self.meta[slot] = Meta {
            shape_digest: attractor.shape_digest,
            support: attractor.support,
            formed_at_unix: attractor.formed_at_unix,
            last_seen_unix: attractor.last_seen_unix,
        };
        Ok(())
    }

    pub fn reinforce(&mut self, key: i64, at_unix: i64) -> Option<u64> {
        let slot = *self.slot_of.get(&key)?;
        let meta = &mut self.meta[slot];
        meta.support = meta.support.saturating_add(1);
        meta.last_seen_unix = meta.last_seen_unix.max(at_unix);
        let new_support = meta.support;
        let new_seen = meta.last_seen_unix;
        self.eviction.update_slot(slot, new_support, new_seen, key);
        Some(new_support)
    }

    pub fn eviction_candidate(&self) -> Option<i64> {
        self.eviction.min_key()
    }

    pub fn exact(&self, shape_digest: &[u8; 32]) -> Option<i64> {
        self.by_digest.get(shape_digest).copied()
    }

    pub fn support(&self, key: i64) -> Option<u64> {
        self.slot_of.get(&key).map(|slot| self.meta[*slot].support)
    }

    pub fn get(&self, key: i64) -> Option<Attractor> {
        let slot = *self.slot_of.get(&key)?;
        Some(self.attractor_at(slot))
    }

    fn attractor_at(&self, slot: usize) -> Attractor {
        let meta = &self.meta[slot];
        Attractor {
            key: self.keys[slot],
            fingerprint: self.fingerprint_at(slot),
            shape_digest: meta.shape_digest,
            support: meta.support,
            formed_at_unix: meta.formed_at_unix,
            last_seen_unix: meta.last_seen_unix,
        }
    }

    fn fingerprint_at(&self, slot: usize) -> Fingerprint {
        match self.kind {
            FingerprintKind::SimHash => Fingerprint::SimHash(self.hashes[slot]),
            FingerprintKind::Embedding { dim } => {
                let bytes: Vec<u8> = self.vectors[slot * dim..slot * dim + dim]
                    .iter()
                    .map(|v| v.to_le_bytes()[0])
                    .collect();
                match QuantizedEmbedding::from_bytes(&bytes, dim) {
                    Ok(embedding) => Fingerprint::Embedding(embedding),
                    Err(_) => Fingerprint::SimHash(SimHash([0; 4])),
                }
            }
        }
    }

    pub fn attractors(&self) -> Vec<Attractor> {
        let mut all: Vec<Attractor> = (0..self.keys.len())
            .map(|slot| self.attractor_at(slot))
            .collect();
        all.sort_unstable_by_key(|a| a.key);
        all
    }

    pub fn scan(&self, query: &Fingerprint, limit: usize, min_score: i32) -> Vec<Hit> {
        if limit == 0 || self.kind != query.kind() {
            return Vec::new();
        }
        let mut hits: Vec<Hit> = Vec::new();
        match (self.kind, query) {
            (FingerprintKind::SimHash, Fingerprint::SimHash(hash)) => {
                if min_score <= SIMHASH_MAX_SCORE {
                    let max_distance = (SIMHASH_MAX_SCORE - min_score.max(0)) as u32;
                    if let Some(table) = self.chunk_table.as_ref() {
                        let q_bal = table.permuter.permute(hash);
                        for (slot, w) in table.bal_words.iter().enumerate() {
                            let d01 =
                                (w[0] ^ q_bal[0]).count_ones() + (w[1] ^ q_bal[1]).count_ones();
                            if d01 > max_distance {
                                continue;
                            }
                            let dist = d01
                                + (w[2] ^ q_bal[2]).count_ones()
                                + (w[3] ^ q_bal[3]).count_ones();
                            if dist <= max_distance {
                                hits.push(Hit {
                                    key: self.keys[slot],
                                    score: SIMHASH_MAX_SCORE - dist as i32,
                                });
                            }
                        }
                    } else {
                        let q_shell = simhash_pivot_shell(hash);
                        for slot in 0..self.keys.len() {
                            if shell_exceeds(&q_shell, &self.pivot_shells[slot], max_distance) {
                                continue;
                            }
                            let dist = hamming256(&self.hashes[slot].0, &hash.0);
                            if dist <= max_distance {
                                hits.push(Hit {
                                    key: self.keys[slot],
                                    score: SIMHASH_MAX_SCORE - dist as i32,
                                });
                            }
                        }
                    }
                }
            }
            (FingerprintKind::Embedding { dim }, Fingerprint::Embedding(embedding))
                if embedding.dim() == dim && min_score <= EMBEDDING_MAX_SCORE =>
            {
                let q_slice = embedding.as_slice();
                let q_blocks = embedding_block_sums(q_slice);
                for slot in 0..self.keys.len() {
                    if !embedding_upper_bound_allows(
                        &q_blocks,
                        &self.emb_blocks[slot],
                        dim,
                        min_score,
                    ) {
                        continue;
                    }
                    let score = dot_i8(&self.vectors[slot * dim..slot * dim + dim], q_slice);
                    if score >= min_score {
                        hits.push(Hit {
                            key: self.keys[slot],
                            score,
                        });
                    }
                }
            }
            _ => {}
        }
        let order = |a: &Hit, b: &Hit| b.score.cmp(&a.score).then(a.key.cmp(&b.key));
        if hits.len() > limit {
            hits.select_nth_unstable_by(limit - 1, order);
            hits.truncate(limit);
        }
        hits.sort_unstable_by(order);
        hits
    }

    pub fn nearest(&self, query: &Fingerprint, min_score: i32) -> Option<Hit> {
        match (self.kind, query) {
            (FingerprintKind::SimHash, Fingerprint::SimHash(hash)) => {
                if min_score > SIMHASH_MAX_SCORE {
                    return None;
                }
                let max_distance = (SIMHASH_MAX_SCORE - min_score.max(0)) as u32;
                if let Some(answer) = self.remembered(hash, max_distance) {
                    return answer;
                }
                let answer = match self.chunk_table.as_ref() {
                    Some(table) if self.answers.table_rests() => {
                        let q_bal = table.permuter.permute(hash);
                        self.nearest_by_bal_scan(table, &q_bal, max_distance)
                    }
                    Some(table) if (max_distance as usize) < MAX_DP_WEIGHT => {
                        self.nearest_by_optimal_radii(table, hash, max_distance)
                    }
                    Some(table) => {
                        let q_bal = table.permuter.permute(hash);
                        self.nearest_by_bal_scan(table, &q_bal, max_distance)
                    }
                    None => self.nearest_by_raw_scan(hash, max_distance),
                };
                self.remember(hash, max_distance, answer);
                answer
            }
            (FingerprintKind::Embedding { dim }, Fingerprint::Embedding(embedding))
                if embedding.dim() == dim =>
            {
                if min_score > EMBEDDING_MAX_SCORE {
                    return None;
                }
                let q_slice = embedding.as_slice();
                let q_blocks = embedding_block_sums(q_slice);
                let mut best: Option<Hit> = None;
                let mut bound = min_score;
                for slot in 0..self.keys.len() {
                    if !embedding_upper_bound_allows(&q_blocks, &self.emb_blocks[slot], dim, bound)
                    {
                        continue;
                    }
                    let score = dot_i8(&self.vectors[slot * dim..slot * dim + dim], q_slice);
                    if score < bound {
                        continue;
                    }
                    let key = self.keys[slot];
                    let better = match best {
                        None => true,
                        Some(b) => score > b.score || (score == b.score && key < b.key),
                    };
                    if better {
                        best = Some(Hit { key, score });
                        bound = score;
                    }
                }
                best
            }
            _ => None,
        }
    }

    fn remembered(&self, hash: &SimHash, max_distance: u32) -> Option<Option<Hit>> {
        let Ok(mut answers) = self.answers.answers.try_lock() else {
            return None;
        };
        let place = answer_place(hash);
        let found = *answers.get(place)?.as_ref()?;
        if found.hash != *hash || found.max_distance != max_distance {
            return None;
        }
        if found.version == self.version {
            return Some(found.hit);
        }
        if self.formed_dropped > found.version {
            return None;
        }
        if let Some(hit) = found.hit {
            let slot = *self.slot_of.get(&hit.key)?;
            if self.hashes[slot].score(hash) != hit.score {
                return None;
            }
        }
        let mut best = found.hit;
        for formed in &self.formed {
            if formed.version <= found.version {
                continue;
            }
            if !self.slot_of.contains_key(&formed.key) {
                continue;
            }
            let distance = hamming256(&formed.hash.0, &hash.0);
            if distance > max_distance {
                continue;
            }
            let score = SIMHASH_MAX_SCORE - distance as i32;
            let better = match best {
                None => true,
                Some(b) => score > b.score || (score == b.score && formed.key < b.key),
            };
            if better {
                best = Some(Hit {
                    key: formed.key,
                    score,
                });
            }
        }
        answers[place] = Some(Answer {
            hash: *hash,
            max_distance,
            version: self.version,
            hit: best,
        });
        Some(best)
    }

    fn remember(&self, hash: &SimHash, max_distance: u32, hit: Option<Hit>) {
        let Ok(mut answers) = self.answers.answers.try_lock() else {
            return;
        };
        if answers.len() < ANSWER_PLACES {
            answers.resize(ANSWER_PLACES, None);
        }
        answers[answer_place(hash)] = Some(Answer {
            hash: *hash,
            max_distance,
            version: self.version,
            hit,
        });
    }

    #[inline(always)]
    fn offer_bal(
        &self,
        table: &BandTable,
        best: &mut Option<Hit>,
        bound: &mut u32,
        slot: usize,
        q_bal: &[u64; 4],
    ) {
        let w = &table.bal_words[slot];
        let d01 = (w[0] ^ q_bal[0]).count_ones() + (w[1] ^ q_bal[1]).count_ones();
        if d01 > *bound {
            return;
        }
        let dist = d01 + (w[2] ^ q_bal[2]).count_ones() + (w[3] ^ q_bal[3]).count_ones();
        if dist > *bound {
            return;
        }
        let score = SIMHASH_MAX_SCORE - dist as i32;
        let key = self.keys[slot];
        let better = match best {
            None => true,
            Some(b) => score > b.score || (score == b.score && key < b.key),
        };
        if better {
            *best = Some(Hit { key, score });
            *bound = dist;
        }
    }

    fn nearest_by_bal_scan(
        &self,
        table: &BandTable,
        q_bal: &[u64; 4],
        max_distance: u32,
    ) -> Option<Hit> {
        let mut best: Option<Hit> = None;
        let mut bound = max_distance;
        for (slot, w) in table.bal_words.iter().enumerate() {
            let d01 = (w[0] ^ q_bal[0]).count_ones() + (w[1] ^ q_bal[1]).count_ones();
            if d01 > bound {
                continue;
            }
            let dist = d01 + (w[2] ^ q_bal[2]).count_ones() + (w[3] ^ q_bal[3]).count_ones();
            if dist > bound {
                continue;
            }
            let score = SIMHASH_MAX_SCORE - dist as i32;
            let key = self.keys[slot];
            let better = match best {
                None => true,
                Some(b) => score > b.score || (score == b.score && key < b.key),
            };
            if better {
                best = Some(Hit { key, score });
                bound = dist;
            }
        }
        best
    }

    fn nearest_by_raw_scan(&self, hash: &SimHash, max_distance: u32) -> Option<Hit> {
        let mut best: Option<Hit> = None;
        let mut bound = max_distance;
        let q_shell = simhash_pivot_shell(hash);
        for (slot, stored) in self.hashes.iter().enumerate() {
            if shell_exceeds(&q_shell, &self.pivot_shells[slot], bound) {
                continue;
            }
            let dist = hamming256(&stored.0, &hash.0);
            if dist > bound {
                continue;
            }
            let score = SIMHASH_MAX_SCORE - dist as i32;
            let key = self.keys[slot];
            let better = match best {
                None => true,
                Some(b) => score > b.score || (score == b.score && key < b.key),
            };
            if better {
                best = Some(Hit { key, score });
                bound = dist;
            }
        }
        best
    }

    /// Exact Variable-Radius Weighted-Deficit Pigeonhole DP over 16 dispersed 16-bit bands.
    ///
    /// Selects `w_b in {0, 1, 2, 3}` with total weight `W = sum w_b >= max_distance + 1`.
    /// Because a slot matching band `b` at exact sub-radius `delta_b < w_b` saves `w_b - delta_b`
    /// bits below the unvisited lower bound `w_b`, any attractor with `d_256(x, q) <= max_distance`
    /// satisfies `sum_{b : d_b < w_b} (w_b - d_b) >= W - max_distance`. Accumulating gains in the
    /// L2-resident 200 KB `GainScratch` eliminates > 99.9 % of random `bal_top` DRAM reads when
    /// `W >= max_distance + 3` while remaining 100 % exact.
    fn nearest_by_optimal_radii(
        &self,
        table: &BandTable,
        hash: &SimHash,
        max_distance: u32,
    ) -> Option<Hit> {
        const INF: u32 = u32::MAX / 16;
        let q_bal = table.permuter.permute(hash);
        let min_w = (max_distance as usize) + 1;

        let mut costs1 = [[INF; 4]; BANDS];
        let mut costs2 = [[INF; 4]; BANDS];
        for band in 0..BANDS {
            costs1[band][0] = 0;
            costs2[band][0] = 0;
        }
        let allow_all_r2 = max_distance >= (BANDS as u32) * 2;
        for band in 0..table.permuter.indexed_bands {
            let width = BAND_SPEC[band].1;
            let p1 = (1 + width) as u32;
            let p2 = (1 + width + (width * (width - 1)) / 2) as u32;
            let v0 = extract_band(&q_bal, band);
            let c0 = table.bucket_count(BandTable::bucket_at(band, v0));
            costs1[band][1] = 8u32.saturating_add(c0.saturating_mul(24)).min(INF - 1);
            costs2[band][1] = 8u32.saturating_add(c0.saturating_mul(2)).min(INF - 1);
            let mut c1 = c0;
            for i in 0..width {
                let v1 = v0 ^ (1u32 << i);
                c1 = c1.saturating_add(table.bucket_count(BandTable::bucket_at(band, v1)));
            }
            if band < DIRECT_BANDS || c1 <= 1_800 || allow_all_r2 {
                costs1[band][2] = (p1 * 5).saturating_add(c1.saturating_mul(24)).min(INF - 1);
                costs2[band][2] = (p1 * 5).saturating_add(c1.saturating_mul(2)).min(INF - 1);
            }
            if (band < DIRECT_BANDS && c1 <= 1_500) || (band < DIRECT_BANDS && allow_all_r2) {
                let c2_est = c1.saturating_mul(9);
                costs1[band][3] = (p2 * 3)
                    .saturating_add(c2_est.saturating_mul(24))
                    .min(INF - 1);
                costs2[band][3] = (p2 * 3)
                    .saturating_add(c2_est.saturating_mul(2))
                    .min(INF - 1);
            }
        }

        let mut dp1 = [[INF; MAX_DP_WEIGHT + 1]; BANDS + 1];
        let mut ch1 = [[0u8; MAX_DP_WEIGHT + 1]; BANDS];
        let mut dp2 = [[INF; MAX_DP_WEIGHT + 1]; BANDS + 1];
        let mut ch2 = [[0u8; MAX_DP_WEIGHT + 1]; BANDS];
        dp1[0][0] = 0;
        dp2[0][0] = 0;
        for b in 0..BANDS {
            let max_prev = (b * 3).min(MAX_DP_WEIGHT);
            for s in 0..=max_prev {
                let cur1 = dp1[b][s];
                if cur1 < INF {
                    for (w, &cw) in costs1[b].iter().enumerate() {
                        if cw < INF {
                            let ns = s + w;
                            let nc = cur1.saturating_add(cw);
                            if nc < dp1[b + 1][ns] {
                                dp1[b + 1][ns] = nc;
                                ch1[b][ns] = w as u8;
                            }
                        }
                    }
                }
                let cur2 = dp2[b][s];
                if cur2 < INF {
                    for (w, &cw) in costs2[b].iter().enumerate() {
                        if cw < INF {
                            let ns = s + w;
                            let nc = cur2.saturating_add(cw);
                            if nc < dp2[b + 1][ns] {
                                dp2[b + 1][ns] = nc;
                                ch2[b][ns] = w as u8;
                            }
                        }
                    }
                }
            }
        }

        let mut best_s = min_w;
        let mut best_ns = dp1[BANDS][min_w];
        let mut use_gain = false;
        for (s, &d2) in dp2[BANDS]
            .iter()
            .enumerate()
            .take(MAX_DP_WEIGHT + 1)
            .skip(min_w + 1)
        {
            if d2 < INF {
                let req = s - (max_distance as usize);
                let overhead = match req {
                    0 | 1 => 35_000,
                    2 => 4_000,
                    3 => 900,
                    _ => 400,
                };
                let ns = d2.saturating_add(overhead);
                if ns < best_ns {
                    best_ns = ns;
                    best_s = s;
                    use_gain = true;
                }
            }
        }

        if best_ns > DP_NS_BOUND {
            self.answers.table_overflowed();
            return self.nearest_by_bal_scan(table, &q_bal, max_distance);
        }
        self.answers.table_answered();

        let choice = if use_gain { &ch2 } else { &ch1 };
        let used_costs = if use_gain { &costs2 } else { &costs1 };
        let mut steps: [(u8, u32, usize); BANDS] = [(0, 0, 0); BANDS];
        let mut cur_s = best_s;
        for b in (0..BANDS).rev() {
            let w = choice[b][cur_s];
            let slot_cost = used_costs[b][w as usize];
            // Execute `w = 1` and `w = 2` bands first and expensive `w = 3` (`r = 2`) bands last
            // so `min_prev` A* dead-slot pruning skips cold `seen[idx]` writes on the heaviest bands.
            let ord_w = if w == 0 { u8::MAX } else { w };
            steps[b] = (ord_w, slot_cost, b);
            cur_s -= w as usize;
        }
        steps.sort_unstable();

        let mut best: Option<Hit> = None;
        let mut bound = max_distance;
        let mut req_gain = best_s - (max_distance as usize);
        let mut scratch_guard = if req_gain >= 2 {
            table.scratch.try_lock().ok()
        } else {
            None
        };
        if scratch_guard.is_none() {
            req_gain = 1;
        }

        let mut covered_w = 0usize;
        if let Some(scratch) = scratch_guard.as_mut() {
            let epoch_bits = scratch.prepare(table.bal_words.len());
            let seen = &mut scratch.seen;
            let mut r2_bands = [0usize; BANDS];
            let mut r2_len = 0usize;

            // Phase A: visit all `r = 0` (`g = w`) and `r = 1` (`g = w - 1`) buckets first.
            for &(w, _, band) in &steps {
                let target_w = (bound as usize) + req_gain;
                if w == u8::MAX || covered_w >= target_w {
                    r2_len = 0;
                    break;
                }
                if w == 3 {
                    r2_bands[r2_len] = band;
                    r2_len += 1;
                }
                let width = BAND_SPEC[band].1;
                let v0 = extract_band(&q_bal, band);
                let mut visit_a = |pv: u32, g: u8| {
                    table.visit_at(BandTable::bucket_at(band, pv), &mut |slot| {
                        let idx = slot as usize;
                        let prev = seen[idx];
                        let cur = if (prev & !GAIN_MASK) == epoch_bits {
                            let og = prev & GAIN_MASK;
                            if og == GAIN_DONE {
                                return;
                            }
                            (og + g).min(GAIN_DONE)
                        } else {
                            g.min(GAIN_DONE)
                        };
                        if usize::from(cur) >= req_gain {
                            seen[idx] = epoch_bits | GAIN_DONE;
                            self.offer_bal(table, &mut best, &mut bound, idx, &q_bal);
                        } else {
                            seen[idx] = epoch_bits | cur;
                        }
                    });
                };
                visit_a(v0, w);
                if w >= 2 {
                    let g1 = w - 1;
                    for i in 0..width {
                        visit_a(v0 ^ (1u32 << i), g1);
                    }
                }
                covered_w += usize::from(w.min(2));
            }

            // Phase B: visit `r = 2` (`g = 1`) buckets in page-sequential `(j, i)` order with
            // exact remaining-band `min_prev` pruning (`each remaining band adds at most +1`).
            for (k, &band) in r2_bands[..r2_len].iter().enumerate() {
                let target_w = (bound as usize) + req_gain;
                if covered_w >= target_w {
                    break;
                }
                let rem_r2 = r2_len - 1 - k;
                let min_prev = req_gain.saturating_sub(1 + rem_r2) as u8;
                let width = BAND_SPEC[band].1;
                let v0 = extract_band(&q_bal, band);
                for j in 1..width {
                    let vj = v0 ^ (1u32 << j);
                    for i in 0..j {
                        table.visit_at(BandTable::bucket_at(band, vj ^ (1u32 << i)), &mut |slot| {
                            let idx = slot as usize;
                            let prev = seen[idx];
                            let old_g = if (prev & !GAIN_MASK) == epoch_bits {
                                let og = prev & GAIN_MASK;
                                if og == GAIN_DONE {
                                    return;
                                }
                                og
                            } else {
                                0
                            };
                            if old_g < min_prev {
                                return;
                            }
                            let cur = (old_g + 1).min(GAIN_DONE);
                            if usize::from(cur) >= req_gain {
                                seen[idx] = epoch_bits | GAIN_DONE;
                                self.offer_bal(table, &mut best, &mut bound, idx, &q_bal);
                            } else {
                                seen[idx] = epoch_bits | cur;
                            }
                        });
                    }
                }
                covered_w += 1;
            }
        } else {
            let mut r2_bands = [0usize; BANDS];
            let mut r2_len = 0usize;
            for &(w, _, band) in &steps {
                if w == u8::MAX || covered_w > (bound as usize) {
                    r2_len = 0;
                    break;
                }
                if w == 3 {
                    r2_bands[r2_len] = band;
                    r2_len += 1;
                }
                let width = BAND_SPEC[band].1;
                let v0 = extract_band(&q_bal, band);
                let mut visit_direct = |pv: u32| {
                    table.visit_at(BandTable::bucket_at(band, pv), &mut |slot| {
                        self.offer_bal(table, &mut best, &mut bound, slot as usize, &q_bal);
                    });
                };
                visit_direct(v0);
                if w >= 2 {
                    for i in 0..width {
                        visit_direct(v0 ^ (1u32 << i));
                    }
                }
                covered_w += usize::from(w.min(2));
            }
            for &band in &r2_bands[..r2_len] {
                if covered_w > (bound as usize) {
                    break;
                }
                let width = BAND_SPEC[band].1;
                let v0 = extract_band(&q_bal, band);
                for j in 1..width {
                    let vj = v0 ^ (1u32 << j);
                    for i in 0..j {
                        table.visit_at(BandTable::bucket_at(band, vj ^ (1u32 << i)), &mut |slot| {
                            self.offer_bal(table, &mut best, &mut bound, slot as usize, &q_bal);
                        });
                    }
                }
                covered_w += 1;
            }
        }
        best
    }

    pub fn has_chunk_table(&self) -> bool {
        self.chunk_table.is_some()
    }

    pub fn set_lookup_table(&mut self, allowed: bool) {
        self.lookup_table = allowed;
    }
}

#[allow(dead_code)]
pub(super) fn chunk_radius(min_score: i32) -> Option<u32> {
    if min_score > SIMHASH_MAX_SCORE {
        return Some(0);
    }
    let max_distance = (SIMHASH_MAX_SCORE - min_score.max(0)) as u32;
    let radius = max_distance / CHUNKS as u32;
    if radius <= MAX_CHUNK_RADIUS {
        Some(radius)
    } else {
        None
    }
}
