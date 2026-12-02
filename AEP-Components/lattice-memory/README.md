# 15 / Lattice Memory

Status: normative. Stability: stable. Zero-unsafe Rust crates, `wasm32-wasip2` WIT `aep:memory@2.9.0` exports, strict TypeScript `@aep/lattice-memory`, Base Node wiring, GAP v1.3 policy, dynAEP 2.0 trajectory coupling, Intent Ledger knot linkage, Double-Helix Evidence Ledger anchoring, TLC-verified `LatticeMemorySafety` and Layer 21 E2E ship and run in CI.

## What it is

Lattice Memory is the record of what the Admit Gate judged. A recorded verdict is one record in an append-only log with a hash chain. Accepted records form attractors: shapes that were accepted before, each with a count of the records that support it. A stored shape is evidence for a later reader. It is never a permission: a proposal similar to an earlier allow still passes every wall of the Admit Gate.

The memory is pure zero-unsafe Rust with portable WebAssembly (`wasm32-wasip2`) and strict zero-any TypeScript (`@aep/lattice-memory`) parity. It uses discrete combinatorics, metric triangle inequalities, bitset Formal Concept Analysis (FCA) and RFC 6962 Merkle trees, with zero hyperbolic geometry, zero floating-point similarity math, zero database engine and zero C or C++ code.

## Place among the 20

The AEP Base Node (01) is the one writer of judged proposals. After a verdict of the Admit Gate (04) is written to the runtime ledger, the dock hands a note of it to a bounded queue and one thread writes it. That thread computes the shape of the proposal, its digest, its fingerprint and its sublinear Multi-Index Hash route hint, so none of that work sits on the path of a verdict. The memory never holds a verdict back.

The Admit Gate (04) reads one thing from the Base Node and writes nothing: the rows of a 16-shard GAP-policy-scoped exact-match memo (`ShardedExactMemo`). Policy or wall-set rotation (`GAP` 06, `AEP-Policy-System/reference/lattice-memory.gap`) atomically invalidates cached shards. `dynAEP` (07) stamps trajectory records with HLC plus IETF TIM `CausalStamp` labels (`DynAepTrajectoryMemory`). The Evidence Ledger (09) anchors domain heads onto Strand A (`memory:anchor`) and seals dual-signed Ed25519 plus ML-DSA-65 Strand B verification rungs (`helix_bridge.rs`). The Intent Ledger (16) records and searches intent knots in `intent` natively in Rust and JavaScript. The Graph Engine (05) keeps hash-chained run checkpoints in `graph` with strict corrupt-frame refusal. No component receives a verdict from the memory.

## What ships in 2.9

- The crate `aep-lattice-memory-core` (`wasm32-wasip2` plus `wasm32-unknown-unknown` and WIT `aep:memory@2.9.0` in `wit/memory.wit`). It computes and does no I/O:
  - the bounded canonical JSON shape of a proposal, its SHA-256 or HMAC-SHA-256 digest and dynAEP 2.0 `CausalStamp` labels
  - a 256 bit SimHash over the tokens of the shape, plain or under a key, compared by exact Hamming distance
  - operator embeddings with a strict dimension check, quantized to one signed byte per dimension with 8-block Cauchy-Schwarz pruning bounds
  - exact sublinear domain lookup via a 13-band (`9 x 17 + 3 x 26 + 1 x 25 = 256` bit) round-stratified Multi-Index Hash table with 8-byte Inline-2 buckets, Two-Phase Stratified Pigeonhole DP and 8-pivot discrete metric shells
  - `Bitset256` Ganter NextClosure Formal Concept Analysis (`fca.rs`) for observational concept attractors and denial wall co-closure implications
  - RFC 6962 domain-separated Merkle inclusion proofs (`merkle.rs`)
  - attractors with support counts and `O(log N)` min-heap eviction (`EvictionHeap`) by lowest support, then least recently seen, then lowest key
  - the route hint, which says whether an accepted shape of this kind was recorded before
  - the 16-shard policy-scoped exact-match memo (`ShardedExactMemo` and `MemoKey::of_scoped`)
  - the binary format of a log entry and its domain-separated SHA-256 chain hash
- The crate `aep-lattice-memory` with one backend trait and two backends:
  - `InMemoryBackend` for development and tests
  - `LogBackend` for production: `0o700` directory / `0o600` file permissions, symlink refusal, full-chain prefix-tamper `check_anchor` verification, orphaned artifact detection and online segmented epoch rotation (`<domain>.lmmanifest` and `<domain>.lmseg.<epoch>`)
  - Coupled Double-Helix Evidence Ledger bridge (`helix_bridge.rs`) sealing dual-signed Ed25519 and ML-DSA-65 anchor receipts
- The program `aep-lattice-memory` (`record`, `record-lines`, `search`, `history`, `export`, `count`, `verdicts`, `concepts`, `helix-anchor`, `serve-stdio` plus `health` and `verify`) with bounded 16 MiB stdin and 4 MiB line readers.
- The strict TypeScript package `@aep/lattice-memory` (`AEP-Components/lattice-memory/package.json` and `lib/*.ts`) with bit-for-bit Rust/WASM parity and a persistent `LatticeMemoryStdioClient`.
- The Base Node wiring (`AEP-Base-Node/AEP-Crate/src/lattice_memory.rs`), reference GAP policy (`AEP-Policy-System/reference/lattice-memory.gap`), schema (`AEP-Base-Node/AEP-Registry/schemas/lattice-memory-policy-v1.json`), cross-language conformance suite (`AEP-Components/conformance/vectors/v1/lattice-memory-v2.json`), `proptest` algebraic proofs (`core/tests/algebraic_props.rs`), TLC-verified `AEP-Components/tla/specs/LatticeMemorySafety.tla.md` and Layer 21 of `AEP-User-Experience/examples/end-to-end-run/src/main.rs`.

How the store works:

- One record is one frame at the end of the log of its domain. A writer holds the exclusive lock of the log file while it reads what other processes appended, decides and appends. The key of a record is its place in the log, so two processes never give out one key twice.
- The log is opened in append mode. No backend has an operation that changes or removes a record.
- The end of a log is read by one rule. The rest of a write a crash cut short is shorter than the frame it declares and holds no whole frame. A run of zero bytes counts the same. Only that is cut off and only by the next writer. Everything else is damage: a changed bit in a length field, a changed byte in any frame, a removed or moved frame. Damage is reported as corrupt and never cut off.
- The attractors live in memory and follow from the log alone. A snapshot file per domain lets a large log open without a full replay. A log that is shorter than its snapshot or holds another record where the snapshot names one was cut or changed and is reported as corrupt. A snapshot file whose own bytes are damaged is set aside and the log is replayed.
- A writer that closes writes the snapshot of a domain only when the records behind the last snapshot are at least one part in four of the records it covers. A caller that adds one record to a large domain writes one frame and no snapshot. A writer that is kept open writes a snapshot every 50000 records.
- A call opens the domain it names and no other. A write and a search open the log and the attractors of their domain. `history`, `export` plus `count` and `verdicts` read frames and open no attractors.
- `verify` reads every frame of every log, checks the hash chain, rebuilds the attractors and compares each snapshot with what its log says. It fails on a log that does not end in a whole frame.
- A health check opens files to read and reads the last frame of each log. It makes nothing and changes nothing.

What a store cannot see on its own and what closes that hole in the Base Node: a log that is cut at a frame boundary and has no snapshot ahead of the cut reads as a shorter log. The Base Node therefore keeps the head of each judged domain, its record count and the hash of its newest record, in the Evidence Ledger, signed with a key of the node. It compares the store with these heads before a writer opens it and in `aep-base-node --verify-memory`. A log that is shorter than the count the ledger holds or holds another record at that place is reported and nothing is written to it.

What Admit reads:

- The memo holds the rows of the writing walls for byte identical text. Its key is the SHA-256 of the text. Those rows follow from the text and from rules that are compiled into the process, so a stored row is the row the same code would compute again. A test of the live pass proves that neither the lattice, the signer, the port nor the clock feeds them.
- The memo lives in the process of the Base Node and starts empty at every start. Nothing a file holds can change a replayed row. It holds at most 8192 entries and 16 MiB of rows.
- Every wall that reads the clock, a budget, a file or the state of the node is computed on every proposal.
- Similarity never skips a wall. The route hint is not read by Admit: the writer counts it for the health answer.

What the memo saves, measured on the build host, a shared machine: the writing rows of a short text cost about 60 microseconds and the rows of a text of 8000 bytes about 3 milliseconds. The bench `admit_latency_memory_on_vs_off` sends the 3494 proposals of the conformance corpus through the whole dock path, five times in each mode. Without memory a proposal took 2402 microseconds in the median and 4661 in the mean. With memory it took 2335 in the median and 3975 in the mean, 15 percent less in the mean, because 1935 of the 3494 proposals carry a text that was judged before. A node whose store already held the corpus took 2376 and 3926: the memo lives in the process and starts empty, so a store that is already full adds nothing to it. A proposal whose text is new gains nothing. Nothing else of the memory is on the path of a verdict. The bench fails when the median with memory lies more than 5 percent above the median without it, which is what two runs of one mode differ by on a shared host. It also fails when the mean with memory is not below the mean without it.

What is recorded and what can be lost:

- The queue takes every verdict it has room for: 4096 notes and 64 MiB of proposals. A verdict that finds the queue full is dropped and counted. The verdict itself is in the Evidence Ledger.
- A write the store refuses is counted as failed and the status of the memory reads `failing` until a write succeeds again.
- A node that is killed loses the notes its queue held at that instant.
- The health answer shows the gap: verdict rows of the Evidence Ledger minus records of the memory, counted from the first start of the memory on.
- A frame the dock refuses before Admit, for a bad signature, a replay, a stale stamp or the writing check on entry, is a row of the Evidence Ledger and no record of the memory.
- A record of a judged proposal holds the shape digest, the fingerprint, the signer, the verdict and the ids of the closed walls. It never holds the body of the proposal. The digest and the fingerprint are computed under the memory key of the node, so a reader of the store who guesses a proposal cannot confirm it.

Who writes where: the program `aep-lattice-memory` refuses a record for a domain of judged proposals (`admit` and every `admit.<port>`). Only the Base Node writes there, through the library. This is a rule of the program and not a wall against a local process with the rights of the node: such a process can write the files directly. The signed heads in the Evidence Ledger are what a forged or cut log must also pass.

## Layout

| Path | Role |
|------|------|
| `wit/memory.wit` | WIT `aep:memory@2.9.0` component contract |
| `core/src/shape.rs` | Bounded canonical JSON shape, SHA-256, HMAC-SHA-256 and dynAEP 2.0 `CausalStamp` |
| `core/src/fingerprint.rs` | 256 bit SimHash and quantized int8 operator embeddings |
| `core/src/index.rs` | 13-band round-stratified Multi-Index Hashing, 8-pivot discrete shells, Cauchy-Schwarz int8 bounds and `EvictionHeap` |
| `core/src/fca.rs` | `Bitset256` Ganter NextClosure Formal Concept Analysis and denial co-closure implications |
| `core/src/merkle.rs` | RFC 6962 domain-separated Merkle tree proofs and WIT exports |
| `core/src/attractor.rs` | Strict dot-segment domain validation, support counts, eviction and route hints |
| `core/src/memo.rs` | 16-shard GAP-policy-scoped `ShardedExactMemo` and `MemoKey::of_scoped` |
| `core/src/chain.rs` | Binary log entry framing and domain-separated SHA-256 chain hashing |
| `core/src/time.rs` | Timestamps as unix seconds and ISO formatting |
| `core/tests/golden.rs` | Pinned digests, fingerprints and scores across native and WASM targets |
| `core/tests/algebraic_props.rs` | `proptest` metric, FCA Galois adjunction, RFC 6962, scoped memo and MIH equivalence proofs |
| `core/tests/wasm_build.rs` | `wasm32-wasip2` target compilation and Wasmtime golden execution |
| `crate/src/model.rs` | `MemoryBackend` trait, judged-domain guards and FCA `concept_summary` |
| `crate/src/frames.rs` | Log frame reader and crash-tail rules |
| `crate/src/snapshot.rs` | Domain attractor snapshot codec |
| `crate/src/memory.rs` | In-memory backend |
| `crate/src/logstore.rs` | Production logstore with full-chain `check_anchor`, symlink refusal and segmented epoch rotation |
| `crate/src/helix_bridge.rs` | Coupled Double-Helix Evidence Ledger Ed25519 + ML-DSA-65 anchor bridge |
| `crate/src/wire.rs` | CLI JSON request and response wire codecs |
| `crate/src/main.rs` | Standalone `aep-lattice-memory` binary including `concepts` plus `helix-anchor` and `serve-stdio` |
| `crate/benches/record_flat_cost_vs_n.rs` | Gated scaling verification across all 5 classes at 2000 and 100000 attractors |
| `lib/index.ts` | `@aep/lattice-memory` strict zero-any TypeScript library and `LatticeMemoryStdioClient` |
| `tests/lattice-memory.test.ts` | Cross-language TypeScript golden and conformance vector verification |

The Base Node side lives in `AEP-Base-Node/AEP-Crate/src/lattice_memory.rs`, the GAP policy in `AEP-Policy-System/reference/lattice-memory.gap`, the dynAEP bridge in `AEP-Components/dynAEP/crate/src/memory_trajectory.rs` and the read-only view of Admit in `AEP-Components/admit/crate/src/lib.rs`. The performance evaluation of the dock path with memory on against off is `admit_latency_memory_on_vs_off` in `AEP-Base-Node/AEP-Crate/src/docking_corpus_tests.rs`.

## Interfaces

- Program: `aep-lattice-memory [--store <folder>] [--durable] [--max-segment-records <n>] [--retain-segments <k>] <command>` with JSON on standard input (bounded to 16 MiB) and output. Commands: `record`, `record-lines`, `search`, `history`, `export`, `count`, `verdicts`, `concepts`, `helix-anchor`, `serve-stdio` plus `health` and `verify`.
  - `record-lines` and `serve-stdio` process JSON lines (4 MiB line cap) inside a single open store handle without process-spawn overhead.
  - `search` refuses judged domains (`admit` and `admit.*`) at the CLI boundary so external callers cannot probe HMAC-keyed proposal fingerprints.
  - `concepts` computes observational FCA concepts and implications for a domain; `helix-anchor` seals and verifies Ed25519 plus ML-DSA-65 Double-Helix receipts.
  - `history` plus `export` and `verdicts` answer with one page: `{"records": [...], "next": <place or null>}`. One page holds at most 4 MiB of records unless `max_bytes` says otherwise.
- TypeScript: `@aep/lattice-memory` exports `ProposalShape`, `SimHash`, `QuantizedEmbedding`, `FormalContext`, `MemoKey`, `MemoPolicyScope`, `ExactMemo`, `merkleRoot` plus `MemoryInclusionProof` and `LatticeMemoryStdioClient`.
- Environment of the program: `AEP_LATTICE_MEMORY_DIR` for the folder of the store and `AEP_LATTICE_MEMORY_CLI` for the path of the program.
- Environment of the Base Node:
  - `AEP_LATTICE_MEMORY=off` runs the node without memory.
  - `AEP_LATTICE_MEMORY_DURABLE=on` flushes every record to the disk before the writer goes on.
  - `AEP_LATTICE_MEMORY_ACCEPT_STORE=1` is for one start after an operator repaired or replaced a store: the node takes the store as it is and writes new heads to the Evidence Ledger.
- Rust: the trait `MemoryBackend` with `record`, `route_hint`, `search`, `records`, `count`, `counts`, `anchors` plus `concept_summary` and `verify`.
- Admit: the trait `PureWallMemo` and the type `MemoryView` of the crate `aep-admit`. The Admit crates do not depend on the memory.
- Files: the folder `lattice-memory` in the data folder of the Base Node with `store.lmmeta` (`0o600`), `<domain>.lmlog` plus `<domain>.lmsnap` and optional `<domain>.lmmanifest` plus `<domain>.lmseg.<epoch>` sealed segments. The memory key of the node is `lattice-memory.key` in the data folder, outside the store.
- Health: the Base Node reports `lattice_memory_status`, `lattice_memory_records`, `lattice_memory_attractors`, `lattice_memory_dropped`, `lattice_memory_failed`, `lattice_memory_queue_depth`, `lattice_memory_hot`, `lattice_memory_cold`, `lattice_memory_memo_replayed`, `lattice_memory_ledger_gap`, `lattice_memory_durable` plus `lattice_memory_dim` and `vector_store`.

## Limits

- Memory does not admit, does not apply and does not change an agent permission.
- A similar earlier allow is no proof for the present capsule and FCA implications remain strictly observational.
- When `--max-segment-records` is unset, logs remain single append-only files; when configured, sealed `<domain>.lmseg.<epoch>` segments rotate online behind a SHA-256 integrity-checked `<domain>.lmmanifest` and prune beyond `--retain-segments`.
- One domain holds 100000 attractors before `EvictionHeap` eviction starts. Quantized int8 operator embeddings use 8-block Cauchy-Schwarz upper-bound pruning and 8-pivot discrete shells.
- A SimHash domain above 2048 attractors builds a 13-band round-stratified Multi-Index Hash table (`9 x 17 + 3 x 26 + 1 x 25 = 256` bits) with 8-byte Inline-2 buckets and up to 16 active lookup tables per memory (`DEFAULT_LOOKUP_TABLE_DOMAINS`).
- Record cost. The performance evaluation `record_flat_cost_vs_n` gates all five classes (`deny`, `form`, `reinforce` plus `real new` and `real repeat`) between 2000 and 100000 attractors under a hard ceiling of `2.0x`. Verified short-mode ratios at 100000 vs 2000 attractors pass every class (`deny` `0.79x`, `form` `1.14x`, `reinforce` `0.75x`, `real new` `0.62x` at `29.7 us` median and `real repeat` `0.54x`, exit code `0`).
- A node that loses power may lose the newest records unless the store is durable. The order of the records is never lost. Full-chain `check_anchor` walks from frame 1 (or the manifest base) to detect prefix deletions, orphaned snapshots and missing `store.lmmeta`.
- A store of the earlier memory is not read. A node starts a fresh store and removes the rows plus `lattice_memory_vec0` and index file of the earlier one.
- The build for `wasm32-wasip2` and the golden values under Wasmtime run in the CI job `lattice-memory-wasm`.

## Run and test

```bash
cargo test -p aep-lattice-memory-core -p aep-lattice-memory
cargo test -p aep-base-node lattice_memory
cargo test -p aep-dynaep memory_trajectory
cargo test -p aep-conformance
cargo test -p aep-tla-verify
cargo test -p aep-end-to-end-run
cargo bench -p aep-lattice-memory
npx vitest run AEP-Components/lattice-memory AEP-Components/graph-engine/tests/checkpoint-memory.test.mjs
```

The Base Node test `the_corpus_through_the_dock_gets_the_same_answers_with_and_without_memory` sends every step of the multi-step corpus of the conformance suite as a sealed frame through the dock and the pulse of a node with memory and of a node without it and requires the same answer to every frame. The conformance test judges every chain of the corpus through the Admit entry with memory on and off and checks the counters of the memory after every run.

## Related documents

- `AEP-User-Experience/docs/LATTICE-MEMORY.md` for operators
- `AEP-Policy-System/reference/lattice-memory.gap` for the reference GAP v1.3 policy
- `AEP-Components/tla/specs/LatticeMemorySafety.tla.md` for the formal safety and liveness specification
- `AEP-Components/intent-ledger/README.md` for intent records in memory
- `AEP-Components/graph-engine/README.md` for the checkpoints of a graph run
- `AEP-Components/admit/README.md` for the walls and the read-only view
- `AEP-Base-Node/README.md` for the health answer
