# PORT-NOTES: `src/*.mjs` and unkernel snapshot -> `armory-core`

Phase 1 of the native port: a pure Rust crate that reads and writes the Node
tool's formats and reproduces the chaos planner, with no VMs, Wasmtime or
network. This note records the mapping, the compatibility evidence, and the
places where a JS behavior was ambiguous or deliberately tightened.

## Reference -> module map

| JS / TS reference | Rust | Notes |
|---|---|---|
| `src/store.mjs` | `src/chunk.rs` | `CHUNK` 256 KiB, SHA-256 identity, gzip level 6, `<store>/chunks/<hash>`, atomic `<hash>.<pid>.tmp` rename, reused/written/newBytes stats |
| `src/artifact.mjs` | `src/artifact.rs` | armory/2 header, inline vs chunks, base deltas (`inherited`, `null` slots), armory/1 read, trace payload, `readHeader`, `readTrace`, `snapshotChunks`, `snapshotFacts`, `artifactSize` |
| `src/journal.mjs` | `src/journal.rs` | journal/1 structs (all fields), `trace.jsonl` records, `checkpointAt`, `clockTape`, read/write helpers |
| `.build/unkernel/js/core/snapshot.ts` | `src/snapshot.rs` | `encodeSnapshot`/`decodeSnapshot`: `KWSNAP1\n`, u32 header length, JSON header, input, 64 KiB non-zero chunks |
| `src/fault.mjs` v2 | `src/abi.rs` | `kw_fault` v2 layout (208-byte rule, 8-slot pending table), errno table, `parseFault`/`formatFault`/`matchPath`, `writeFault`/`patchFault`/counters/off |
| `src/trace.mjs` | `src/abi.rs` | `kw_trace` header, ring headers, 232-byte records, `TraceCursor` drain/close |
| `src/trap.mjs` | `src/abi.rs` | `kw_trap` v4 header/rule layout, write, matched counter, off |
| `src/chaos.mjs` `planChaos` | `src/planner.rs` | `pairCalls`, fd/path following, MATRIX, eligibility, comm selection, `countMatches`, coverage/first/spread/random selection, `pointBefore`, powerloss (last fsync point before the write), `skip`, `expectedRet`, `mode: resume|replay`, `artifact`, `point`, `fault.text`, branch ids |
| `src/chaos.mjs` report/finding | `src/report.rs` | chaos/1 `report.json` (journal/baseline/plan/summary/branches), `finding` rows, finding `chaos` header, Markdown report |
| `src/syscalls.mjs` | `src/syscalls.rs` | generated table (327 syscalls), `syscallName`/`syscallNr`, sync nr set |

`src/lib.rs` re-exports the public types.

## Compatibility evidence

Run from `/home/mei/Documents/armory/native`:

```sh
cargo test -p armory-core
cargo clippy -p armory-core --all-targets -- -D warnings
cargo fmt -p armory-core -- --check
```

* **Snapshot byte identity.** `tests/fixtures/golden.snap` is produced by
  `node_modules/unkernel`'s `encodeSnapshot` (65,878 bytes, one non-zero 64 KiB
  chunk, fractional `monotonicMs`, `devices`, `ttys`). `tests/snapshot_golden.rs`
  decodes and re-encodes it byte-for-byte. The same test, given
  `ARMORY_REAL_SNAPSHOT`, round-tripped a real 21,628,645-byte / 256 MiB Node
  snapshot from `/tmp/armory-chaos-xyeDhu` byte-for-byte.
* **Live JS cross-check.** `tests/node_snapshot.rs` runs
  `decodeSnapshot`/`encodeSnapshot` through Node when `node_modules/unkernel`
  exists (skips gracefully otherwise): Node reproduces the Rust snapshot bytes,
  and a Node-encoded snapshot decodes and re-encodes identically in Rust.
* **Planner parity.** `tests/node_planner.rs` runs the real `src/chaos.mjs`
  through Node and compares every branch/skip/checkpoint/eligible-call field for
  a synthetic trace with openat/read/write/fsync/renameat calls, across four
  plans (coverage, first, random:N, mid-run points/powerloss).
  With `ARMORY_REAL_JOURNAL` set it does the same against the 476-event journal
  from a real run. Both match exactly.
* **Real artifacts/journals.** `tests/real_data.rs` (skipped unless
  `ARMORY_REAL_*` is set) read a real 83-chunk armory/2 snapshot (256 MiB guest
  memory), a 121-chunk artifact with a 468-record trace, and a real journal
  (476 records, 2 checkpoints), and planned it identically to the JS planner.
* **Artifact round trips.** `tests/artifact_roundtrip.rs` and the unit tests
  cover inline gzip, chunked storage, base deltas (2 of 3 chunks inherited),
  chunk paths, gzip-on-disk chunks, SHA-256 verification, missing chunks,
  corrupt gzip, changed bases and chunk-count/mismatch errors.
* **ABI.** `src/abi.rs` unit tests assert `sizeof`/`offsetof` for
  `kw_fault` (header 56, pending 16, rules at 184, rule 208), `kw_trap`
  (header 16, rule 272), `kw_trace` (header 36, ring header 64, record 232),
  `kw_fault` class bits/`KW_FAULT_IO_MASK`, write/patch/read over a byte
  snapshot, counters, `skip`, park/kill flags, and `off`.

## Deliberate choices and ambiguities

* **`disks`, `devices`, `ttys` are raw JSON.** The unkernel device snapshot
  types are large and versioned; this crate does not model them yet. Keeping the
  raw JSON is what makes decode -> encode byte-identical. `ttys` is emitted only
  when present and non-empty, like JS. The decoder does *not* filter malformed
  `ttys` entries by `id` (JS keeps only entries whose `id` is a string); valid
  Node artifacts round-trip exactly.
* **Snapshot decoder strictness.** Truncated headers/chunks, out-of-range chunk
  indexes and non-page-aligned `memoryBytes` yield errors instead of JS's
  partial `Uint8Array.set` / `RangeError`. Trailing bytes are ignored, as in JS.
  Memory allocation uses `try_reserve`, so a malicious `memoryBytes` errors
  rather than aborting. `cpus` follows `decodeSnapshot` (integer > 1, else 1);
  `snapshotFacts` follows `readUInt32LE` + `parsed.cpus ?? 1` (`0` stays `0`).
* **Number formatting.** Snapshot header numbers are emitted with a
  `JSON.stringify`-compatible formatter (integral `f64`s print as `12`, not
  `12.0`; non-finite as `null`), and the decoded `monotonicMs` token is kept
  until the field changes. Byte identity is verified for real snapshots. JS and
  serde's `ryu` can still differ on extreme exponent formatting (for example
  `1e+21`); kernel monotonic milliseconds are far from that range.
* **Artifact header key order.** The Rust writer puts the caller's `meta` in a
  `serde_json::Map` (sorted), not the JS spread order; Node parses any order and
  every field name/type is unchanged. The snapshot header itself is hand-built
  in JS field order.
* **`created`** is a freshly formatted UTC ISO-8601 timestamp on write, using a
  small built-in civil-date routine rather than a date dependency.
* **armory/1.** Only read. The legacy header shape is inferred from the read
  path (`format`, `packedBytes`, `sha256`, `trace`); there is no v1 writer.
* **Base chains.** `MAX_BASE_DEPTH` is 64; JS recurses without a limit and a
  cyclic base chain would overflow the stack. Missing base chunk slots are
  reported like JS (`a chunk slot is empty and its base has none`).
* **Chunk hashes are validated** as 64 lowercase hex characters before being
  used as a path; JS simply joins the string. This prevents path traversal from
  a malformed artifact.
* **`snapshotChunks`** drops the JS `store` argument because `chunkList` never
  reads the store (JS passes it for symmetry).
* **Gzip bytes.** Compression uses flate2 level 6; the deflate stream is not
  guaranteed byte-identical to Node's zlib, but only the decompressed bytes are
  part of the format. Chunks/artifacts written by either side read in the other.
* **Journal rewrites** keep every field the struct models, in JS declaration
  order, but unknown future fields are dropped and `JSON.stringify(obj, null,
  2)` number formatting for fractional `durationMs` may differ (`85.0` vs
  `85`). Journals are read, not rewritten, by the native host at this stage.
* **`PlanOptions.at`** is `Option<u64>`: `Some(0)` is the JS default, `None`
  means the last checkpoint. `planChaos` defaults to `Some(0)`.
* **Path matching** (planner + fault rules) is implemented over UTF-8 scalar
  values; the kernel matcher is byte-oriented and the JS planner is UTF-16
  oriented. Syscall paths in practice are ASCII.
* **`parseFault` extras.** The planner rule shape does not carry JS
  `parseFault`'s `seen`/`matched` hints; the ABI writer always zeroes the
  kernel's counters exactly as `writeFault` does. `FaultOptions::default()` is
  the JS default (count 1).
* **ABI write validation order.** `writeFault` validates all comm/path lengths
  before touching guest memory (JS writes the gate off first and can leave it
  off if a later rule is invalid). The resulting guest state is the same on
  success; an invalid write here cannot leave a half-armed gate.
* **GPL boundary.** `kernel/kwtrace.h` is GPL-2.0 and is not included, copied or
  depended on. The `#[repr(C)]` layouts are an independent transcription of the
  documented host ABI (the offsets mirrored by `src/fault.mjs`, `trace.mjs`,
  `trap.mjs`); this crate stays MIT/Apache-2.0.

## Not ported (later phases)

* `runChaos` orchestration (worker threads, baseline checker, finding dedupe and
  artifact writing), `fire`, `rewind`, `replay`, `cluster`, `record`: these need
  a kernel/VM host. The pure planner, report schema and finding header they use
  are here.
* Typed unkernel `disks`/`devices`/`ttys` models.
* Journal `record`/`replay` logic beyond `clockTape` and checkpoint selection.
