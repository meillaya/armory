# Native armory: Phase 0 status

Date: 2026-12-06. Repo: `/home/mei/Documents/armory`. This is the report for
the approved native Rust/Wasmtime plan, Phase 0.

## Verified working

### The native host boots the v2 kernel to a shell

`native/crates/armory-wasm` (Wasmtime 51.0.1, Rust 1.100; the `armory` binary) loads the v2 bundle
(`kernels/kwtrace.wasm`), transforms it with plain Binaryen `wasm-opt
--asyncify` (33,048,724 B), parses the bundle's custom sections (initrd
1,895,616 B, cmdline), provides all 84 imports, and runs the kernel.

Measured (release build):

| | |
|---|---:|
| Wasmtime compile of the Asyncify bundle | **4.04 s** |
| Kernel boot to the base shell (`base ~ #`) | ~**200** task switches, **< 1 s** |
| Live tasks at the shell | 26 |
| Asyncify arena | **0xbe00000**, 64 MiB, **252** slices |
| Saved image at switch 200 | **2,112 B** (256 KiB stride) |
| First switch | `prev=0xee700 next=0x1045d80 new=1` |
| Console command | `echo hello; uname -r` -> **`hello`**, **`7.3.4+`** |

The host's imports include the 13 WASI calls (console, clock, random, the
initrd as a read-only preopened `/`), the Asyncify switch/snapshot entries, and
tested no-device stubs for every driver the base guest does not use. The
Asyncify task table (root Start/Fork, rewind, resumer, guard/cursor checks) is
the reconstructed prior-host contract. `native/artifacts/` and `target/` are
ignored; the transformed bundle is reproducible with:

```
.build/unkernel/vendor/toolchain/binaryen-version_133/bin/wasm-opt \
  --asyncify kernels/kwtrace.wasm -o native/artifacts/kwtrace-asyncify.wasm
```

### `armory-core` is green and Node-compatible

`native/crates/armory-core` (delegated to the `core` agent; reviewed) is a
pure Rust port of the format/planner/ABI layer:

- 47 unit + 11 integration tests pass; `clippy -D warnings`, `fmt --check`,
  `RUSTDOCFLAGS=-D warnings cargo doc` clean.
- Snapshot (KWSNAP1) decode -> encode is **byte-identical** both ways against
  the Node `unkernel` codec, including a real 21,628,645-byte / 256 MiB
  snapshot (free-page map included).
- Artifact (armory/2, chunks, base delta, trace) and journal reads are
  compatible; a real 121-chunk artifact with a 468-record trace and an
  83-chunk artifact were read.
- `planChaos` matches the JS planner on 4 synthetic plans and a real 476-event
  journal, including points, power-loss, resume/replay and skip counts.
- `kw_fault` v2 offsets/class/pending table are an independent transcription;
  the GPL-2.0 `kernel/kwtrace.h` was not copied.

## Native snapshot and restore work

The first snapshot/restore attempt trapped, and the cause was found: the host
copied the snapshot memory **before** instantiation, so the module's active
data segments overwrote the saved kernel state. The JS `loadSnapshot` copies
**after** instantiate. With that fixed, and with the ABI spec's empty restore
table (the kernel marks every parked task `TIF_NEVER_RUN`, so every first
switch is `isNew=1` on a fresh stack):

- **Native Asyncify snapshot**: boot to the shell, raise `IRQ_SNAPSHOT|DROP_CACHES`
  at switch 250, park, copy the 256 MiB memory + free map at
  `wasm_snapshot_point`, unwind the root with `asyncify_start_unwind`, stop
  after `stop_unwind`; the host writes `native/artifacts/native-shell.armory`
  (22 MiB snapshot, 3.1 MiB inline artifact, sha `a5113fd0...`).
- **Native restore**: `--restore-artifact native-shell.armory` starts with an
  empty task table, calls `kw_resume`, and the shell runs
  `echo native-restore; uname -r` -> `native-restore`, `7.3.4+`.
- **Existing Node artifact restore**: `/tmp/chaos-loop/snapshots/000.armory`
  (recorded by the Node/JSPI host) restores on the native Asyncify host and
  runs `echo node-artifact-restored; uname -r` -> `node-artifact-restored`,
  `7.3.4+`. The snapshots are engine-independent once the memory is copied in
  the right order; the earlier "uninitialized element" trap was this bug.
- **`armory fire`**: `armory fire <artifact.armory> -- 'echo ...; uname -r'`
  restores the artifact's snapshot (native Asyncify or Node JSPI), runs the
  command through the guest console, and prints the output. Verified on both
  artifact kinds (exit 0; `CLI-WORKS`/`7.3.4+`). The console path is the
  current `fire` transport; vsock/tty pty is the next host surface.

The ABI spec is in `native/docs/abi.md` (84 imports, WASI layouts, Asyncify
contract, snapshot/park/restore, vsock/kwtty/pty, GPL boundary, verification
ledger). It confirms the empty-table rule and the `start_unwind` stop snapshot.

## The browser and the pty protocol are in

- **Browser Asyncify host**: `web/asyncify/` (delegated) loads the 33 MB
  Asyncify kernel, decodes `armory/2`/`KWSNAP1`, copies the snapshot after
  instantiate, provides all 84 imports and the Asyncify task table, and runs
  the shell. `node web/asyncify/test-node.mjs` PASSES in **4.7 s**: boot (450
  switches), native restore, and the Node checkpoint, each running
  `echo ...; uname -r` -> `7.3.4+`. `node web/asyncify/browser-test.mjs`
  PASSES in **13.3 s** on headless Chrome 158: native, Node (through
  `/chunk`), and fresh boot all run `browser-*` + `7.3.4+`. The first
  switch matches the Wasmtime host exactly (`0xee700 -> 0x1045d80`,
  saved 5,324 B, arena 0xbe00000). `node web/asyncify/serve.mjs` serves the
  demo at http://127.0.0.1:8765/.
- **vsock/kwtty protocol**: `native/crates/armory-host-abi` (delegated; 28
  tests, clippy/fmt clean) implements the vsock state machine, the kwtty
  spawn/exec/detachable-pty protocol, the `ttys` snapshot shape, and the 9p
  mount/--put planning API. The Wasmtime glue (the five vsock imports, IRQ 6,
  the poll between guest entries, vsock/ttys in snapshots, attach on restore)
  is not wired yet; PROTOCOL.md documents it. The 9p wire server and the host
  commands are documented TODOs.

## What remains

- **Host vsock glue**: the five imports, IRQ 6, the switch/idle service,
  the `wasm_host_irqs`/`devices.vsock` restore and `armory exec` are wired.
  `armory exec <artifact>` now uses the **Node host's pty/vm.exec** (option 3):
  the same checkpoint completes the kwtty handshake there, and
  `armory exec /tmp/chaos-loop/snapshots/000.armory -- 'echo ...; uname -r'`
  returns the output and exit status (restore 261 ms, 389 ms run). `--boot`
  stays on the native host. The native kwtty path (below) is still stalled.
  The exec reaches the shell prompt (`ready=true`), starts the kwtty exec
  (`exec_key=Some(SessionKey(1))`) and queues the 44-byte vsock REQUEST
  (`rx=44 needs=true`). The guest never consumes the packet (`rx=44` repeats,
  `events=0`). `--boot` shows the same stall, so it is the native IRQ-6
  delivery into the guest's kwvsock (`wasm_host_irqs`/`do_user_interrupt`
  path), not restore-specific. The Node fire/exec handshakes on the same
  checkpoint. After the IRQ fix: the detachable pty (`ttys`) and
  `record --points`.
- **Native `armory chaos`**: the branch Session is ready (`Session::branch`:
  CoW image, fault patch, console command/checker, stop marker, finding
  snapshot); the CLI, the report, and the 200-branch fan-out are not wired.
  The console command-boundary path avoids vsock; the point/power-loss
  branches need the pty glue.
- **Native CLI**: `armory fire` (restore + console command), `serve`, then
  `record`/`chaos`. The current spike binary is the host prototype.
- **Browser Asyncify host**: the user chose "Asyncify everywhere"; native
  findings need a browser host for the Asyncify module. The current page's
  JSPI host remains for the existing Node/JSPI artifacts.
- **200-branch native chaos**: depends on vsock/pty (or a console-only
  workload) and the native CLI.

## Commands

```
cd native
cargo test --workspace                    # 58 core tests, green
cargo build --release -p armory-wasm      # armory binary
# restore an artifact and run a command (from the repo root)
./native/target/release/armory fire native/artifacts/native-shell.armory -- 'echo CLI-WORKS; uname -r'

# boot to shell and run a console command
./target/release/armory \
  --kernel artifacts/kwtrace-asyncify.wasm \
  --max-switches 1000 --wall-ms 3000 --input 'echo hello; uname -r'
# native snapshot of the shell (continue-free stop snapshot)
./target/release/armory \
  --kernel artifacts/kwtrace-asyncify.wasm \
  --snapshot artifacts/native-shell.armory --snapshot-at-switch 250 --wall-ms 6000
# restore the native snapshot and run a command
./target/release/armory \
  --kernel artifacts/kwtrace-asyncify.wasm \
  --restore-artifact artifacts/native-shell.armory --wall-ms 3000 \
  --input 'echo native-restore; uname -r'
# restore an existing Node checkpoint
./target/release/armory \
  --kernel artifacts/kwtrace-asyncify.wasm \
  --restore-artifact /tmp/chaos-loop/snapshots/000.armory --wall-ms 3000 \
  --input 'echo node-artifact-restored; uname -r'
```

Logs: `/tmp/host-boot3.log` (shell + command), `/tmp/host-restore.log` and
`/tmp/restore-plain-jitoff.log` (the trap).

## Not done yet

- Native restore, detachable pty, vsock/tty exec, 9p, distro/block.
- Native `fire`/`chaos`/`record`/`serve` CLI.
- The browser Asyncify host (if option 1).
- The 200-branch native benchmark (depends on restore).
