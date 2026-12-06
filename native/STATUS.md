# Native armory: Phase 0 status

Date: 2026-12-06. Repo: `/home/mei/Documents/armory`. This is the report for
the approved native Rust/Wasmtime plan, Phase 0.

## Verified working

### The native host boots the v2 kernel to a shell

`native/crates/armory-wasm` (Wasmtime 51.0.1, Rust 1.100) loads the v2 bundle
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

## Blocker: native restore of a Node `.armory` snapshot traps

The native host cannot yet restore an existing Node snapshot (checkpoint 0 of
`/tmp/chaos-loop`, and a fresh `/tmp/jitoff` recording): it reaches
`kw_resume` and traps with **`uninitialized element`**:

```
0: ... vmlinux.unstripped!ktime_get
1: ... vmlinux.unstripped!cpu_startup_entry
2: ... vmlinux.unstripped!kw_resume
```

The same artifact restores in Node (`node src/cli.mjs fire ...` -> `7.3.4+`,
exit 0). The trap happens on:

- the **Asyncify-transformed** module and the **original JSPI** module
  (`--plain`), so it is not the Asyncify transform alone;
- a snapshot recorded with `jit:false` and with the default JIT, so the JIT
  tier is not the sole cause;
- the host's `wasm_snapshot_point` returning 0 and the whole 256 MiB memory
  being copied before `kw_resume`.

Likely causes, in order of suspicion:

1. **A host-side table/global state the JS `loadSnapshot` has and the native
   host lacks.** The JS host sets `wasm_host_irqs` (0 without a console
   resize) and the monotonic offset; neither is a table. The JS `boot()`
   also runs `jit.attach` and `WebAssembly.promising(ret_from_fork)` /
   `kw_resume`; the JSPI wrapping is the important semantic: the kernel's
   `kw_resume` expects its first `wasm_switch_to` to **suspend**, and a
   synchronous native `kw_resume` does not.
2. **The JSPI snapshot's task/engine stacks.** The snapshot format has no
   `resumers` map or engine stacks (only memory, free map, mono, console,
   input, disks, devices, ttys). The JS host's `resumers` map is rebuilt only
   by running; a native host using a different suspension engine (Asyncify or
   sync) may be unable to resume the snapshot's task set. This is the
   "snapshot task map" risk from the earlier Rust-host notes.
3. **Table index/initialization differences** between the V8/Node instance
   and the Wasmtime instance (the trap is at a wasm `call_indirect` in
   `ktime_get`; the null element is not yet identified).

The next diagnostic is a side-by-side trace of the first 20 `call_indirect`
indices/table contents and the first host imports of `kw_resume` in Node vs
the native host; then either supply the missing table/global, or confirm the
engine-stack incompatibility.

## Architectural consequence

Even with the restore fixed, the **Asyncify** module's snapshots are not
necessarily loadable by the browser's current **JSPI** host: the browser page
(Chrome/Edge 137+) runs the original module under V8 JSPI. The `.armory`
artifact's snapshot format does not store the engine's stacks, so the host
that restores it must use a compatible suspension model. The options are:

1. **Asyncify everywhere**: native Rust/Wasmtime host + a browser Asyncify
   host; native-recorded artifacts open in the page; existing Node/JSPI
   artifacts stay on the existing page path. Keeps the low-level CLI goal,
   adds a browser host layer.
2. **JSPI everywhere / V8 host**: keep Node (or embed V8) as the VM host for
   compatibility; the native CLI is only an orchestrator. Loses the
   low-level goal.
3. **Standard stack-switching**: rebuild the kernel and both hosts on the
   wasm stack-switching proposal (Wasmtime 52 has `wasm_stack_switching`).
   Future-proof, largest change.

The current Phase 0 host is useful in all three: the imports, WASI, console,
bundle parser, task table and measurements are engine-building blocks.

## Commands

```
cd native
cargo test -p armory-core                 # 58 tests, green
cargo build --release -p armory-wasm      # host binary
# boot to shell and run a console command
./target/release/armory-host-spike \
  --kernel artifacts/kwtrace-asyncify.wasm \
  --max-switches 1000 --wall-ms 3000 --input 'echo hello; uname -r'
# restore an existing Node checkpoint (currently traps)
./target/release/armory-host-spike \
  --kernel artifacts/kwtrace-asyncify.wasm \
  --restore /tmp/snap-mem.bin --wall-ms 3000
```

Logs: `/tmp/host-boot3.log` (shell + command), `/tmp/host-restore.log` and
`/tmp/restore-plain-jitoff.log` (the trap).

## Not done yet

- Native restore, detachable pty, vsock/tty exec, 9p, distro/block.
- Native `fire`/`chaos`/`record`/`serve` CLI.
- The browser Asyncify host (if option 1).
- The 200-branch native benchmark (depends on restore).
