# Browser Asyncify host (prototype)

A standalone browser + Node host for armory's **Asyncify** kernel:
`native/artifacts/kwtrace-asyncify.wasm`, the v2 bundle transformed with
Binaryen's plain `wasm-opt --asyncify`. It is the JavaScript companion of
`native/crates/armory-wasm/src/main.rs` (the verified Wasmtime host): the same
84 imports, the same Asyncify task table, the same KWSNAP1 restore rules, and
the same post-instantiation memory copy.

It needs **no JSPI**, no `WebAssembly.Suspending`/`WebAssembly.promising`, and no
`SharedArrayBuffer`: every task switch is an ordinary return from the wasm
entry export. That is what lets native (`engine: "asyncify"`) artifacts open in
a normal browser tab while `web/app.mjs` keeps its JSPI host for the existing
Node/JSPI artifacts.

Status: **prototype, verified**. The Node gate and a headless Chromium gate
both boot the base shell, restore `native-shell.armory`, restore the Node/JSPI
checkpoint `/tmp/chaos-loop/snapshots/000.armory`, and run
`echo …; uname -r` on each.

| File | What it is |
|---|---|
| `host.mjs` | The host: wasm/artifact readers, the 84 imports (WASI, console, initrd, stubs), the Asyncify task table, boot/restore/run. |
| `demo.html`, `demo.mjs` | Framework-free page: boot / restore native / restore node / run command, a small ANSI-stripping terminal, machine facts, host log. |
| `serve.mjs` | Tiny static server for the demo; maps `/kwtrace-asyncify.wasm`, `/native-shell.armory`, `/node-checkpoint.armory` and `/chunk/<sha256>` to the files where they actually live. No COOP/COEP. |
| `test-node.mjs` | The required gate: runs the host in Node against the same artifacts. |
| `browser-test.mjs` | Optional extra gate: headless Chromium (Playwright cache / `CHROME_BIN`) drives the demo over CDP. |

## Run it

```sh
# required gate (Node 22+; repo root)
node web/asyncify/test-node.mjs

# the demo
node web/asyncify/serve.mjs            # http://127.0.0.1:8765/
# then click boot / restore native / restore node, type a command

# optional browser gate (finds ~/.cache/ms-playwright chromium, or $CHROME_BIN;
# prints SKIP and exits 0 when no Chromium is installed)
node web/asyncify/browser-test.mjs
```

The demo must be served over HTTP (`serve.mjs` or any static server): it
fetches the 33 MB kernel and the artifacts. With a generic static server,
make the kernel and artifacts reachable at those paths (copy or symlink them
under `web/asyncify/`, or keep `serve.mjs` as the mapping).

`serve.mjs` takes `--port` (or `$PORT`; default 8765) and these overrides:
`ARMORY_KERNEL`, `ARMORY_NATIVE_ARTIFACT`, `ARMORY_NODE_CHECKPOINT`,
`ARMORY_STORE` (the chunk store, default `~/.cache/armory`). `test-node.mjs`
reads `ARMORY_STORE` the same way.

Measured on 2026-12-06, repo root, Node 24.22.3 / Chrome for Testing 158:

```
$ node web/asyncify/test-node.mjs
test: kernel native/artifacts/kwtrace-asyncify.wasm (31.5 MiB)
test: compiled Asyncify kernel in 33-72 ms (84 imports, initrd 1895616 bytes, cmdline "console=hvc0 rdinit=/init")
boot: 450 switches, 27 tasks, arena 0xbe00000/252 slices, 256 MiB, phase paused
restore native: 111-150 switches, 27 tasks, 256 MiB, snapshot 256 MiB, phase paused
restore node: 92-95 switches, 27 tasks, 256 MiB, snapshot 256 MiB, phase paused
test: PASS in 4.6 s

$ node web/asyncify/browser-test.mjs
browser-test: native artifact restored (native)
browser-test: restored machine ran echo + uname -r
browser-test: Node checkpoint restored (node)
browser-test: Node checkpoint ran echo + uname -r
browser-test: booted from scratch (boot)
browser-test: booted machine ran echo + uname -r
browser-test: PASS                       # ~13 s wall
```

The first switch is identical to the native host's: `prev=0xee700
next=0x1045d80 new=1`, 5,324 B saved, switch #1. The browser host is not a
different scheduler that happens to boot; it is the same contract.

## Architecture

### Loading

`compileKernel(source)` accepts bytes, a URL, or a `Response`:

1. Fetch the bundle (33,048,724 B measured) with optional progress.
2. Parse the wasm binary with a small reader: import section (module, name,
   kind, type index, function signature) and the bundle's custom sections
   `unkernel.initrd` (1,895,616 B) and `unkernel.cmdline`
   (`console=hvc0 rdinit=/init`).
3. `await WebAssembly.compile(bytes)`. The async API is required: Chrome
   refuses a synchronous `new WebAssembly.Instance` on the main thread for a
   module whose code is over 8 MB (the kernel is 33 MB).
4. The compiled `WebAssembly.Module` is reusable across machines; the Node test
   compiles once and boots/restores three machines with it.

`readArtifact(source)` reads `ARMORY2\n` + JSON header + payload. Inline
snapshots are gzip (`DecompressionStream` in the browser, `node:zlib` in
Node); chunked snapshots are resolved through an injected
`readChunk(sha256)` (the Node test reads `~/.cache/armory/chunks/<sha>`, the
demo fetches `/chunk/<sha>`). The snapshot SHA-256 is checked with WebCrypto.
`armory/1` is read; `snapshot.base` (delta artifacts) is not supported yet.

### Memory and restore

`decodeSnapshot` reads the `KWSNAP1\n` header, the unread console input, and
the offsets of the non-zero 64 KiB memory chunks, without materializing a
second 256 MiB buffer. The restore path is the native host's exact order:

1. Read `memoryBytes` from the snapshot header; `pages = memoryBytes / 64 KiB`.
2. Create the imported `env.memory` (fixed `initial = maximum = pages`).
3. **Instantiate** — active data segments are applied to the fresh memory.
4. **After** instantiation, overwrite the whole memory: fill it with zero and
   copy every saved 64 KiB chunk. (Copying before instantiation is the bug
   that trapped the first native restore: the data segments clobber the saved
   kernel state. `native/STATUS.md`.)
5. Clear the `wasm_host_irqs` word (host state, not guest state).
6. Set the monotonic clock offset from `snapshot.monotonicMs`; realtime stays
   `Date.now()`.
7. Check `snapshot.fingerprint` against the live `linux_banner` and log a
   warning on mismatch (the integration should refuse the restore instead).
8. Queue the console input: the shell's cursor-position reply, then the
   optional command, then `snapshot.input` (the native host's order; the cursor
   reply is what lets the base shell's line editor stop waiting for `ESC[6n`).
9. Start with an **empty task table**, root entry `kw_resume`, and call it.
   The kernel marks every parked task `TIF_NEVER_RUN`, so the first switch of
   each task is `isNew=1` on a fresh stack (`ret_from_fork`); no old Asyncify
   image is ever rewound.

Boot is the same minus steps 1–7: `env.memory` at 256 MiB (the native
default, and the size the native artifact was taken at), `_start` as the root.

### The 84 imports

13 WASI calls, 70 `unkernel` calls (switch, snapshot point, stacktrace dump,
the JIT trio, and every driver), and the imported `env.memory`. The WASI side
is the native host's:

* **console**: `fd_write` 1/2 -> byte callbacks; `fd_read` stdin from a byte
  queue, `EAGAIN` when empty; the initrd as a read-only preopened `/`
  (`fd_prestat_get`, `path_open`, `fd_close`, `fd_filestat_get`).
* **clock**: `id 0` realtime, `id 1..3` monotonic with the snapshot offset.
  The monotonic path is the hottest import: it writes two `u32`s, no BigInt.
* **poll_oneoff**: a synchronous host cannot park the engine thread, so a
  clock subscription is always reported ready (the kernel's timer advances and
  the scheduler runs ready tasks); stdin readiness is reported only when bytes
  are queued. Allocations are avoided: the idle shell calls this millions of
  times.
* **random_get**: a xorshift64 reseed, so restores do not share RNG output.
* **proc_exit**, **sched_yield**, **args_get/args_sizes_get**: as native.

The driver stubs return `-ENODEV` for `*_init` (plus `wasm_driver_block_info`
and `wasm_driver_virtio_init`) and `0` otherwise, with the right wasm type
(`i32`/`i64`/`f32`/`f64`) taken from the parsed signature — no device is
modelled. `kw_host_jit_caps` is 0, `kw_host_jit_compile` is -1,
`kw_host_jit_free` is a no-op. `wasm_snapshot_point` reports success but does
not capture a snapshot (see Limitations).

### Asyncify task table

Slot layout matches ABI §4.4 and the native host: 64 MiB arena, 256 KiB saved
stack + 4 KiB guard per slice, 252 slices for a 256 MiB guest. The arena base
is read lazily from the **addresses** in the exported globals
`kw_asyncify_arena` / `kw_asyncify_bytes` at the first switch (the kernel sets
them during boot, after instantiation).

```
wasm_switch_to(prev, next, isNew, prevDead) -> i64
  if asyncify_get_state() == 2:          # replayed call after a rewind
      asyncify_stop_rewind()
      return tasks[current].resumer      # the task that resumed us
  assert state == 0
  first switch: current = prev; task(prev, root = Start | Resume)
  pending = { prev, next, isNew, prevDead }
  reset slice(prev): cursor = slice + 8, end = slice + 256 KiB, guard = 0xdeadbeef
  asyncify_start_unwind(slice)
  return 0                               # discarded by the transform

run loop
  call root (_start / kw_resume / ret_from_fork)
  state == 1  -> asyncify_stop_unwind()
  pending:
    prevDead -> drop prev's task, return its slice to the free pool
    isNew    -> drop the target's stale slice, allocate/reset one,
                call ret_from_fork(prev, next) on the fresh stack
    else     -> task(next).resumer = prev
                asyncify_start_rewind(task(next).slice)
                call the task's stored root
  after every switch the task's cursor and guard are checked
```

The resumer is the Asyncify/JSPI difference: JSPI suspends the import and
resolves it later; Asyncify discards the first return and re-calls the import
on rewind, so the host must return `prev` from the second call. The task stores
`resumer` before `start_rewind`, and the replayed import returns it.

Every switch returns to JS. That makes the machine **pausable**: the guest is
fully unwound between switches, so `run({maxSwitches, maxWallMs})` can stop on
either budget and the next call resumes `pending`. The demo and tests use this
to avoid the idle shell's busy polling: the base shell polls
`poll_oneoff`/`clock_time_get` continuously when idle, so the host is driven in
short chunks and pauses when the console has been quiet for two chunks.

## API

```js
import { AsyncifyHost, compileKernel, fetchBytes } from "./host.mjs";

const kernel = await compileKernel("/kwtrace-asyncify.wasm", { onProgress });
const host = new AsyncifyHost(kernel, { onStdout, onStderr, onLog });

await host.boot({ command: "echo hi; uname -r", run: false });
await host.run({ maxSwitches: 150, maxWallMs: 1200 });   // one chunk

await host.restore(artifactBytes, { command, run, readChunk });
host.sendCommand("ls /");
host.writeInput(bytes);
const report = host.report();     // mode, phase, switches, tasks, arena, snapshot, banner
host.text();                      // decoded stdout/stderr so far
host.close();
```

`run: false` prepares the machine without executing it, which is how the tests
and the demo drive it in chunks. `report().phase` is `paused`, `exited`,
`returned` or `trapped`; `paused` keeps the pending switch.

## Limitations (vs the native host, vs the JSPI page)

* **Console only.** No vsock, kwtty, detachable pty, `vm.exec`, 9p, disks or
  distro images. The base initramfs shell is the only guest.
* **No devices.** `devices` in the snapshot header is ignored; every driver
  is a no-device stub. The Node checkpoint's `vsock: {guestCid, rxMax}` is not
  recreated (the kernel does not re-init drivers on restore, so the console
  still works; `vm.exec` does not). `disks` are ignored too: boot is
  `--distro none`, and a disk-backed artifact would need kwblk + virtio.
* **No JIT** (`kw_host_jit_caps = 0`), by design for the prototype.
* **No snapshot capture.** `wasm_snapshot_point` returns 0 without saving a
  KWSNAP1 image, so this host restores artifacts but does not record them.
  Snapshot writing can reuse `src/artifact.mjs` + the native free-map logic.
* **No delta artifacts** (`snapshot.base` in armory/2): chunked artifacts are
  only read when every chunk is present inline in the header's list (no base
  chain). The Node checkpoint is such an artifact.
* **Idle CPU.** The synchronous poll cannot block the engine; the idle shell
  burns CPU until the run chunk ends. The chunked `run` API keeps the page
  responsive, but there is no true sleep/event loop (the ABI's Phase 1
  refinement).
* **Main-thread only.** The host runs on the page thread; a big machine can
  jank while a chunk executes. A worker/SharedArrayBuffer variant is future
  work.
* **Boot memory fixed at 256 MiB.** Restore allocates exactly the snapshot's
  `memoryBytes`, so larger snapshots restore if their page count is valid; the
  boot path does not expose other sizes from the demo.
* **Single CPU only.** The base artifacts are `cpus: 1`. An SMP snapshot is
  restored with a warning, but no secondary CPU instances are created.
* **Secure context for verification.** `readArtifact` verifies the snapshot
  SHA-256 with WebCrypto (`crypto.subtle`). `http://127.0.0.1` is a secure
  context; on a plain-HTTP LAN address, either serve over HTTPS or pass
  `verify: false`.
* **Advisory fingerprint check.** The prototype logs a mismatch but restores
  anyway; the page integration should refuse it (the JS `loadSnapshot`
  contract).
* **Chrome's 8 MB sync limit** is why `instantiate` is async; the host is
  otherwise synchronous. Do not switch it back to `new WebAssembly.Instance`.

## Page-integration plan

The existing page (`web/index.html`, `web/app.mjs`) keeps its JSPI host for
Node/JSPI artifacts. To add Asyncify artifacts without touching it yet:

1. **Select by the artifact header (`meta.engine`).** The native host writes
   `"engine": "asyncify"` (plus `"native": true`) into the armory/2 header;
   Node/JSPI artifacts have no `engine`. In the artifact list / `open` path
   the header is the page's meta:

   ```js
   const engine = header.engine ?? (header.native ? "asyncify" : "jspi");
   const host = engine === "asyncify" ? await openAsyncify(artifact) : await openJspi(artifact);
   ```

   Show the engine on the card ("native/asyncify" vs "jspi") and keep the
   JSPI page for `engine !== "asyncify"`.

2. **Kernel pairing.** An Asyncify artifact needs
   `kwtrace-asyncify.wasm` (33 MB), not the JSPI `unkernel.wasm`. Load it on
   first use and cache the compiled `WebAssembly.Module` per page (the host
   already supports sharing it). Serve it with `application/wasm`; the fetch
   path is a URL, so `compileKernel` works unchanged. Add a cache-busting
   kernel hash/`release` from the artifact header.

3. **Serve routes.** Extend `src/serve.mjs` with the same mappings as
   `web/asyncify/serve.mjs`: kernel URL, artifact URL, and `/chunk/<sha256>`
   for chunked artifacts. The browser's `readChunk` is then a plain fetch
   (the demo does this). Inline artifacts need only the artifact URL. No
   COOP/COEP headers are needed: there is no `SharedArrayBuffer` or JSPI.

4. **Console UI.** Reuse `web/terminal.mjs` for input/rendering. The Asyncify
   host takes raw bytes via `sendCommand`/`writeInput` and emits raw bytes via
   `onStdout`/`onStderr`; it does not use the unkernel SDK's console ring.
   Until vsock/pty lands, label the machine "console only" and keep
   `vm.exec`/`fire` disabled for it.

5. **Lifecycle.** One `AsyncifyHost` per open machine; `close()` on dispose.
   A restore is: fetch artifact (inline gzip or chunks) -> `host.restore(...,
   { run: false })` -> `run` chunks driven by a scheduler that yields to the
   page between chunks (the demo's quiet-chunk loop is a starting point).
   Boot stays `host.boot({ run: false })` + chunks. The 33 MB compile is the
   long pole; cache it and show progress.

6. **Snapshot writing (later).** Once `wasm_snapshot_point` capture is
   implemented, encode with the existing KWSNAP1 codec and write an armory/2
   header with `engine: "asyncify"`. Do not persist the Asyncify task map:
   the kernel's restored tasks are `TIF_NEVER_RUN` and must start fresh.

7. **Tests.** Keep `node web/asyncify/test-node.mjs` as the CI gate (it needs
   only the checked-out native artifacts + chunk store). Add
   `browser-test.mjs` when a Chromium is available; both were green on
   2026-12-06.

## Why the native-host parity matters

The first boot switch is identical to the Wasmtime run:
`prev=0xee700 next=0x1045d80 new=1 saved=5324B tasks=1` (native log
`/tmp/host-boot3.log`, switch #1). The arena is `0xbe00000`, 64 MiB, 252
slices; boot reaches the shell with 27 tasks. The restore path starts with an
empty table and `kw_resume`, the same as the native fix. If a change to the
host makes the first switch differ, it is wrong.

## Licensing

The host and demo are MIT OR Apache-2.0 (see the SPDX headers). No GPL kernel
source was copied. The host reads the wasm bundle at runtime — it never links
or redistributes the kernel's GPL code beyond loading the artifact the user
already has. The host reimplements the Rust host's interface
(`native/crates/armory-wasm`) from `native/docs/abi.md` and the ABI, not from
the GPL kernel tree.
