# unkernel host ABI for the native Rust armory host

Status: implementation-ready ABI specification for the Phase 0 Wasmtime spike.
Scope: `kernels/kwtrace.wasm` (armory's v2 kernel) as booted and restored by a
native Rust host. This document states facts and contracts; it is not a port of
the GPL kernel code. See §10 for the license boundary.

Reference host: `.build/unkernel/js/core/` (MIT), unkernel `0.3.0-261130-3ef745b`
as installed in `node_modules/unkernel`. Kernel sources: the unkernel tree under
`.build/unkernel/vendor/src/linux-wasm-kernel/` and armory's patch in `kernel/`
(both GPL; facts only here).

Markers:

- **VERIFIED**: observed in the current artifact/sources in this workspace, or
  reproduced with the surviving prior host binary.
- **UNVERIFIED**: a design requirement that has not been exercised end-to-end;
  the reason is stated.

The current artifact is a **single-CPU (UP)** kernel: its import table does not
contain `wasm_cpu_start`, `wasm_cpu_count`, `wasm_init_flag` or
`wasm_stack_drop`. The SMP branch of the JS host is out of scope until a new
kernel build adds those imports.

---

## 1. Artifact facts

### 1.1 Module

| Item | Value | Evidence |
|---|---|---|
| Path | `kernels/kwtrace.wasm` | `kernel/pin.json` |
| Size | 13,017,666 bytes | `stat` |
| SHA-256 | `a35688458657cfc228b49b436a8ea366b5505a41f138886ede099ee37074335d` | `kernel/pin.json` |
| Release | `7.3.4+`, build `#5d743f0d7257` | `linux_banner` |
| CPUs | 1 (UP) | import table; `pin.json` `"cpus":[1]` |
| Memory import | `env.memory`: min 208 pages, max 65,536 pages, 32-bit, **unshared** | binary parser, §2.1 |
| `_end` | 13,563,523 bytes (`0xcef683`) | exported global, runtime and static |
| Custom sections | `unkernel.initrd` (1,895,616 bytes), `unkernel.cmdline` (`console=hvc0 rdinit=/init`), `unkernel.datadisk` (17,653 bytes) | binary parser |
| Imports | 84: 70 `unkernel` funcs + 13 `wasi_snapshot_preview1` funcs + 1 `env` memory | §2 |
| Exports | 15 before Asyncify, 20 after | §4.2 |

The initrd is a **custom section**, not guest memory. The host extracts it and
serves it through WASI as the file `initrd` in a read-only preopened `/` (fd 3).
The kernel then copies it into guest RAM during boot.

### 1.2 Exports (before Asyncify)

**VERIFIED** by parsing the export section:

| Name | Kind | Signature / value |
|---|---|---|
| `__indirect_function_table` | table | funcref table |
| `linux_banner` | global (i64) | address `0xe1600` |
| `wasm_host_irqs` | global (i64) | address `0x3a0d80` |
| `kw_asyncify_bytes` | global (i64) | address `0x3a2140` (address of the `unsigned long` variable) |
| `kw_asyncify_arena` | global (i64) | address `0x3a2138` (address of the variable) |
| `kw_prof` | global (i64) | `0xefd80` |
| `kw_clock` | global (i64) | `0xf9d00` |
| `kw_trap` | global (i64) | `0xf7e38` |
| `kw_trace` | global (i64) | `0x139d40` |
| `kw_fault` | global (i64) | `0xf8f48` |
| `_end` | global (i64) | `0xcef683` (13,563,523) |
| `_start` | func | `() -> ()` |
| `kw_resume` | func | `() -> ()` |
| `ret_from_fork` | func | `(i64, i64) -> ()` |
| `kw_abi_version` | func | `() -> (i32)` |

All address exports are **i64 globals whose value is an address**. On the
32-bit-memory build the low 32 bits are the linear address. The host must read
the global with `Global::get` → `Val::I64` and truncate to `u32`; it must not
use the global's *index* or assume it is a function.

Two important indirections:

- `kw_asyncify_arena` and `kw_asyncify_bytes` are **addresses of variables**.
  The arena base and size are `u32` values stored at those addresses in linear
  memory, set by `kw_asyncify_arena_setup()` during boot. Read them after the
  first switch (or after `_start` has run far enough).
- `linux_banner` is an address of a NUL-terminated string. The host's
  fingerprint is `cstr(linux_banner, 512).trim()`; a snapshot restore must
  compare it exactly (`Kernel.loadSnapshot`, kernel.ts:924-940).

### 1.3 Runtime measurements

**VERIFIED** with the JS host (JSPI) on this artifact, 1 GiB memory:

- `_end` = 13,563,523; memory 1,073,741,824 bytes.
- `kw_asyncify_arena` variable address = 3,809,592; value = 1,004,535,808
  (`0x3be00000`, 958 MiB).
- `kw_asyncify_bytes` variable address = 3,809,600; value = 67,108,864
  (64 MiB).
- Boot + `uname -r` = 384 switches; 4 s after boot the base shell prompt was
  reached with 473 switches.

**VERIFIED** with the surviving prior Asyncify Rust host binary
(`native/target/release/armory-host-spike`, Wasmtime 51.0.1):

- 1 GiB memory: `host: arena 0x3be00000 (64 MiB) at the first switch, 252 slices`.
- First switch: `prev=0xee700 (976,640) next=0x104dd80 (17,096,064) new=1`,
  `saved=5324B`.
- 512 MiB memory: `host: arena 0x1be00000 (64 MiB) ... 252 slices`; first switch
  `prev=0xee700 next=0x1045d80 (17,063,296)`, `saved=5324B`. This reproduces the
  prior note "first switch at ~976640→17063296" exactly; the 1 GiB boot differs
  only in task allocation addresses.
- The same binary reached the base shell prompt with `kwvsock: no host vsock`,
  `kwfb: no host display`, `kwshm: no host shm`, `kwnet: no host network`,
  `kwinput: no host input`, `kwcam: no host camera`, `kwsnd: no host audio`.
  This is direct evidence for the minimal-boot stub set in §3.3.

The prior host binary's artifact `native/artifacts/kwtrace-asyncify.wasm` has
SHA-256 `a00d99f2d5f135bdfc3921a14db248ab5dea3ec158da3dddc83f240c4e2bfe9d`
and is **byte-identical** to a fresh
`wasm-opt kernels/kwtrace.wasm --asyncify` with Binaryen 133 in this workspace.
That pins the Asyncify input of the prior measurements.

---

## 2. Import table (all 84)

All function imports are named by the module; registration must be by
`(module, name)`, not by index. The index column is the module's function index
space (0-82) for reference. Pointer/size parameters of `wasi_*` are `i32`;
`unkernel` pointers are `i64` (the C ABI is 64-bit even though memory is
32-bit). `i64` pointers are truncated to `u32` for linear-memory access.

### 2.1 The memory import

```
env.memory : memory min=208 pages max=65536 pages, 32-bit, unshared
```

208 pages = 13,631,488 bytes. `_end` is 13,563,523, so the minimum leaves
67,965 bytes above the kernel image. The kernel sizes RAM once from
`memory.size`; the host chooses a fixed size within `[208, 65536]` pages.
Recommended Wasmtime memory:

```rust
let pages: u32 = memory_mib * 16;              // 512 MiB = 8192 pages
let ty = MemoryType::new(pages, Some(pages))?; // fixed: initial == maximum
let memory = Memory::new(&mut store, ty)?;
```

(Import subtyping only requires `host.min >= 208` and `host.max <= 65536`; a
fixed host maximum is fine. Never use a shared memory for this UP kernel.)

### 2.2 `unkernel`: switching, snapshot, console, JIT

| idx | name | signature |
|---|---|---|
| 0 | `wasm_switch_to` | `(i64, i64, i32, i32) -> (i64)` |
| 1 | `wasm_snapshot_point` | `(i32, i64, i64, i64) -> (i32)` |
| 3 | `wasm_dump_stacktrace` | `(i64, i64) -> ()` |
| 28 | `wasm_driver_console_size` | `() -> (i32)` |
| 80 | `kw_host_jit_caps` | `() -> (i32)` |
| 81 | `kw_host_jit_free` | `(i32) -> ()` |
| 82 | `kw_host_jit_compile` | `(i64, i64, i32, i32) -> (i32)` |

### 2.3 `unkernel`: framebuffer (kwfb)

| idx | name | signature |
|---|---|---|
| 16 | `wasm_driver_fb_init` | `() -> (i64)` |
| 17 | `wasm_driver_fb_mode` | `() -> (i32)` |
| 18 | `wasm_driver_fb_attach` | `(i64, i32, i32, i32, i32) -> (i32)` |

`fb_init` returns an i64 because the C prototype is `long` (64-bit ABI); the
value is 0 or a negative errno.

### 2.4 `unkernel`: virtio transport (kwvirtio)

| idx | name | signature |
|---|---|---|
| 19 | `wasm_driver_virtio_init` | `(i32) -> (i32)` |
| 20 | `wasm_driver_virtio_features` | `(i32) -> (i64)` |
| 21 | `wasm_driver_virtio_set_features` | `(i32, i64) -> (i32)` |
| 22 | `wasm_driver_virtio_config` | `(i32, i32, i64, i32, i32) -> ()` |
| 23 | `wasm_driver_virtio_status` | `(i32, i32) -> ()` |
| 24 | `wasm_driver_virtio_queue_max` | `(i32, i32) -> (i32)` |
| 25 | `wasm_driver_virtio_queue_set` | `(i32, i32, i32, i64, i64, i64) -> (i32)` |
| 26 | `wasm_driver_virtio_interrupt` | `(i32) -> (i32)` |
| 27 | `wasm_driver_virtio_notify` | `(i32, i32) -> ()` |

### 2.5 `unkernel`: serial (kwserial)

| idx | name | signature |
|---|---|---|
| 29 | `wasm_driver_serial_init` | `() -> (i32)` |
| 30 | `wasm_driver_serial_set_signals` | `(i32, i32) -> ()` |
| 31 | `wasm_driver_serial_status` | `(i32) -> (i32)` |
| 32 | `wasm_driver_serial_read` | `(i32, i64, i32) -> (i32)` |
| 33 | `wasm_driver_serial_write` | `(i32, i64, i32) -> (i32)` |
| 34 | `wasm_driver_serial_open` | `(i32) -> (i32)` |
| 35 | `wasm_driver_serial_close` | `(i32) -> ()` |
| 36 | `wasm_driver_serial_config` | `(i32, i32, i32) -> ()` |

### 2.6 `unkernel`: block (kwblk)

| idx | name | signature |
|---|---|---|
| 37 | `wasm_driver_block_info` | `(i32, i64) -> (i32)` |
| 38 | `wasm_driver_block_reap` | `() -> (i64)` |
| 39 | `wasm_driver_block_submit` | `(i64) -> (i32)` |

### 2.7 `unkernel`: shared memory (kwshm)

| idx | name | signature |
|---|---|---|
| 40 | `wasm_driver_shm_init` | `(i32) -> (i32)` |
| 41 | `wasm_driver_shm_request` | `(i64, i32) -> (i32)` |
| 42 | `wasm_driver_shm_reply` | `(i32, i32) -> ()` |
| 43 | `wasm_driver_shm_detach` | `(i32) -> ()` |
| 44 | `wasm_driver_shm_attach` | `(i32, i32, i32, i64, i64, i32) -> ()` |

### 2.8 `unkernel`: network (kwnet)

| idx | name | signature |
|---|---|---|
| 45 | `wasm_driver_net_init` | `(i64) -> (i64)` |
| 46 | `wasm_driver_net_rx_len` | `() -> (i64)` |
| 47 | `wasm_driver_net_recv` | `(i64, i64) -> (i64)` |
| 48 | `wasm_driver_net_send` | `(i64, i64) -> (i64)` |

### 2.9 `unkernel`: USB (kwusb)

| idx | name | signature |
|---|---|---|
| 49 | `wasm_driver_usb_init` | `() -> (i32)` |
| 50 | `wasm_driver_usb_port` | `(i32) -> (i32)` |
| 51 | `wasm_driver_usb_cancel` | `(i32) -> ()` |
| 52 | `wasm_driver_usb_port_op` | `(i32, i32) -> (i32)` |
| 53 | `wasm_driver_usb_reap` | `(i64, i32) -> (i32)` |
| 54 | `wasm_driver_usb_changed` | `() -> (i32)` |
| 55 | `wasm_driver_usb_submit` | `(i64) -> (i32)` |

### 2.10 `unkernel`: input (kwinput)

| idx | name | signature |
|---|---|---|
| 56 | `wasm_driver_input_init` | `() -> (i64)` |
| 57 | `wasm_driver_input_read` | `(i64, i64) -> (i64)` |
| 58 | `wasm_driver_input_state` | `(i32) -> ()` |

### 2.11 `unkernel`: camera (kwcam)

| idx | name | signature |
|---|---|---|
| 59 | `wasm_driver_camera_init` | `() -> (i64)` |
| 60 | `wasm_driver_camera_frame` | `(i64, i64, i64, i64) -> (i64)` |
| 61 | `wasm_driver_camera_stream` | `(i32, i32, i32, i32, i32, i32, i32) -> ()` |

### 2.12 `unkernel`: Bluetooth (kwbt)

| idx | name | signature |
|---|---|---|
| 62 | `wasm_driver_bt_init` | `() -> (i32)` |
| 63 | `wasm_driver_bt_status` | `() -> (i32)` |
| 64 | `wasm_driver_bt_info` | `(i32) -> (i32)` |
| 65 | `wasm_driver_bt_rx_len` | `(i32) -> (i32)` |
| 66 | `wasm_driver_bt_recv` | `(i32, i64, i32) -> (i32)` |
| 67 | `wasm_driver_bt_open` | `(i32) -> (i32)` |
| 68 | `wasm_driver_bt_close` | `(i32) -> ()` |
| 69 | `wasm_driver_bt_send` | `(i32, i64, i32) -> (i32)` |

### 2.13 `unkernel`: sound (kwsnd)

| idx | name | signature |
|---|---|---|
| 70 | `wasm_driver_sound_init` | `() -> (i64)` |
| 71 | `wasm_driver_sound_capture_event` | `(i32, i32, i32, i32) -> ()` |
| 72 | `wasm_driver_sound_event` | `(i32, i32, i32, i32) -> ()` |
| 73 | `wasm_driver_sound_read` | `(i64, i64) -> (i64)` |
| 74 | `wasm_driver_sound_write` | `(i64, i64) -> (i64)` |

### 2.14 `unkernel`: vsock (kwvsock)

| idx | name | signature |
|---|---|---|
| 75 | `wasm_driver_vsock_init` | `(i32, i32) -> (i32)` |
| 76 | `wasm_driver_vsock_send` | `(i64, i64, i32) -> (i32)` |
| 77 | `wasm_driver_vsock_rx_len` | `() -> (i32)` |
| 78 | `wasm_driver_vsock_recv` | `(i64, i32) -> (i32)` |
| 79 | `wasm_driver_vsock_keep` | `(i32, i32) -> (i32)` |

### 2.15 `wasi_snapshot_preview1` (13)

| idx | name | signature |
|---|---|---|
| 2 | `random_get` | `(i32, i32) -> (i32)` |
| 4 | `clock_time_get` | `(i32, i64, i32) -> (i32)` |
| 5 | `proc_exit` | `(i32) -> ()` |
| 6 | `fd_write` | `(i32, i32, i32, i32) -> (i32)` |
| 7 | `fd_read` | `(i32, i32, i32, i32) -> (i32)` |
| 8 | `poll_oneoff` | `(i32, i32, i32, i32) -> (i32)` |
| 9 | `sched_yield` | `() -> (i32)` |
| 10 | `args_sizes_get` | `(i32, i32) -> (i32)` |
| 11 | `args_get` | `(i32, i32) -> (i32)` |
| 12 | `fd_prestat_get` | `(i32, i32) -> (i32)` |
| 13 | `path_open` | `(i32, i32, i32, i32, i32, i64, i64, i32, i32) -> (i32)` |
| 14 | `fd_close` | `(i32) -> (i32)` |
| 15 | `fd_filestat_get` | `(i32, i32) -> (i32)` |

`arch/wasm/include/asm/wasi.h` also *declares* `fd_prestat_dir_name`, but the
current module does **not** import it (the kernel never calls it; it only checks
the prestat tag). The host does not need it for this artifact. Future kernels
may add it.

---

## 3. Essential vs optional for armory's base workflow

The base workflow in this document is:

- boot the bundled initrd with `--distro none` (`console=hvc0 rdinit=/init`);
- `record` on that base shell: `vm.exec("sh", ["-c", cmd])` over vsock/kwtty;
- `record --points`: the command runs on a **detachable pty** and is snapshotted
  mid-run, restored, and attached;
- `fire`/`chaos`: restore a `--distro none` artifact and run a command with
  `vm.exec`; `chaos` also writes the guest's fault gate before/after restore.

There is a real distinction between **boot** and **restore of an armory
artifact**:

- A bare boot spike can stub vsock (`wasm_driver_vsock_init` < 0); the surviving
  prior host did exactly this and reached the base shell.
- An armory artifact made by the JS host was snapshotted with `vsock` enabled
  (`createKernel` defaults `vsock: true`). Its `devices.vsock` is present. A
  restore that does not offer vsock fails the device check
  (`snapshotDeviceMismatch`, snapshot.ts:232-248) or, if the check is skipped,
  the kernel's restore notifier has no host transport. For `fire`/`chaos` on
  existing armory artifacts, vsock is therefore **mandatory**; for a pure
  native boot spike it is optional.

### 3.1 Essential imports

| Import | Why it is essential | Semantics |
|---|---|---|
| `wasm_switch_to` | every task switch | §4 |
| `wasm_snapshot_point` | park/snapshot, `fire`/`chaos` | §6 |
| `wasm_driver_console_size` | hvc0 tty open/poll | `(rows << 16) + cols`, 0 unknown |
| `args_sizes_get`, `args_get` | boot command line | §5 |
| `random_get` | boot entropy **and every restore** (RNG reseed) | §5 |
| `clock_time_get` | clocksource, boot and restore realtime step | §5 |
| `fd_write` | console output and panic text | §5 |
| `fd_read` | console input and initrd read | §5 |
| `poll_oneoff` | idle; boot progression | §5 |
| `sched_yield` | periodic host yield | §5 |
| `proc_exit` | poweroff/halt/restart/panic | §5 |
| `fd_prestat_get` | find the preopened `/` | §5 |
| `path_open` | open `initrd` | §5 |
| `fd_filestat_get` | initrd size/filetype | §5 |
| `fd_close` | close initrd | §5 |
| `wasm_driver_vsock_init` | restore compatibility and exec | §3.2 |
| `wasm_driver_vsock_send` | guest -> host packets | §3.2 |
| `wasm_driver_vsock_rx_len` | host -> guest queue length | §3.2 |
| `wasm_driver_vsock_recv` | host -> guest packet copy | §3.2 |
| `wasm_driver_vsock_keep` | restore notifier: keep 9p, reset others | §3.2 |
| `kw_host_jit_caps` | kwemu asks once at init and once after restore | 0 disables JIT |
| `kw_host_jit_compile` | must be linked; never called when caps is 0 | §3.3 |
| `kw_host_jit_free` | must be linked; never called when caps is 0 | §3.3 |
| `wasm_dump_stacktrace` | only `show_stack()` (panic path) | §3.3 |

`wasm_driver_console_size` returning 0 is tolerated (the hvc tty simply has no
size), but 80x24 is recommended (`(24 << 16) | 80` = 0x00180050).

### 3.2 vsock: the one non-obvious essential

The kernel's kwvsock is a virtio-vsock transport with the packets crossing host
imports. CIDs: host `2`, guest `3`. Ports used by the JS host:

| Port | Service | Direction |
|---|---|---|
| 1022 | `kwtty` (guest program pty/pipe server) | host connects to guest |
| 1020 | host commands (`kwcmd`) | guest connects to host |
| 1021 | `kwwasi` (guest WASI program runner) | guest connects to host |
| 564 | `kw9p` (guest 9p client) | guest connects to host |

For `record`/`fire`/`chaos`, port 1022 is the important one: the host initiates
a vsock connection to guest port 1022, then speaks the kwtty frame protocol
(§5.4). The kernel side is `net/vmw_vsock/kwvsock.c`; the host side is
`.build/unkernel/js/core/vsock.ts`.

Import contracts (all **non-suspending**, JS ref vsock.ts:243-295):

```text
init(guest_cid: u32, rx_max: u32) -> i32
    Offer the device. guest_cid = 3; rx_max = largest packet (44-byte header
    + payload) the guest accepts. Return 0; return < 0 for no device.
    The host records these values for snapshots (VsockSnapshot.guestCid/rxMax).

send(hdr: ptr, data: ptr, len: u32) -> i32
    One packet: 44-byte header at hdr, len payload bytes at data. The host
    must copy both during the call. 0: taken. -EAGAIN (-11): not now; the
    kernel keeps the packet queued and retries after WASM_IRQ_VSOCK.

rx_len() -> u32
    Size (header + payload) of the next queued host->guest packet, 0 if none.

recv(buf: ptr, max: u32) -> i32
    Copy the next packet into buf (at most max bytes) and dequeue it; returns
    its size. buf = 0 drops it. The host copies during the call.

keep(guest_port: u32, host_port: u32) -> i32
    After a snapshot restore: 1 = the new host has this established
    connection (9p mounts only, in the JS host); 0 = the kernel resets it
    (ECONNRESET). For a base shell with no 9p mounts, return 0 for every
    connection.
```

Packet header layout (`struct virtio_vsock_hdr`, 44 bytes, little-endian):

| Offset | Field |
|---|---|
| 0 | `src_cid` u64 |
| 8 | `dst_cid` u64 |
| 16 | `src_port` u32 |
| 20 | `dst_port` u32 |
| 24 | `len` u32 (payload length) |
| 28 | `type` u16 (1 = STREAM) |
| 30 | `op` u16 (1 REQUEST, 2 RESPONSE, 3 RST, 4 SHUTDOWN, 5 RW, 6 CREDIT_UPDATE, 7 CREDIT_REQUEST) |
| 32 | `flags` u32 (SHUTDOWN_RCV=1, SHUTDOWN_SEND=2) |
| 36 | `buf_alloc` u32 |
| 40 | `fwd_cnt` u32 |

The JS host's credit default is 256 KiB per connection; `maxPayload` starts at
16 KiB and becomes `min(rxMax - 44, 65536)` after `init`. The host must
implement virtio-vsock credit accounting (`buf_alloc`, `fwd_cnt`, the guest's
`peerBufAlloc`/`peerFwdCnt`) for `kwtty` to stream more than one window. A
simplified host that ignores credit will work for tiny commands but can stall
or corrupt a long `record`; use vsock.ts:867-1050 as the reference.

**Restore behaviour**: the kernel's park restore notifier walks every
established socket and calls `keep(guest_port, host_port)` (kwvsock.c:299-309).
The host's old connections are gone. Return 0 for tty/exec connections; the
guest's `kwtty` keeps the pty session itself (detached) and waits for ATTACH.
Return 1 only for a 9p session whose host filesystem state you actually
restored (and whose `VsockConnSnapshot` counters you adopted).

### 3.3 No-device stubs (all remaining imports)

These are the exact values the JS host / kernel probe paths expect. They are
safe for a base `--distro none` boot and for restoring an artifact with no such
device. **Every import must still be declared and linked**; Wasmtime fails
instantiation on a missing import. The values matter only where noted.

| Import(s) | No-device return / action | Evidence |
|---|---|---|
| `wasm_driver_fb_init` | `-19` (i64 `-ENODEV`); `fb_mode` 0; `fb_attach` 0 | display.ts:180-230; kwfb.c:359-365 |
| `wasm_driver_virtio_init` | `0` (device ID 0 = no device past the last); `features` 0; `set_features` `-19`; `config`/`status`/`notify` no-op; `queue_max` 0; `queue_set` `-2`; `interrupt` 0 | virtio.ts:342-410; kwvirtio.c:37,72-97,445 |
| `wasm_driver_serial_init` | `0` (or `-19`; the kernel accepts `<= 0`); all other serial calls no-op / 0 | serial.ts:364-430; kwserial.c:40,117-146,750 |
| `wasm_driver_block_info` | `-19` at dev 0 (stop probing); `block_reap` `0`; `block_submit` `-19` | block.ts:180-200; kwblk.c:88-93,333 |
| `wasm_driver_shm_init` | `-19`; `shm_request` 0; `shm_reply`/`detach`/`attach` no-op | shm.ts:266-305; kernel probe |
| `wasm_driver_net_init` | `-1` (i64, `< 0` = no network); `net_rx_len` 0; `net_recv` 0; `net_send` returns `len` | kernel.ts:759-780; kwnet.c:32-42,197 |
| `wasm_driver_usb_init` | `-19`; `usb_changed` 0; `usb_port` 0; `usb_port_op` `-19`; `usb_reap` `-19`; `usb_submit` `-19`; `usb_cancel` no-op | usb.ts:468-560; kernel probe |
| `wasm_driver_input_init` | `-19` (i64); `input_read` 0 (i64); `input_state` no-op | input.ts:278-305 |
| `wasm_driver_camera_init` | `-19` (i64); `camera_frame` 0 (i64); `camera_stream` no-op | camera.ts:351-390 |
| `wasm_driver_bt_init` | `-19`; `bt_status` 0; `bt_info` `-19`; `bt_rx_len` 0; `bt_recv` 0; `bt_open` `-19`; `bt_close` no-op; `bt_send` `-19` | bluetooth.ts:236-300 |
| `wasm_driver_sound_init` | `-19` (i64); both event funcs no-op; `sound_read`/`sound_write` 0 (i64) | sound.ts:332-380 |
| `kw_host_jit_compile` | `-1` if ever called; `kw_host_jit_free` no-op | jit.ts:289-300 |
| `kw_host_jit_caps` | `0` (JIT disabled; kwemu interprets) | jit.ts:300-320; asm/wasm.h:20-24 |
| `wasm_dump_stacktrace` | write a NUL at `buf` (or a host backtrace string) and return | kernel.ts:1131-1137; process.c:486-500 |
| `wasm_driver_console_size` | `0` (unknown) or `(rows<<16) + cols`; see §3.1 | kernel.ts:1140; hvc_wasm.c:63-66 |

Notes:

- `wasm_driver_serial_init` returning `0` vs `-19`: the kernel's condition is
  `wasm_driver_serial_init() <= 0` (kwserial.c:750), so both mean "no ports".
  JS returns `-ENODEV` when disabled; `0` is simpler and equally valid.
- `wasm_driver_virtio_init` is **not** an errno: it returns the virtio device
  ID of device `index`, or 0 once past the last offered device. A no-device
  host returns 0 for index 0 and is never asked again.
- `wasm_driver_net_init` returns a `long` (`i64`), and the kernel checks `< 0`
  (kwnet.c:197); `-1` is the JS host's "no network".
- `fb_init`, `input_init`, `sound_init`, `camera_init` are `long` (`i64`);
  returning `-19` is `-ENODEV`.

---

## 4. Asyncify switching contract

### 4.1 Building the Asyncify module

**VERIFIED**: applying plain `wasm-opt --asyncify` to the current kernel:

```sh
.build/unkernel/vendor/toolchain/binaryen-version_133/bin/wasm-opt \
    kernels/kwtrace.wasm --asyncify -o native/artifacts/kwtrace-asyncify.wasm
```

- Binaryen 133, plain pass, **not** `--all-features`. The plain output is
  33,048,724 bytes and has the same SHA-256 as the surviving prior artifact
  (`a00d99f2...`). `--all-features --asyncify` also succeeds but produces a
  different 33,048,160-byte module; it is not needed and is not what the prior
  measurements used.
- The pass adds exactly five exports and **no imports**:

| Export | Signature | Meaning |
|---|---|---|
| `asyncify_start_unwind` | `(i32) -> ()` | start unwinding; arg = data buffer |
| `asyncify_stop_unwind` | `() -> ()` | finish unwinding (state -> 0) |
| `asyncify_start_rewind` | `(i32) -> ()` | prepare to resume from a saved buffer |
| `asyncify_stop_rewind` | `() -> ()` | finish rewinding (state -> 0) |
| `asyncify_get_state` | `() -> (i32)` | 0 normal, 1 unwinding, 2 rewinding |

Function indices 15,398-15,402; total exports 20. The two Asyncify state/data
globals are appended at global indices 12 and 13; the exported kernel globals
and their addresses are unchanged.

### 4.2 Buffer format (verified with a synthetic module)

`asyncify_start_unwind(data)` and `asyncify_start_rewind(data)` take an `i32`
pointer to a **two-word header**:

```text
data[0] : u32 cursor  (absolute linear-memory address, little-endian)
data[4] : u32 end     (absolute linear-memory address, little-endian)
```

- The saved-stack area is `[data+8, end)`.
- For a **fresh unwind**, set `cursor = data + 8`, `end = slot + usable_bytes`.
  The pass writes saved locals at `cursor` and increments it.
- `start_unwind` traps (`unreachable`) if `cursor > end`.
- After the export returns, `stop_unwind()` is called; the header now holds the
  final cursor (top of the image) and the end. Do not reset it before rewind.
- To resume, call `start_rewind(data)` with the header as left by the unwind,
  then call the **same entry export** with the **same arguments**. The pass
  rewinds each frame; when it reaches the import call site it **re-enters the
  import**. The import must then call `asyncify_stop_rewind()` and return the
  real result. After the rewind completes, the cursor is back at `data+8`, so
  the buffer is reusable for the next unwind.

Synthetic-module check (Binaryen 133): a function `run(x)` calling an import
`env.sleep(x)`; the first call to `run(1)` returned 0 with cursor 1024 -> 1036;
`start_rewind` + `run(1)` re-invoked the import and returned 84; the cursor
returned to 1024. Without `stop_rewind()` inside the replayed import, the
rewind hits the transformed `unreachable`. **VERIFIED**.

### 4.3 `wasm_switch_to(prev, next, isNew, prevDead) -> i64`

Kernel side: `__switch_to()` (process.c:166-210) calls
`wasm_arch_switch(prev, next, is_new, prev_dead)`; entry.S:29-66 saves
`__stack_pointer`, sets `current = next`, and calls the import. The import's
return value is the **task that later switched back to `prev`**:

```asm
call wasm_switch_to
local.set 5              ; last
...
local.get 5
end_function
```

`last` becomes `__switch_to`'s return value; the generic `switch_to(prev, next,
last)` macro assigns it to `prev`, and `context_switch()` calls
`finish_task_switch(prev)` (include/asm-generic/switch_to.h:21-24;
kernel/sched/core.c:5729-5730). **The value must be a valid task pointer on
resume; 0 is not acceptable.** This is the key Asyncify/JSPI difference: JSPI
suspends the import and resolves the promise later; Asyncify discards the first
return and **re-calls the import on rewind**, so the host must return the
resumer from the second call.

Intended host algorithm (single-threaded scheduler):

```text
state:
  Task { slot, entry: Start | KwResume | RetFromFork, args, resumer: Option<Task> }
  tasks: Map<TaskPtr, Task>
  current: Option<TaskPtr>
  rewinding: Option<TaskPtr>
  pending: Option<{ prev, next, is_new, prev_dead }>

wasm_switch_to(prev, next, is_new, prev_dead):
  if rewinding == Some(prev):
      # This is the replayed call of prev's suspended switch.
      asyncify_stop_rewind()
      let resumer = tasks[prev].resumer.take()
      rewinding = None
      return resumer          # i64 task pointer
  # Fresh switch request.
  assert current == prev
  pending = { prev, next, is_new, prev_dead }
  asyncify_start_unwind(slot_of(prev).header)
  return 0                    # discarded by the transform

run_export(entry, args):
  # on return, the export has unwound at a switch (or trapped)
  asyncify_stop_unwind()
  let p = pending.take()
  if prev_dead: tasks.remove(p.prev); free slot
  if is_new:
      if tasks has p.next: drop its stale slot
      allocate slot for p.next
      start ret_from_fork(p.prev, p.next)     # fresh, no rewind
  else:
      let t = tasks[p.next] or fatal
      t.resumer = Some(p.prev)
      asyncify_start_rewind(t.slot.header)
      rewinding = Some(p.next)
      resume t.entry with t.args
```

Slot lifecycle:

- Allocate slot 0 for the root task (`_start` on boot, `kw_resume` on restore)
  before the first call.
- A task gets a slot on its first switch-away. `prevDead` returns after the
  unwind; free the slot then, and never rewind a dead task.
- `isNew` means `next` starts on a fresh Wasm stack (`TIF_NEVER_RUN`). If
  `next` already has a slot (it was parked/moved), **drop the old slot first**;
  the old stack will never run again. This mirrors `dropStack()` in
  kernel.ts:1166-1176.
- `isNew == 0` requires an existing suspended slot; otherwise fatal
  `switch to unknown task`.
- Exhaustion: 252 slots (64 MiB / 260 KiB). Fail loudly with the guest task
  pointer and slot count; do not overwrite a live slot.
- Task pointers can be reused after a task dies. Free on `prevDead` and drop
  the target's slot on `isNew`; this is the whole task-map safety argument.
- **Snapshot task map:** a restore must start with an **empty** task table and
  no saved Asyncify images. The kernel marks every parked task
  `TIF_NEVER_RUN` (park.c:908-917, `kw_park_mark_restored`), so each first
  switch after restore is `isNew=1` and starts a fresh stack via
  `ret_from_fork`. Reusing a host-side map from the old instance (or rewinding
  an old slot) would resume a stack that no longer exists. This is the known
  task-map risk; it is also why the snapshot does not need to save the arena.

  A host may *also* persist its own table (for diagnostics, or to carry the
  task -> slice assignment). That is not part of the ABI and must not change
  the `isNew` handling above. Storing it in the arena (for example, in slot 0)
  consumes one of the 252 slices, so capacity becomes 251 and the slot must
  never be handed to a task; the recommended Phase 0 design is not to persist
  it at all.

### 4.4 Arena

The kernel reserves the arena before the page allocator exists
(`kernel/asyncify.c`; tree copy `arch/wasm/kernel/asyncify.c`):

- `CONFIG_KW_ASYNCIFY` default y; `CONFIG_KW_ASYNCIFY_MIB` default 64 (range
  32-64). Current build: 64 MiB.
- The arena is `memblock_phys_alloc_range(bytes, 256 KiB, ...)` and reserved;
  no page allocator, slab, vmalloc or user mapping can claim it.
- Export contract: `kw_asyncify_arena` and `kw_asyncify_bytes` are symbols;
  the module's exported globals hold their **addresses**. Read:
  `arena = u32(mem[global(kw_asyncify_arena)])`,
  `bytes = u32(mem[global(kw_asyncify_bytes)])`.
- Host layout: **260 KiB per task = 256 KiB stride + 4 KiB guard**; capacity
  `floor(bytes / 260 KiB)` = **252** for 64 MiB. `Kconfig` confirms 252 slots
  and 16 KiB task stacks (the 256 KiB stride is generous).
- Slot `i`:

```text
base   = arena + i * 0x41000          # 266,240 bytes
header = base                          # [cursor, end] u32
cursor = base + 8                      # fresh unwind
end    = base + 0x40000                # 256 KiB; guard is 0x40000..0x41000
guard  = base + 0x40000 .. base + 0x41000
```

- The kernel's print at 1 GiB: `kw: asyncify arena 64 MiB at 0x3be00000
  (strides 256 KiB)`; the prior host reports the same base and `252 slices`.
- Saved images: first switch **5,324 B** (Kconfig and prior host log);
  deepest observed later **5,872 B** (Kconfig); prior host samples at
  switches 1-20 and 100/200 were 956-5,324 B, median ~1.1-1.6 KiB. The 256 KiB
  stride is 40x the typical image; overflow is a host bug or an unexpected
  kernel change.
- Check overflow after `stop_unwind`: if `cursor > end`, trap/exit with a
  clear message; the pass may already have written into the guard.

Arena base is not fixed: it depends on memory size. Measured:
1 GiB -> `0x3be00000` (958 MiB); 512 MiB -> `0x1be00000` (446 MiB). Always
read the exports; do not hard-code.

### 4.5 Snapshot point under Asyncify

`wasm_snapshot_point` is called by `kw_park_snapshot()` at the consistent point
(park.c:655-664). For a **continue** snapshot (record checkpoint, `commit`
without stop):

1. Copy the guest memory (and free map) during the call.
2. Return 0.
3. The kernel resumes every task; no Asyncify state change.

For a **stop** snapshot (`stop: true` / `snap`):

1. Copy the memory.
2. Call `asyncify_start_unwind(root_slot.header)` from inside the import.
3. Return 0; the kernel unwinds the idle stack and the entry export returns.
4. Call `asyncify_stop_unwind()` and stop the instance. Do **not** rewind.

`result != 0` means the park failed (blocker names a task): do not copy; return
0 (or -EBUSY if you had no waiter). `freeMap`/`freeBits` are only valid when
`result == 0`; see §6.1.

### 4.6 Evidence and known risks

Evidence:

- Kconfig (`.build/unkernel/vendor/src/linux-wasm-kernel/arch/wasm/Kconfig:79-103`):
  252 slots, 5,324 B first image, 5,872 B deepest later, **455 switches boot
  to a shell**.
- Surviving prior host: first switch `0xee700 -> 0x1045d80` at 512 MiB,
  `saved=5324B`, 252 slices; identical artifact hash to a fresh pass.
- The prior host strings show the intended errors: `"unknown asyncify export"`,
  `"missing asyncify export"`, `"asyncify arena exhausted"`,
  `"nested wasm_switch_to"`, `"switch from unknown task"`,
  `"switch to unknown task"`, `"host: kernel returned without a pending
  switch; stopping"`, `"the kernel has no Asyncify arena"`.

Risks (UNVERIFIED end-to-end):

- Wasmtime reentrancy: the host import must call `asyncify_start_unwind` /
  `asyncify_stop_rewind` exports from inside a host function. Wasmtime 51's
  `Caller` implements `AsContextMut`, and the API docs show calling wasm from a
  host function; this session did not execute that path. If it is blocked,
  fallback: export the Asyncify state/data globals from a patched module and
  write them directly, or use Wasmtime's `func_wrap_async` only for the
  snapshot hold (not for switch).
- The resumer return value is easy to get wrong; a wrong value corrupts
  `finish_task_switch` lists. Test by booting to the shell and comparing switch
  counts/addresses against the prior host.
- Snapshot restore must not try to rewind saved stacks; see §6.5.

---

## 5. WASI subset and exec/pty services

### 5.1 WASI layouts and errno

The kernel uses the **wasm32 preview 1 ABI** even though its C ABI is 64-bit;
all pointers/sizes are `i32`. Struct layouts (`arch/wasm/include/asm/wasi.h`;
JS implementation wasi.ts):

```rust
#[repr(C)] struct Iovec { buf: u32, buf_len: u32 }           // 8 bytes
#[repr(C)] struct Subscription {                              // 48 bytes
    userdata: u64,                                            // 0
    tag: u8,                                                  // 8 (0 clock, 1 fd_read, 2 fd_write)
    // union at 16:
    // clock: id u32 @16, timeout u64 @24, precision u64 @32, flags u16 @40
    // fd:    fd  u32 @16
}
#[repr(C)] struct Event {                                     // 32 bytes
    userdata: u64,                                            // 0
    error: u16,                                               // 8
    type_: u8,                                                // 10
    // @16 nbytes u64, @24 flags u16
}
#[repr(C)] struct Prestat { tag: u8, dir_name_len: u32 }       // 8 bytes (tag at 0, len at 4)
#[repr(C)] struct Filestat {                                  // 64 bytes
    dev: u64, ino: u64, filetype: u8, _pad: [u8;7],
    nlink: u64, size: u64, atim: u64, mtim: u64, ctim: u64
}
```

Errnos used by the host: `SUCCESS=0`, `EAGAIN=6`, `EBADF=8`, `INVAL=28`,
`NOENT=44`, `NOTDIR=54`, `NOTSUP=58`, `ROFS=69`. The kernel's own constants
(`WASI_ESUCCESS`, `WASI_EAGAIN`, `WASI_EBADF`, `WASI_EINVAL`, `WASI_ENOENT`) are
at wasi.h:26-31.

FDs: `0` stdin, `1` stdout, `2` stderr, `3` the read-only preopened `/`.

### 5.2 Per-import contract

`args_sizes_get(argc_ptr, size_ptr) -> 0`
: Write `argc` (u32) and total argv-buffer bytes including NULs (u32). The
  kernel builds `boot_command_line` from `argv[1..]` joined with spaces
  (wasi.c:265-306). Host passes `["vmlinux", cmdline]` or `["vmlinux"]`
  (kernel.ts:1292-1296). Current bundle cmdline: `console=hvc0 rdinit=/init`.

`args_get(argv_ptr, buf_ptr) -> 0`
: Write `argc` u32 pointers at `argv_ptr`, then each NUL-terminated string at
  `buf_ptr`. Host stores each argument already NUL-terminated (wasi.ts:197).

`random_get(buf, len) -> 0`
: Fill `len` bytes with OS randomness. Called at boot and **after every
  restore** by `kw_park_after_restore()` (park.c:1041-1044); two restores of
  one snapshot must not share RNG output. Do not return constant bytes.

`clock_time_get(id, precision, time_ptr) -> 0`
: Write a u64 nanosecond value. `id 0` = realtime (`SystemTime::now`), `id 1` =
  monotonic, `id 2`/`3` = process/thread CPU time (the kernel treats as
  monotonic). The kernel's clocksource is this import; it is hot. `id > 3` ->
  `EINVAL` (28). JS: realtime for 0, `(performance.now()+monoOffset)*1e6` for
  others (wasi.ts:371-385). On restore set
  `mono_offset_ms = snapshot.monotonicMs - host_monotonic_ms`; monotonic ns =
  `(host_mono_ms + offset) * 1e6`.

`fd_write(fd, iovs, n, nwritten_ptr) -> 0 | EBADF`
: Only fds 1 and 2. Read `n` iovecs (8 bytes each), copy each `[buf,buf_len]`
  from guest memory. fd 1 = console output; fd 2 = panic/stderr (the JS host
  keeps the last 4 KiB to report `proc_exit(253)`). Write total to
  `nwritten_ptr`. `fd_write` is **not** suspending.

`fd_read(fd, iovs, n, nread_ptr) -> 0 | EAGAIN | EBADF`
: fd 0 = console input; the opened initrd file fd = initrd bytes. For stdin,
  return `EAGAIN` when the input queue is empty (the kernel's
  `wasi_console_read()` treats that as "no data", wasi.c:215-234). For the
  initrd file, return the requested bytes and advance the file position; at
  EOF return 0 `nread` (the kernel then reports `-EIO`, so serve exactly the
  filestat size). Not suspending.

`poll_oneoff(in_ptr, out_ptr, nsubs, nevents_ptr) -> 0 | EINVAL`
: Read `nsubs` 48-byte subscriptions, write ready 32-byte events, write the
  event count u32 to `nevents_ptr`. The kernel uses at most 2 subscriptions:
  stdin `fd_read` (userdata `WASI_POLL_STDIN = 2`) and a monotonic clock
  (userdata `WASI_POLL_CLOCK = 1`) (wasi.c:141-192). It interprets
  `event.userdata` as those bits, not arbitrary data; echo the userdata.
  Clock: `userdata@0`, `tag@8=0`, `id@16`, `timeout@24`, `flags@40` bit 0
  absolute. Event: `userdata@0`, `error@8` u16, `type@10`, `nbytes@16` u64.
  For a clock whose deadline passed, write `type=0, error=0, nbytes=0`; for
  stdin with queued bytes, `type=1, error=0, nbytes=queued`. If nothing is
  ready, returning 0 events is a legal spurious wake.

`fd_prestat_get(fd, buf) -> 0 | EBADF`
: Preopen fd 3 only: write `tag=0` (u32 at 0) and `name_len=1` (u32 at 4) for
  `/`. The kernel loops `fd=3..66` and stops at the first `EBADF`
  (wasi.c:362-366); it only checks the tag, not the name. There is no
  `fd_prestat_dir_name` import in this module.

`path_open(dirfd, dirflags, path, path_len, oflags, rights_base, rights_inh,
fdflags, opened_fd) -> 0 | ENOENT | ROFS | NOTDIR | EBADF`
: The kernel opens `"initrd"` with `dirflags=1` (`LOOKUP_SYMLINK_FOLLOW`),
  `oflags=0`, `rights_base = FD_READ | FD_FILESTAT_GET`, `rights_inh=0`,
  `fdflags=0` (wasi.c:368-372). Return `ENOENT` if absent; `ROFS` for
  `O_CREAT|O_TRUNC` (1|8); `NOTDIR` if `O_DIRECTORY`; else allocate fd 4+,
  write it to `opened_fd`, return 0.

`fd_close(fd) -> 0 | EBADF`
: Close only a regular-file fd (the initrd). Directories/std fds -> `EBADF`.

`fd_filestat_get(fd, buf) -> 0 | EBADF`
: Zero 64 bytes, then `filetype@16=4` (regular), `nlink@24=1`, `size@32=file
  size`. The kernel reads `filetype` and `size` (wasi.c:321-355). For a
  directory fd, `filetype=3`; for std fds, `filetype=2`.

`proc_exit(code) -> ()` (no return)
: `0` poweroff, `1` halt, `2` restart, `253` panic (wasi.ts:335-344). Record
  the exit kind/code and do not return. In Wasmtime, return a trap
  (`Err(Trap)`) or set the flag and let the kernel's `unreachable` trap; the
  scheduler maps it to `ExitResult`.

`sched_yield() -> 0`
: In JSPI this suspends to the event loop; a sync Asyncify host returns 0.
  The kernel's `wasm_yield()` then probes stdin and may raise IRQ 1
  (wasi.c:252-263). A busy-loop is acceptable.

`poll_oneoff` in a sync host
: Do not block. Return ready events; if none, return 0 events (or a clock
  event) immediately. The kernel will loop in its idle path and burn CPU, but
  boot/command progress is preserved. If you want an event loop, unwind at
  `poll_oneoff`/`sched_yield` to the scheduler and rewind after servicing host
  I/O; that is a Phase 1 refinement, not required for a first boot.

### 5.3 Initrd flow (exact)

1. Host extracts custom section `unkernel.initrd` (name then payload; 1,895,616
   bytes in this artifact). The JS host also supports `unkernel.cmdline` and
   `unkernel.datadisk` (`bundledBoot`, kernel.ts:334-352).
2. Host creates `WasiHost` with `args: ["vmlinux", cmdline]` and
   `files: { initrd }`; fd 3 is a directory with that one read-only file
   (wasi.ts:199-204).
3. Kernel `wasm_load_initrd()` loops `fd=3..66`: `fd_prestat_get`; on `EBADF`
   stops; on a valid dir calls `path_open(dirfd, 1, "initrd", 6, 0,
   RIGHT_FD_READ|RIGHT_FD_FILESTAT_GET, 0, 0, &fd)`.
4. On success it calls `fd_filestat_get`; requires `filetype == 4`; reads
   `size`; `memblock_phys_alloc_range(size, PAGE_SIZE, 0, min(memory_end,
   4GiB))`; then `fd_read` in chunks until `size` bytes are read; closes the
   fd and sets `initrd_start/end` (wasi.c:321-386).
5. The initrd is **not** the rootfs disk. `rdinit=/init` runs from it. A
   `--distro` image is a separate kwblk disk (`/dev/wda`), out of scope for
   the base workflow.

If the host cannot allocate the initrd memory, return a short read (0 bytes);
the kernel logs `initrd: cannot read it` and continues to `/init` without it
(usually a failed boot). For Phase 0, allocate the guest memory large enough:
the JS host requires `initrd.length + 32 MiB` below the top; at 512 MiB it is
fine.

### 5.4 TTY / exec protocol

The host's `vm.exec()` path:

```text
vm.exec("sh", ["-c", cmd])
  -> execSubprocess(vsock, ...)          tty.ts:1072
  -> spawnSubprocess(...)                tty.ts:1056
  -> openSession(vsock, payload, opts)   tty.ts:946-1000
  -> vsock.connect(1022)                 vsock.ts:932-960
  -> send TTY_OPEN, wait TTY_OPENED
  -> write TTY_DATA / TTY_EOF; read TTY_DATA / TTY_STDERR; wait TTY_EXIT
```

Protocol constants (tty.ts:73-121):

| Constant | Value |
|---|---|
| `TTY_PORT` | 1022 |
| `TTY_VERSION` | 1 |
| `TTY_HEADER_SIZE` | 4 (`type u8, flags u8, len u16 LE`) |
| `TTY_MAX_WRITE` | 4096 (host -> guest DATA chunk) |
| `TTY_MAX_PAYLOAD` | 65535 |
| `TTY_OPEN` | 1 (guest -> host request) |
| `TTY_DATA` | 2 |
| `TTY_RESIZE` | 3 |
| `TTY_EXIT` | 4 (payload 3: how u8, code u8, core u8; how 0 exit, 1 signal) |
| `TTY_ERROR` | 5 (text; the guest refused) |
| `TTY_SIGNAL` | 6 (signal name without `SIG`, critical flag) |
| `TTY_EOF` | 7 (pipes stdin end) |
| `TTY_STDERR` | 8 (pipes only) |
| `TTY_OPENED` | 1 (host -> guest response) |

`TTY_OPEN` payload:

```text
u16 max_version (=1)
u16 rows, u16 cols, u16 xpixel, u16 ypixel       (8 bytes, rows first)
TLV*: u8 tag, u16 len, value[len]
```

Tags: `TERM=1`, `ENV=2` (`KEY=VALUE`), `ARG=3`, `CWD=4`, `PIPES=5` (empty),
`CONNECT=6` (u16 port LE), `USER=7` (name or uid; empty = default/root),
`DETACH=8` (u32 timeout ms + session id), `ATTACH=9` (session id),
`REPLAY=10` (empty). Bit `0x80` in the tag is `TTY_OPT_CRITICAL`: the guest
must understand it or reject the open. JS `encodeTtyOpen` is tty.ts:416-465;
`encodeTtyAttach` is tty.ts:467-471.

`TTY_OPENED` payload (14 bytes): `u16 version, u32 features, u32 pid, u32 pts`.
Feature bits: `PIPES=1`, `CONNECT=2`, `USER=4`, `DETACH=8`.

Exec (record) uses `PIPES`: size 0/0, no TERM unless given, `PIPES` critical,
`ARG` for `sh`, `-c`, command, `ENV` entries, `USER` empty/default. Input is
empty -> `TTY_EOF`; the host reads `TTY_DATA` stdout and `TTY_STDERR`; `TTY_EXIT`
ends. A guest without `PIPES` returns `TTY_ERROR`; map to `EREMOTE`.

Detachable pty (`record --points`) uses `DETACH` with a 32-hex session id and
timeout `max(command_timeout, 600000)` ms of guest monotonic time; the guest
keeps the session after a vsock reset. `TtySessionSnapshot` (tty.ts:220-227):

```rust
struct TtySessionSnapshot { id: String, pid: u32, pts: u32, cols: u16, rows: u16 }
```

It is added to `KernelSnapshot.ttys` at the snapshot point by
`KernelInstance` (`instance.ts:765-769` -> `ttySessions()`, tty.ts:811-815).
Only live sessions with a session id (guest advertises `TTY_FEATURE_DETACH`)
are recorded. `record --points` spawns with `detachable: true`
(`src/journal.mjs:389-420`).

Attach on restore (`attachPty`, tty.ts:1032-1054):

1. Connect to guest port 1022 (retry while kwtty is not up; 30 s default).
2. Send `TTY_OPEN` with `ATTACH` (critical, id) and `REPLAY`; size = saved
   cols/rows unless the caller passes a new size.
3. Wait for `TTY_OPENED`; it reports the resumed session's `pid` and `pts`.
   The JS reference does not hard-check them against the saved values, but
   they should match; keep the saved values for diagnostics. `EREMOTE ENOENT`
   means the session timed out or ended; `unknown critical OPEN option` means
   the guest's kwtty is older than ATTACH.
4. Read the replayed output (last 64 KiB) first. The OPEN carries the current
   size; the guest sends SIGWINCH if it differs from the pty's.
5. Attach within the detach timeout (guest monotonic ms). A session not
   attached in time is hung up by kwtty.

The host must rebuild its live-session table from `snapshot.ttys`; it does not
need the old pty file descriptors or the old vsock connection.

### 5.5 Commands and wasi-exec (optional)

These are host services the JS host offers but armory's base workflow does not
use. Implement later only if `record` needs host commands or guest wasm.

- **Host commands** (`commands.ts`): guest `kwcmd` connects to host port 1020.
  Frames use the tty 4-byte header. Guest -> host: `ARG=10` (one per argv,
  name first), `ENV=11` (`KEY=VALUE`), `START=1` payload 20 bytes
  (`u16 version, u16 ttys bits, u16 rows, u16 cols, u32 pid, u32 uid, u32 gid`,
  then cwd), `DATA=2` (stdin), `EOF=7`. Host -> guest: `STDIN=9` (read once),
  `DATA=2` (stdout), `STDERR=8`, `EXIT=4` (how/code or signal name), `ERROR=5`.
  The host links `/run/kw/bin/NAME` to `kwbox` via a kwtty exec of
  `kwbox cmd sync NAME...`. Not needed for armory.
- **WASI exec** (`wasi-exec.ts`): guest `kwwasi` connects to host port 1021 and
  sends a START frame + module; the host runs it in a worker. Snapshots reset
  the connection; programs are not part of a snapshot. Not needed for armory.

### 5.6 9p mounts (optional, `--put`)

Guest `kw9p` connects to host port 564 and mounts 9P2000.L. The host serves
files; a snapshot saves each quiet session's fids and the vsock connection
counters, and a restore adopts those connections and returns 1 from
`wasm_driver_vsock_keep` for them (`mounts.ts:276-309`). `record --put` uses
this to copy a host binary into the guest. For a base workflow without
`--put`, no 9p sessions exist and `keep` returns 0.

---

## 6. Snapshot / park / restore

### 6.1 Trigger and park flow

A host snapshot request (`Kernel.snapshot`, kernel.ts:894-920):

1. Refuse if a snapshot is in progress, or if a device holds resources
   (virtio-gpu, disks without seal). Base: none.
2. Arm a waiter; set `WASM_IRQ_SNAPSHOT` (bit 8) plus `WASM_IRQ_DROP_CACHES`
   (bit 11) if `dropCaches`; wake the kernel.
3. The kernel's IRQ handler asks `kwparkd` for a cycle (`park.c:1129-1134`).
   The cycle parks user tasks first, then kernel threads, then kwparkd, then
   the idle loop reaches the consistent point (`park.c` header and
   `kw_park_cycle()`).
4. At the consistent point the kernel calls
   `wasm_snapshot_point(0, blocker, freeMap, freeBits)` (`park.c:655-664`).
5. The host copies the memory (and free map) **during** the call and returns
   0; the kernel resumes every task (`kw_park_resume_all`).
6. `result != 0`: the park failed; `blocker` names the first task that did not
   park. Do not copy; return 0 (or -EBUSY if no waiter). JS rejects the
   snapshot with `errno -result` and the blocker name (kernel.ts:996-1010).

`dropCaches` (bit 11 with bit 8): the kernel syncs and drops clean page cache
and unused dentries/inodes before the final park; those pages become free and
are left out of the snapshot (`park.c:56-61, 507-533`). Base shell: optional;
the JS host defaults `dropCaches = stop || !!commit`.

`freeMap`/`freeBits`: `freeBits` is `max_pfn` (one bit per 4 KiB pfn); the map
is a `u8` bitmap of `ceil(freeBits/8)` bytes at `freeMap`, valid only when
`result == 0` and `freeBits > 0`. At the consistent point the kernel drains
per-CPU page lists and marks free pages (`park.c:542-569`). The host copies
all pages **except** those free pages, which are zero in the snapshot. The
`freeBytes` field is `free_pages * 4096`.

A breakpoint / `record --points` park is kernel-initiated
(`kw_park_request_snapshot`): the host arms a waiter and clears IRQ 8 so the
kernel's own cycle takes the snapshot; the same `wasm_snapshot_point` path is
used, and the host continues (return 0) after storing a checkpoint.

### 6.2 `KernelSnapshot` fields

`snapshot.ts:82-116`:

```rust
struct KernelSnapshot {
  version: 1,
  fingerprint: String,          // linux_banner, trimmed
  cpus: Option<u32>,            // absent = 1; current = 1
  memory64: bool,               // false
  memory: Vec<u8>,              // whole guest memory, free pages zero
  freeBytes: Option<u64>,
  monotonicMs: f64,             // guest monotonic clock at the snapshot
  consoleSize: u32,             // rows<<16 | cols, 0 unknown
  input: Vec<u8>,               // console input not yet read
  disks: Vec<DiskSnapshotState>,
  devices: DeviceSnapshots,
  ttys: Option<Vec<TtySessionSnapshot>>,
}
```

`DeviceSnapshots` keys: `display, input, sound, soundIn, camera, vsock, shm,
network, gpu, serial, bluetooth, usb` (each optional; `null` = driver had not
started). Base shell: `vsock = { guestCid: 3, rxMax: <u32> }` when vsock was
enabled; all other device keys absent. A restore must find each saved
"checked" device configured as saved (`DeviceKind` = display, sound, soundIn,
camera, vsock, shm, network, gpu); serial/bluetooth/usb are not checked and a
restored guest sees their old ports/controllers gone.

`VsockSnapshot` (`vsock.ts:141-153`): `guestCid`, `rxMax`, optional `mounts`.
`DiskSnapshotState`: `name`, `identity`, `gen`, optional `stamp`
(block.ts:115-129). Base: `disks = []`.

### 6.3 Encoding (the armory artifact payload)

`encodeSnapshot` (snapshot.ts:442-470) / `decodeSnapshot` (472-495):

```text
"KWSNAP1\n"                     8 bytes
u32 header_len                  LE
JSON header                    (version, fingerprint, cpus, memory64,
                                memoryBytes, freeBytes, monotonicMs,
                                consoleSize, inputBytes, chunks, disks,
                                devices, ttys if non-empty)
input bytes
repeat chunks: u32 chunk_index + 65536 bytes (only non-zero 64 KiB chunks)
```

Memory must be a whole number of 64 KiB chunks. The JSON header does **not**
contain the memory; chunk indices reconstruct it, zero elsewhere. `ttys` is
omitted when empty and filtered on decode to entries with a string `id`.

### 6.4 Restore memory and host state

The JS `loadSnapshot` (kernel.ts:924-940) is the exact model:

1. Check `version == 1`, `fingerprint` matches the host's `linux_banner`, and
   `kw_resume` exists.
2. Create a fresh instance with a memory of `snapshot.memory.len()` bytes.
   (No fallback sizes; the kernel sized RAM from that memory at boot.)
3. Instantiate: active data segments are applied to the fresh memory.
4. `restoreSnapshotMemory(dst, snapshot.memory, _end)` (snapshot.ts:411-439):
   iterate 64 KiB chunks. Copy a chunk if it is non-zero in the snapshot (or
   its used-bit is set); for each chunk that is zero in the snapshot and
   non-zero in `dst` **below `_end`**, zero it. Chunks zero on both sides stay
   untouched (uncommitted). Above `_end`, `dst` is zero from creation. This
   avoids restoring stale data-segment bytes into BSS/heap.
5. Clear `wasm_host_irqs`; if the host's console size is set and differs from
   `snapshot.consoleSize`, set bit 1 (`IRQ_CONSOLE`). (The hvc driver reads the
   new size on its next poll.)
6. Set the clock offset `mono_offset_ms = snapshot.monotonicMs - host_mono_ms`.
7. Restore device host state (`restoreDevices`, kernel.ts:976-995): for vsock,
   take `guestCid/rxMax` and call the host's `deviceReady` equivalent; for
   mounts, adopt the saved 9p connections; for absent devices, nothing. This
   happens **before** `kw_resume`; the kernel does not call driver init again.
8. Restore disks, check identity/gen/stamp; base none.
9. Start the task table empty; root task entry is `kw_resume`, slot 0.
10. Call `kw_resume` (not `_start`). `__kw_resume` (park.c:969-1021) resets
    kwemu, marks parked tasks, unparks kwparkd, starts secondary CPUs (none
    for UP), and enters the idle loop. kwparkd then steps the realtime clock
    (`clock_time_get(0)`), reseeds the RNG (`random_get`), runs the restore
    notifiers (`wasm_driver_vsock_keep` for established sockets), and unparks
    every task.
11. Send `snapshot.input` after the kernel is running (`boot()` does this at
    kernel.ts:1365).
12. Attach `snapshot.ttys` sessions within their detach timeout (§5.4).

### 6.5 What the host must rebuild

- **Memory and data-segment clearing** as above; `_end` from the fresh instance.
- **Clock offset** (`monotonicMs`) and realtime source.
- **IRQ word**: zero, then optional console bit; never carry old device bits.
- **Vsock host state**: `guestCid`, `rxMax`, listeners; old connections gone;
  `keep` answers 0 except adopted 9p sessions.
- **Console size and pending input**.
- **Detachable sessions** (`ttys`) and their attach.
- **Disks** (none for base) and their sealed generation.
- **Task table**: empty; no Asyncify stack images from the old host. After
  restore, every parked task is `TIF_NEVER_RUN` and starts on a fresh stack via
  `ret_from_fork` (`isNew=1`). Rewinding an old image would resume a dead stack.
- **JIT**: off (`kw_host_reset` drops compiled code; caps=0).
- **Device host objects**: create only those present in `devices`; base has
  vsock but no display/input/sound/camera/shm/net/gpu/serial/bt/usb.

### 6.6 Disks (not needed for base)

`snapshotSeal()` at the consistent point makes a disk's current content
durable, then records `{name, identity, gen, stamp}`; a restore refuses a disk
whose identity/gen/stamp differs (snapshot.ts:264-311; block.ts:100-129). Base
`--distro none` has no kwblk disk; `record` on the base shell also has none.
If a distro disk is used, implement kwblk (§3.3) and the seal/flush contract.

---

## 7. Trace and gates (host-read/written guest memory, not imports)

These are not in the 84 imports, but `record`/`chaos` need them. They are
exported globals whose addresses the host reads; all are in guest memory.
The host must not call into the guest for a trace record.

### 7.1 `struct kw_trace` (trace)

`kernel/kwtrace.h:43-77`; host reader `src/trace.mjs:12-38`.

Header offsets: `version@0`, `flags@4`, `only_nr@8`, `filter_tgid@12`,
`nr_rings@16`, `ring_size@20`, `rec_size@24`, `ring_stride@28`,
`rings_off@32`. Each ring at `kw_trace + rings_off + cpu*ring_stride`:
`head@0`, `dropped@4`, host-owned `tail@32`, records at `+64`. Record 232
bytes: `ts@0`, `nr@8`, `ret@16`, `args[6]@24`, `pid@72`, `tgid@76`, `cpu@80`,
`kind@82`, `flags@83`, `comm[16]@84`, `name[128]@100`.

Attach: check `version==1`, `rec_size>=232`; set each ring's `tail=head` to
skip boot records (unless restoring a kept tail); write `only_nr`, `filter_tgid`,
and `flags = 1|2` (entries + exits). Drain: read `head`, compare to `tail`,
read `(tail % ring_size)*rec_size`; update `tail=head`. The kernel publishes
`head` with release; the host is the single consumer. `src/trace.mjs:71-158`.
`record` attaches after a warm-up command so the boot's syscalls are not in
the journal (`src/journal.mjs:154-160`).

### 7.2 `struct kw_fault` (chaos)

`kernel/kwtrace.h:127-213`; host `src/fault.mjs`. Version 2; `on`, `nr_rules`,
`flags`, `rule_size` (208), `rules_off`, `pending_off`, `pending_count` (8),
`dropped`. Rules: `nr`, `skip`, `count`, `when`, `action`, `value`,
`arg_index`, `shrink`, `match`, `flags`, `class`, `seen`, `matched`,
`overflow`, `arg_value`, `comm[16]`, `path[128]`. Actions: ERR=1, SET_ARG=2,
RET=3, ZERO=4, EINTR=5, SHORT_RET=6. Flags: PARK=1, KILL=2. Classes:
OPEN=1, READ=2, WRITE=4, SYNC=8, META=16, DIR=32, NET=64, MMAP=128. The host
writes `on` last; a restored snapshot carries the gate state, and the host
patches a decoded snapshot through the same offsets (kernel/README.md:188-194).
For `chaos`, write rules before resuming; clear the gate before taking a
finding snapshot.

### 7.3 `struct kw_trap` (break/policy)

`kernel/kwtrace.h:94-108`; host `src/trap.mjs`. Version 4; 16 rules; fields
`nr`, `count`, `err`, `matched`, `path[128]`, `to[128]`; flags
`DENY_UNLISTED=1`, `PARK=2`. A matching `PARK` rule calls
`kw_park_request_snapshot()`, which is the breakpoint path used by
`record --break` and `record --points` (kernel/README.md "The gate").

### 7.4 `struct kw_clock` (replay time)

`kernel/kwtrace.h:221-239`; host `src/clock.mjs`. Version 2; modes host=0,
fixed=1, serve=2; `mono_ns`; tape of `{sec,nsec}` entries (16,384). `record`
and `replay` write it; base `fire`/`chaos` can leave it zero.

---

## 8. Host event loop and liveness (Phase 0 guidance)

A sync Asyncify host runs the guest on its own thread. Host duties that the JS
host performs from its event loop (vsock packets, console input, block
completions, snapshot IRQ, device events) must be serviced between guest
entries:

- The scheduler regains control when an entry export returns (a switch
  unwinds) or when the kernel traps/exits. That is the natural place to poll
  host I/O, raise IRQ bits, and choose the next task.
- If the guest is idle in `poll_oneoff` and the host returns immediately, the
  kernel busy-loops and the host never gets control. That is acceptable for
  boot-to-shell (the prior host did it), but `fire`/`chaos` need vsock traffic.
  Either (a) make `poll_oneoff` unwind to the scheduler when a host event is
  pending (then rewind and return ready events), or (b) keep the guest busy
  with a command that makes syscalls and rely on switches for host service.
  Option (a) is the correct long-term design; option (b) is the Phase 0
  shortcut.
- `wasm_switch_to` is the most frequent control point; poll vsock/console there
  and set `wasm_host_irqs` (OR bits) before resuming. For a console input byte,
  set bit 1; for a vsock packet, bit 6; for a block completion, bit 3.
- No atomics are needed: the memory is unshared and the guest is not running
  while the host writes. The kernel reads `wasm_host_irqs` with plain
  `READ_ONCE` on UP (irq.h:8-22; kernel.ts:553-560).
- Do not write `wasm_host_irqs` while the guest is running on the same thread;
  writes happen between entries.

---

## 9. Reference host map (JS, MIT)

| Concern | File | Lines |
|---|---|---|
| Kernel boot, imports, switch, snapshot point, restore entry | `.build/unkernel/js/core/kernel.ts` | 1128-1200, 1264-1365, 894-940, 996-1050 |
| WASI subset | `.build/unkernel/js/core/wasi.ts` | 177-536 |
| Snapshots, free map, encoding | `.build/unkernel/js/core/snapshot.ts` | 82-116, 342-495 |
| vsock protocol | `.build/unkernel/js/core/vsock.ts` | 43-128, 243-330, 867-1050 |
| tty/kwtty protocol | `.build/unkernel/js/core/tty.ts` | 73-121, 220-232, 382-480, 946-1054 |
| host commands | `.build/unkernel/js/core/commands.ts` | 39-58, 158-300 |
| WASI programs (optional) | `.build/unkernel/js/core/wasi-exec.ts` | 1-140, 487-520 |
| block device | `.build/unkernel/js/core/block.ts` | 55-130, 180-260 |
| serial | `.build/unkernel/js/core/serial.ts` | 84-110, 364-440 |
| virtio | `.build/unkernel/js/core/virtio.ts` | 32-100, 342-415 |
| JIT stub | `.build/unkernel/js/core/jit.ts` | 1-20, 289-320 |
| display/input/sound/camera/bt/usb | same dir | `imports()` at display.ts:180, input.ts:278, sound.ts:332, camera.ts:351, bluetooth.ts:236, usb.ts:468 |
| 9p mounts | `.build/unkernel/js/core/9p.ts`, `mounts.ts` | 9p.ts:64, 415; mounts.ts:276-309 |
| trace reader | `src/trace.mjs` | 12-158 |
| journal/record/points | `src/journal.mjs` | 154-160, 389-420 |

Kernel facts:

| Concern | File | Lines |
|---|---|---|
| switch import/return | `arch/wasm/kernel/entry.S` | 29-66 |
| `__switch_to` | `arch/wasm/kernel/process.c` | 166-210 |
| `_start` | `arch/wasm/kernel/head.S` | 19-40 |
| `kw_resume`, `ret_from_fork` | `arch/wasm/kernel/entry.S` | 69-92, 153-175 |
| park/snapshot/free map/restore | `arch/wasm/kernel/park.c` | 1-95, 507-664, 969-1049 |
| WASI ABI | `arch/wasm/include/asm/wasi.h` | 1-130 |
| WASI wrappers | `arch/wasm/kernel/wasi.c` | 70-386 |
| vsock ABI | `net/vmw_vsock/kwvsock.c` | 60-96, 299-350 |
| block ABI | `drivers/block/kwblk.c` | 47-95 |
| tty console | `drivers/tty/hvc/hvc_wasm.c` | 63-128, 148-166 |
| serial ABI | `drivers/tty/serial/kwserial.c` | 78-146 |
| virtio ABI | `drivers/virtio/kwvirtio.c` | 37-97, 445 |
| asyncify arena | `arch/wasm/kernel/asyncify.c` | 1-57 |
| arena Kconfig/measurements | `arch/wasm/Kconfig` | 79-103 |

---

## 10. GPL boundary and recommendation

### 10.1 What is what

| Path | License | Use |
|---|---|---|
| `kernels/*.wasm` | GPL-2.0-only (Linux kernel binary) | runtime artifact; distribute with source offer |
| `.build/unkernel/vendor/src/linux-wasm-kernel/**` | GPL-2.0-only (some files GPL-2.0-or-later) | read for facts |
| `.build/unkernel/kernel/build.sh` | GPL-2.0-or-later | build tooling |
| `.build/unkernel/kernel/patches/**` | GPL-2.0-only | patch text |
| `kernel/kwtrace.c`, `kernel/kwtrace.h`, `kernel/asyncify.c`, `kernel/asyncify.h` | GPL-2.0-only | armory's kernel patch |
| `kernel/apply.py` | armory patch tooling (no SPDX header; keep it with the GPL patch, not the host) | do not copy into host |
| `.build/unkernel/js/core/**` | MIT | host reference; copying is allowed with MIT notice |
| `.build/unkernel/kernel/tools/bundle.mjs` | MIT | bundle tool |
| `node_modules/unkernel` | `MIT AND GPL-2.0-only` (bundles kernel wasm + MIT host) | do not assume the package is all MIT |
| `native/**` source (armory) | MIT OR Apache-2.0 | host |
| `native/artifacts/*.wasm` | GPL-2.0-only (derived from the kernel) | build/runtime artifact, not host source |

### 10.2 Rule for the native host

**Do not copy kernel C text, comments, tables, or struct declarations into the
MIT/Apache host.** Facts (import names/signatures, offsets, constants, error
codes) are not copyrightable and are what this document records. A
hand-written `abi` module is the intended boundary:

- `native/crates/armory-wasm/src/abi.rs`: hand-written constants
  (`irq`, `errno`, struct offsets), `#[repr(C)]` host-side structs only where
  they describe guest memory, and a provenance comment ("derived from observed
  wasm imports and kernel ABI offsets; no GPL code copied").
- Keep `.build/unkernel/kernel/**` and `kernel/*.c/h` out of the MIT crate; if
  the repo ships them, keep them under their GPL notices and do not link them
  into the host binary.
- The Asyncify artifact is a derivative of the GPL kernel; distribute it under
  GPL-2.0 with the corresponding source (unkernel source + armory patch), and
  keep the host as a separate MIT/Apache work communicating at the ABI.
- Add a `NOTICE`/`THIRD-PARTY` entry for the kernel binary and the MIT JS
  reference; do not copy long GPL header text into source files.
- If legal certainty is required, have counsel review the "separate work"
  argument; this document is engineering guidance, not legal advice.

---

## 11. Verification ledger

### 11.1 Verified in this workspace

| Claim | Evidence |
|---|---|
| 84 imports: 70 unkernel + 13 wasi + 1 memory | binary parser; §2 |
| Exact signatures/order in §2 | binary parser; `wasm-opt --print` optional |
| memory min 208 / max 65536 / 32-bit / unshared | binary parser (`flags=1`) |
| exports/signatures/global addresses | binary parser; runtime JS host |
| `_end` 13,563,523; initrd 1,895,616; cmdline | runtime and custom sections |
| Asyncify pass adds 5 exports, 0 imports; 33,048,724 B; hash matches prior artifact | fresh `wasm-opt` + `sha256sum` |
| Asyncify buffer/rewind protocol | synthetic module with Binaryen 133 |
| Arena 64 MiB, 260 KiB slots, 252 slices | Kconfig, asyncify.c, prior host log |
| First switch `0xee700 -> 0x1045d80` at 512 MiB, 5,324 B | prior host binary |
| Prior host reaches base shell with device stubs | prior host binary log |
| WASI layouts/offsets | wasi.h, wasi.ts |
| Park/consistent point/restore entry | park.c, entry.S |
| `wasm_switch_to` return used by `finish_task_switch` | asm-generic/switch_to.h, sched/core.c |
| TTY frame/option layouts, snapshot `ttys`, attach | tty.ts, instance.ts |
| Snapshot fields/encoding/free map | snapshot.ts |
| GPL/MIT headers | SPDX headers and repo licenses |

### 11.2 UNVERIFIED / not exercised

| Item | Why |
|---|---|
| Full native Asyncify boot/restore with Wasmtime | only the prior boot binary was run; no native snapshot/restore |
| Wasmtime reentrant `Func::call` from `wasm_switch_to` | `Caller: AsContextMut` exists; not exercised here |
| `poll_oneoff` sync/event-loop policy | prior host reached shell but its exact poll strategy is not in the surviving strings |
| `wasm_snapshot_point` stop via `start_unwind` | design follows Asyncify; not run on the kernel |
| `ttys` attach after restore | protocol is verified; native attach not built |
| `keep`/restore for 9p mounts | optional, not built |
| Exact stub returns for every optional device | taken from JS/kernel probe paths, not individually tested |
| Future `fd_prestat_dir_name` import | not in this artifact |
| `kw_abi_version` value | kernel checks it itself; host need not |
| Arena base/size for other memory sizes | read from exports; measured 512/1024 MiB only |
| 455-switch exact count | Kconfig says 455; prior binary reached shell at switch #200 and hung at the prompt; a full count was not captured |

### 11.3 Top 3 risks for the Phase 0 spike

1. **Asyncify scheduler and resumer correctness.** The host import is re-called
   on rewind and must `stop_rewind` and return the task that switched back;
   `finish_task_switch` uses that value. Also the `isNew`/`prevDead` slot
   lifecycle and the 252-slot limit. A wrong resumer corrupts scheduler lists;
   a stale slot rewind resumes a dead stack. Mitigation: implement the §4.3
   scheduler, test boot-to-shell switch counts and first addresses against the
   prior host, then test one snapshot/restore.

2. **vsock + kwtty + detachable pty.** `record`/`fire`/`chaos` depend on
   `vm.exec` over guest vsock port 1022 and the tty frame protocol; restoring
   an armory artifact also requires `devices.vsock` compatibility. A boot-only
   spike can stub vsock (as the prior host did), but the approved base workflow
   cannot. The credit/RW/REQUEST state machine and the attach path are the
   largest new code surface. Mitigation: implement `VsockHost` from
   `vsock.ts:867-1050` and `kwtty` frames from `tty.ts`; first test
   `exec("true")` on a fresh boot, then a detachable pty + attach.

3. **Snapshot/restore fidelity.** The park flow, `freeMap`/`freeBits` copy,
   `restoreSnapshotMemory` data-segment clearing below `_end`, monotonic clock
   offset, IRQ word clearing, vsock `keep`, and `ttys` rebuild all have to be
   right together. A single miss can restore a machine that runs but has a
   stale page, a wrong clock, or a reset command session. Mitigation: implement
   `snap` (stop) and `fire` on a trivial command first, compare `uname -r` and
   shell output, then `record --points` + attach.

Secondary risk: host liveness while the guest busy-loops in `poll_oneoff`
(§8). If the host returns immediately from poll, it must still service vsock
between switches; otherwise `fire`/`chaos` commands can stall.

### 11.4 Phase 0 acceptance checklist

Use the surviving prior binary as the oracle until the new host matches it:

```sh
# Boot: expect the arena line, 252 slices, first switch 0xee700 ->
# 0x1045d80 at 512 MiB, saved=5324B, and a base shell prompt. The prior
# binary idles at the prompt, so bound it with timeout.
timeout 30 native/target/release/armory-host-spike \
  --kernel native/artifacts/kwtrace-asyncify.wasm \
  --memory-mib 512 --max-switches 1200
```

Then, for the new host:

1. Boot with 512 MiB and the bundled initrd; assert `linux_banner` equals the
   expected 7.3.4+ build, the arena is non-zero and 64 MiB, capacity 252, and
   the first switch addresses match the oracle.
2. Run `sh -c 'uname -r; echo ready'` through the guest console; assert
   `7.3.4+` and `ready` in the output, and no trap.
3. Snapshot with `stop`, restore into a fresh instance, and run the same
   command; assert the fingerprint matches and the output is identical.
4. `exec("true")` over vsock (requires vsock + kwtty); then a detachable pty
   with a snapshot and an attach; assert the session id/pid/pts survive.
5. Only then run `record`/`chaos` over the artifact and compare the trace
   record count and fault findings with the JS host.
