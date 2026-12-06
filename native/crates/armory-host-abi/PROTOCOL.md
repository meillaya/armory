# armory-host-abi — protocol and host integration contract

This crate is the pure Rust host layer for the guest services armory needs:
the five `wasm_driver_vsock_*` imports (kwvsock), the kwtty terminal
protocol (detachable ptys and pipes), and the 9p mount/`--put` surface. It
has no Wasmtime, network or async-runtime dependency. The native host owns
the guest memory and the event loop; this crate owns the wire formats, the
state machines, and the exact values the kernel imports expect.

The ABI facts here are transcribed from the approved `native/docs/abi.md`
§5/§7, the kernel's `net/vmw_vsock/kwvsock.c` and `guest/src/kwtty.c`, and
the MIT JavaScript reference `.build/unkernel/js/core/{vsock,tty}.ts`. Only
ABI facts are used; no GPL implementation was copied.

Status: vsock and kwtty are implemented and tested against synthetic
frames. The 9P2000.L wire server is **not implemented** (see §8). The
Wasmtime glue that calls this crate is the next step.

---

## 1. vsock (kwvsock)

### 1.1 Packet header

`struct virtio_vsock_hdr`, little-endian, 44 bytes, followed by `len`
payload bytes:

| Offset | Size | Field | Notes |
|---:|---:|---|---|
| 0 | 8 | `src_cid` | u64; host is 2, guest is 3 |
| 8 | 8 | `dst_cid` | u64 |
| 16 | 4 | `src_port` | u32 |
| 20 | 4 | `dst_port` | u32 |
| 24 | 4 | `len` | u32, payload bytes after the header |
| 28 | 2 | `type` | u16; only 1 (STREAM) |
| 30 | 2 | `op` | u16 (table below) |
| 32 | 4 | `flags` | u32; SHUTDOWN's RCV/SEND bits |
| 36 | 4 | `buf_alloc` | u32; receive window advertised by the sender |
| 40 | 4 | `fwd_cnt` | u32; bytes the sender's reader has consumed |

Operations: `REQUEST=1`, `RESPONSE=2`, `RST=3`, `SHUTDOWN=4`, `RW=5`,
`CREDIT_UPDATE=6`, `CREDIT_REQUEST=7`. Shutdown flags: `RCV=1` (sender will
receive no more), `SEND=2` (sender will send no more).

The host stores a connection as `ConnKey { local_port, remote_port }`.
Incoming packets have `dst_port = local_port` and `src_port = remote_port`.
`ConnKey::keep_key()` converts to the kernel's `(guest_port, host_port)`
argument order.

### 1.2 Import contract (exact)

All imports are non-suspending. The kernel is `kwvsock.c`.

| Import | Signature | Host call | Return |
|---|---|---|---|
| `wasm_driver_vsock_init` | `(u32 cid, u32 rx_max) -> i32` | `VsockHost::init(cid, rx_max)` | `0`, or `-19` (`-ENODEV`) if the host offers no device. The probe is recorded even when disabled. |
| `wasm_driver_vsock_send` | `(ptr hdr, ptr data, u32 len) -> i32` | `VsockHost::guest_send_from(memory, hdr, data, len)` | `0` taken, or `-11` (`-EAGAIN`) not now. Any other value is treated by the kernel as consumed. |
| `wasm_driver_vsock_rx_len` | `() -> u32` | `VsockHost::rx_len()` | Size (header + payload) of the next packet, 0 if none. |
| `wasm_driver_vsock_recv` | `(ptr buf, u32 max) -> i32` | `VsockHost::recv_into(memory, dst, max)` | Full packet size; copies at most `max` bytes. `buf = NULL` drops the packet. |
| `wasm_driver_vsock_keep` | `(u32 guest_port, u32 host_port) -> i32` | `VsockHost::keep(gp, hp)` | 1 = the restored host kept this established connection (9p only), 0 = the kernel resets it. |

The host must copy the header and payload **during** the `send` call and the
packet during the `recv` call. A malformed pointer/size is counted as a
violation and consumed with 0, so the kernel cannot wedge on a retry; the
packet contents are not processed. `guest_send_from` checks a 1 MiB safety
cap (`VsockConfig::max_guest_packet`) because the kernel's own skbs are
much smaller.

`recv_into` copies the packet from its start (header first), exactly like
the JS host. `buf = 0` in the import must be mapped to `dst = None`; offset
0 is otherwise a valid Wasmtime linear-memory offset, but the kernel always
passes `NULL` for the drop call.

### 1.3 IRQ and liveness

`WASM_IRQ_VSOCK` is bit 6 of the host IRQ word. Between guest entries
(`wasm_switch_to` returns, or the entry unwinds), the host should set bit 6
whenever `VsockHost::needs_irq()` is true (queued host-to-guest packets or a
refused guest send waiting for a retry). Clearing the bit is the kernel's
job when it services the device.

The host services vsock at switch points. A guest that busy-loops in
`poll_oneoff` without returning gives the host no chance to deliver a
packet; armory's Phase 0 shortcut is a command that keeps making syscalls.
The long-term fix (unwind at `poll_oneoff`/`sched_yield`, service host I/O,
rewind) is in `native/docs/abi.md` §8.

### 1.4 Connection state machine

```
Connecting --RESPONSE--> Established --SHUTDOWN(both) / RST--> Closed
Connecting --RST-------------------------------> Closed (event ConnectFailed, ECONNREFUSED)
Connecting --poll deadline---------------------> Closed (event ConnectFailed, ETIMEDOUT; host sends RST)
Established --close()---------------------------> Closing --guest RST/SHUTDOWN--> Closed
Closing --poll close_timeout--------------------> Closed (host sends RST; event Closed Reset)
Established --reset()---------------------------> Closed (host sends RST; event Closed Reset)
```

`VsockEvent` is the host-facing notification queue:

- `DeviceReady { guest_cid, rx_max }` — after `init`.
- `Connected` / `ConnectFailed` — host-initiated connect completion.
- `Accepted { listener, conn }` — a guest connection is waiting in
  `accept(port)`. The host answers `RESPONSE` internally before the event.
- `Data { conn, len }` — new bytes; `take_rx(conn, n)` consumes them and
  returns guest credit.
- `Shutdown { conn, recv, send }` — the guest's SHUTDOWN flags.
- `Closed { conn, how }` — `Closed`, `Reset`, `Refused`, `TimedOut`,
  `Aborted`, `KernelExited`, or `Restored`. Buffered received bytes remain
  readable until `reap_closed()`.
- `Adopted` — a 9p connection taken over after restore.

### 1.5 Listeners and pending connections

`listen(port)` accepts guest connections to host CID 2 / `port` (the JS host
uses 1020 `kwcmd`, 1021 `kwwasi`, 564 `kw9p`; armory needs 564 and 1022's
opposite direction is a guest port). Incoming `REQUEST`s are queued in the
listener's accept queue (`VsockConfig::backlog`, default 128) and answered
with `RESPONSE` immediately. If no listener exists, the backlog is full, or
the connection table is full, the host sends `RST` and counts
`conn_refused`. `accept(port)` pops the next accepted connection.

Host-initiated connects use ephemeral local ports from 49152 upward and
skip ports that are listening or already connected. `connect` returns
immediately; completion is an event and timeouts are applied by `poll`.
`ECONNREFUSED` (guest RST) and `ETIMEDOUT` are distinguishable.

### 1.6 Credit flow control

Every packet carries the sender's `buf_alloc` and `fwd_cnt`. A sender may
have at most

```
peer_buf_alloc - (tx_cnt - peer_fwd_cnt)
```

bytes in flight, with u32 wrapping like the JS host. The host:

- advertises `VsockConfig::buffer_size` (default 256 KiB) per connection;
- increments `rx_cnt` on received payload and `fwd_cnt` when
  `take_rx` gives bytes to the owner;
- sends `CREDIT_UPDATE` when the guest's window is below half and
  `fwd_cnt != sent_fwd` (the exact JS condition);
- splits host-to-guest writes by
  `min(credit, max_payload, queued)` and sends `CREDIT_REQUEST` while
  stalled. `poll(now)` re-sends every `credit_retry_ms` (default 500).
  `max_payload` starts at 16 KiB and becomes
  `min(rx_max - 44, 65536)` after `init`.

A guest that sends more payload than the host advertised is reset
(`violations++`, `RST`). Host-to-guest packets larger than `rx_max` are
rejected by `deliver`/`push_packet` rather than queued (the kernel would
drop them and every skb must stay linear).

### 1.7 Snapshot and restore

Device state (`devices.vsock`): `VsockSnapshot { guestCid, rxMax }` with
the JS JSON names.

At the snapshot point:

1. `VsockHost::save_state()` must succeed. Its blocker is
   `PacketsQueued(n)` while host-to-guest packets are queued; the host must
   let the guest drain them first (they are not part of the snapshot). It
   also reports `NoDevice`, `NotProbed` and `DeviceDown`.
2. Store the snapshot only when the device was present. `present()` says
   whether the host should write `devices.vsock`; `probed()` says whether
   the kernel actually called `init` (a driver that never started is `null`
   in `DeviceSnapshots`).
3. Take `ttys = kwtty.ttys()` (see §3.5). tty and exec connections are
   **not** kept; the kernel resets them after restore.
4. 9p only: save each quiet session's vsock counters and put its
   `(guest port, host port)` into the keep set. The base workflow has no 9p
   sessions, so the keep set is empty and every `keep` call returns 0.

Before the restored kernel runs:

1. Create `VsockHost` (it must be enabled; restoring a snapshot that has a
   vsock device on a host without one is a device mismatch).
2. `vsock.restore(&VsockRestore { device, keep })`. This sets `guestCid` and
   `rxMax` without an `init` call (the kernel does not call `init` after a
   restore), clears the host queue, closes old connections with
   `VsockClose::Restored` events, keeps listeners registered, and installs
   the keep set.
3. 9p only: `adopt(&VsockConnSnapshot)` for each saved quiet session before
   the kernel asks `keep`; `adopt` also adds its `KeepKey`.
4. After `kw_resume`, the kernel walks established sockets and calls
   `keep(guest_local_port, host_remote_port)`; the host answers from the
   installed keep set. tty connections are not established on the restored
   kernel, so they get reset and the guest's kwtty detaches the pty.
5. Create a fresh `KwttyHost` and, once the guest runs, call
   `attach(&mut vsock, &saved_tty, &AttachOptions::default(), now)` for each
   saved `ttys` record. The attach retries while kwtty is not up yet.

The host does not need old pty file descriptors or the old vsock
connection. A session left detached is hung up by the guest after
`DETACH`'s timeout (default 60 s of guest monotonic time; `record --points`
uses `max(timeout, 600000)`).

### 1.8 vsock errors

`VsockErrorCode` names mirror the JS SDK: `EINVAL`, `EPROTO`,
`EADDRINUSE`, `ECONNREFUSED`, `ETIMEDOUT`, `ECONNABORTED`, `ECONNRESET`,
`EPIPE`, `ENODEV`, `ENOTCONN`, `ENOBUFS`, `EMSGSIZE`. The guest-facing
imports use the kernel's `-EAGAIN` (`-11`) and `-ENODEV` (`-19`) only.

---

## 2. kwtty session layer

### 2.1 Frames

Both directions:

```
u8 type | u8 flags | u16 length (LE) | payload[length]
```

Flag bit 0 (`TTY_FLAG_CRITICAL`): a receiver that does not know the type
must fail the session. Option tag bit `0x80` is the same rule for `OPEN`
options.

Host → guest:

| Type | Name | Payload |
|---:|---|---|
| 1 | `OPEN` | see below; first frame, once |
| 2 | `DATA` | at most 4096 bytes; zero length is a no-op |
| 3 | `RESIZE` | `u16 rows, u16 cols, u16 xpixel, u16 ypixel` |
| 6 | `SIGNAL` | critical; signal name without `SIG` |
| 7 | `EOF` | empty; pipes only, closes the program's stdin |

Guest → host:

| Type | Name | Payload |
|---:|---|---|
| 1 | `OPENED` | 14 bytes: `u16 version, u32 features, u32 pid, u32 pts` |
| 2 | `DATA` | pty output or pipe stdout |
| 4 | `EXIT` | 3 bytes: `u8 how` (0 exit, 1 signal), `u8 code`, `u8 core_dumped` |
| 5 | `ERROR` | UTF-8 message; the guest closes after it |
| 8 | `STDERR` | pipes only |

`pts` is `0xffffffff` for pipes. `OPENED` version must be 1..=1; a second
`OPENED`, `DATA`/`EXIT` before `OPENED`, or an unknown critical frame is a
protocol error.

### 2.2 `OPEN` payload and options

```
u16 max_version (=1)
u16 rows, u16 cols, u16 xpixel, u16 ypixel      (rows first)
TLV*: u8 tag, u16 len, value[len]
```

| Tag | Name | Value | Critical |
|---:|---|---|---|
| 1 | `TERM` | printable ASCII, 1..=64 bytes | no |
| 2 | `ENV` | `KEY=VALUE`, repeatable | no |
| 3 | `ARG` | one per argument, program first | yes |
| 4 | `CWD` | absolute or relative guest path | yes |
| 5 | `PIPES` | empty | yes |
| 6 | `CONNECT` | u16 TCP port | yes (not implemented here) |
| 7 | `USER` | name or decimal uid; empty = default | only for non-root/non-default |
| 8 | `DETACH` | `u32 timeout ms` + session id | no |
| 9 | `ATTACH` | session id | yes |
| 10 | `REPLAY` | empty; with `ATTACH` | no |

The host sends options in the order TERM, ENV, ARG, CWD, PIPES, USER,
DETACH (the JS order). `USER` is always sent (empty for the guest's
default). `TERM` defaults to `xterm-256color` on a pty; on pipes it is sent
only when requested. `PIPES` sends 0/0 for the size. A session id is 1..=64
of `A-Z a-z 0-9 . _ -`; the host should generate a random 128-bit id (32
hex digits).

`OPENED` features: bit 0 `PIPES|EOF|STDERR`, bit 1 `CONNECT`, bit 2 `USER`,
bit 3 `DETACH|ATTACH|REPLAY`.

### 2.3 Host API and session states

`KwttyHost` is a factory and state machine on a `VsockHost`:

```rust
let key = kwtty.spawn(&mut vsock, &SpawnRequest::new("sh").arg("-c").arg("id"), now)?;
let key = kwtty.exec(&mut vsock, &ExecRequest::new("cat").input(b"hi"), now)?;
let key = kwtty.attach(&mut vsock, &saved_tty, &AttachOptions::default(), now)?;
```

`spawn`/`exec`/`attach` validate and encode, initiate the vsock connect and
return a `SessionKey` immediately. The handshake is completed by
`KwttyHost::poll(&mut vsock, now_ms)`, which also applies the overall open
timeout and retries `ECONNREFUSED` every 100 ms (`KwttyConfig::
retry_interval_ms`). `exec` uses pipes, feeds `input` after `OPENED`, sends
`EOF`, and collects stdout/stderr up to `max_buffer` per stream; exceeding
it sends `SIGNAL KILL` and fails the result with `ENOBUFS`.

Session states:

```
Opening --OPENED--> Open --EXIT--> Ended(Exit|Signal)
Opening --ERROR / EPROTO / timeout / reset--> Failed(ETIMEDOUT|EREMOTE|EPROTO|ECONNRESET|ECONNABORTED)
Open --ERROR / unknown critical--> Failed
Open --host close--> Ended(Closed)
Open --reset/EOF without EXIT / kernel exit / snapshot restore--> Ended(Lost)
```

`KwttyEvent` reports `Opened`, `Exited`, `Failed`, and `AttachMismatch`.
Output is taken with `TtySession::take_stdout` / `take_stderr` (one frame
payload per chunk) or `drain_stdout` / `drain_stderr`. For a pty, stdout is
the pty output. For pipes, stdout and stderr are separate.

`KwttyHost::poll` visits the vsock event queue but handles only events whose
connection belongs to a kwtty session; the others are put back at the front
of the queue in order. A host with several vsock consumers (kwtty plus a
future 9p server, or raw listeners) can instead drain the queue itself and
call `KwttyHost::handle_event(&mut vsock, &event, now)` for each event,
which returns false for events that are not kwtty's. `poll` also reaps only
its own closed connections, not every connection in the host.

**Output backpressure:** for `spawn`, the host stops reading the vsock
connection once the session has `KwttyConfig::max_session_buffer` bytes
queued (8 MiB default), so the guest blocks on vsock credit. Drain the
output to make progress. For `exec`, reading continues to `EXIT` so the
process is reaped, but bytes beyond `max_buffer` are dropped.

**Close semantics:** the JS SDK delays `ended` until its output reader has
consumed everything before `EXIT`. This crate records the end as soon as
`EXIT` is parsed; the earlier output is still queued in order. This
difference is deliberate: a synchronous host that waits for `ended` before
draining would deadlock.

### 2.4 Detachable sessions and `ttys`

`SpawnRequest::detach(DetachRequest::new(id))` adds `DETACH` (timeout 0 =
the guest's 60 s). If the guest's `OPENED` lacks `TTY_FEATURE_DETACH`, the
session is ordinary and `session_id()` is `None`.

`TtySessionSnapshot` is the JS `TtySessionSnapshot`:

```json
{"id":"<hex>","pid":123,"pts":4,"cols":80,"rows":24}
```

`KwttyHost::ttys()` returns the live detachable sessions in key order; that
vector is the snapshot's `ttys` field. `resize` updates the recorded
cols/rows. Ended sessions are not listed.

`attach` sends `ATTACH` (critical) and `REPLAY` (default true) with the
current size (default the saved cols/rows, else 80x24). It resumes the same
pid/pts; a pid/pts mismatch is an `AttachMismatch` event, not an error. The
guest's `ERROR "ENOENT: ..."` and `"unknown critical OPEN option"` map to
`KwttyErrorCode::NoEntry` (the JS `ENOENT`). Attach within the detach
timeout; after that the guest hangs the session up.

`TTY_DETACH_TIMEOUT_MS` (60000) is the guest default; `record --points`
passes `max(command_timeout, 600000)` explicitly.

### 2.5 Errors

`KwttyErrorCode`: `ETIMEDOUT`, `EPROTO`, `EREMOTE`, `ECONNREFUSED`,
`ABORTED`, `ECONNRESET`, `ECONNABORTED`, `EPIPE`, `ENODEV`, `ENOENT`,
`ENOBUFS`, `EINVAL`. `KwttyError` has `code` and `message`; `Display`
prefixes `kwtty:`.

---

## 3. Host integration

### 3.1 Guest memory adapter

Implement `GuestMemory` over Wasmtime's linear memory. The trait only needs
bounded copies (no allocation, no growth):

```rust
struct WasmMemory<'a> {
    memory: &'a wasmtime::Memory,
    store: &'a mut wasmtime::Store<HostState>,
}

impl armory_host_abi::GuestMemory for WasmMemory<'_> {
    fn read(&self, offset: u32, dst: &mut [u8]) -> bool {
        self.memory.read(&*self.store, offset as usize, dst).is_ok()
    }
    fn write(&mut self, offset: u32, src: &[u8]) -> bool {
        self.memory.write(&mut *self.store, offset as usize, src).is_ok()
    }
}
```

Borrowing both the memory handle and the store mutably in one adapter is
awkward in Wasmtime; the host can instead implement `GuestMemory` on a
small struct holding raw offsets and use `Caller`'s context for the copy, or
use the built-in `GuestMemoryFns::new(read_closure, write_closure)`
adapter. The crate only requires the two methods.

### 3.2 Import wiring

```text
init(cid, rx_max)        -> vsock.init(cid, rx_max)
send(hdr, data, len)     -> vsock.guest_send_from(&mem, hdr, data, len)
rx_len()                 -> vsock.rx_len() as i32
recv(buf, max)           -> vsock.recv_into(&mut mem, (buf != 0).then_some(buf), max)
keep(gp, hp)             -> vsock.keep(gp, hp)
```

The import signatures use `i32`/`i64` registers even though the guest is
wasm32: cast CIDs, ports and sizes to `u32`, and pointers to `u32` offsets
(the module's linear memory is 32-bit). A `send`/`recv` pointer that does
not fit the guest memory is a host bug, not a guest retry condition.

Always declare all five imports, even when the device is disabled (`init`
returns -19). `init` must be callable once; the kernel probes at module
init.

After every guest entry (or before resuming it), do:

```text
vsock.poll(now_ms);
let tty_events = kwtty.poll(&mut vsock, now_ms);
// drain tty_events, session output, exec results
if vsock.needs_irq() { set_irq_bit(6); }
```

`now_ms` is a monotonic millisecond clock. After a restore, use the guest's
continued monotonic clock (`snapshot.monotonicMs + host elapsed`) so detach
timeouts and connect timeouts line up; no `Instant` is read inside the crate.

### 3.3 Snapshot point

```text
let vsock_state = if vsock.present() { Some(vsock.save_state()?) } else { None };
let ttys = kwtty.ttys();
// write devices.vsock = vsock_state, ttys if non-empty
```

`save_state()` fails while host-to-guest packets are queued. The host's
snapshot path must retry or let the guest drain them; do not drop them
silently. `ttys` is captured at the same consistent point. tty sessions
still open end with `PtyEnd::Lost` on the stopped host; their guest-side
sessions live on in the snapshot.

### 3.4 Restore

```text
let mut vsock = VsockHost::with_config(config);
vsock.restore(&VsockRestore { device: snapshot.devices.vsock, keep })?;
// 9p only: for each saved quiet session, vsock.adopt(&saved_conn)?;
let mut kwtty = KwttyHost::new();
// instantiate, copy memory, kw_resume
for saved in snapshot.ttys {
    let key = kwtty.attach(&mut vsock, &saved, &AttachOptions::default(), now)?;
}
```

`restore` does not call `init`; it takes the saved CID/rxMax. The kernel
calls `keep` itself for established sockets after the restore. Do not
return 1 for a tty connection: this host has no connection state for it,
and the guest's kwtty detaches the pty only because the kernel resets it.

Device presence rule: if `devices.vsock` is present, the host must have
enabled the device; if it is `null`/absent, create no device. The base
shell always has vsock when enabled. `VsockHost::present()` is the
"enabled" check; `probed()` records whether the kernel called `init`.

### 3.5 Clock and liveness

- Pass wall/monotonic milliseconds to every `poll`; values must not go
  backwards.
- If the host blocks waiting for an `exec` result without polling, the guest
  never gets its input and the call deadlocks. Poll the state machine from
  the switch/entry loop.
- The JS host services vsock in its event loop. The sync host services it at
  switch points; a guest that spins in `poll_oneoff` starves the host. See
  `native/docs/abi.md` §8 for the unwind-at-poll_oneoff refinement.

---

## 4. 9p status

The 9P2000.L wire server is **not implemented** in this crate. `ninep` only
provides:

- `P9_PORT` 564, `P9_MSIZE` 128 KiB, `P9_VERSION` `"9P2000.L"`;
- `MountSpec`: normalized guest path, read-only flag, request timeout, and
  the guest argv (`/usr/bin/kwbox 9p EXPORT PATH [ro]`) and `umount` argv;
- `PutSpec`: `--put HOSTFILE:GUESTPATH[:MODE]` parsing and the
  mount/`mkdir -p`/`cp`/`chmod` plan used by `record --put`;
- `NinepConfig`: mounts, puts and export names.

A future server should:

1. `vsock.listen(564)` and accept the guest's `kw9p` connection;
2. implement `Tversion`, `Tattach`, `Twalk`, `Tlopen`, `Tread`, `Twrite`,
   `Treaddir`, `Tclunk` (and the rest of 9P2000.L) with fids;
3. at a snapshot point, save each quiet session's fids and the
   `VsockConnSnapshot` counters, and call `vsock.adopt` on restore;
4. add each adopted `(guest_port, host_port)` to `keep` so the kernel's
   `wasm_driver_vsock_keep` returns 1.

Until then, `record --put` cannot run, and a base workflow without `--put`
has no 9p sessions; `keep` returns 0 for every socket, exactly as the ABI
requires.

---

## 5. Verification ledger

Synthetic tests in `tests/` (28 total):

- `tests/vsock.rs`: header layout/round-trip; init and `keep`; exact
  `recv` copy/drop and partial buffers; guest listener accept, data,
  shutdown; host connect, credit splitting, CREDIT_REQUEST, RST; `-EAGAIN`
  and queue limits; `guest_send_from`; connect/close timeouts; snapshot,
  restore, keep and adopt; credit violation; kernel shutdown.
- `tests/tty.rs`: exact `OPEN` bytes; split/coalesced frames; `OPENED`
  parsing; output chunk boundaries; exec input/EOF/output; resize and signal
  ordering; pipes stdin/EOF; detach + `ttys` + snapshot restore + attach +
  replay; attach pid/pts mismatch and ENOENT; opening timeout and 100 ms
  retry; lost sessions; protocol errors; multiple independent sessions;
  exec `ENOBUFS`; bad options before connect; foreign vsock events left for
  another consumer.
- `tests/ninep.rs`: path normalization, mount/unmount argv, `--put` parsing
  and copy plan, config serialization.

**Verified in this workspace:** the wire formats and state machines above,
against synthetic guest packets and frames; `cargo test`, `cargo fmt
--check`, `cargo clippy --all-targets -D warnings`, and `cargo doc
-D warnings` are clean.

**UNVERIFIED / not yet exercised:**

- The Wasmtime glue and the real kernel (the host `main.rs` has not been
  wired to this crate yet). Real guest import timing, IRQ delivery at
  switch points, and long streams > the 256 KiB credit window.
- 9P2000.L (not implemented), `--put`, and keep/adopt against a real
  restored 9p session.
- `CONNECT` (`connectGuest`), host commands (port 1020), and WASI-exec
  (port 1021) are not implemented; only the frame/port constants are
  reserved.
- JS parity for the exact `ended`/output ordering (documented divergence),
  and `ttySessions()` timing at the snapshot point.
- Guest exit codes and signals are u8 on the wire; no validation beyond
  that.
- The JS `VsockSnapshot` schema has only `guestCid`/`rxMax`; this crate's
  `VsockRestore` adds the host-side `keep` input, which is not part of the
  kernel snapshot JSON.
- `VsockStats` counts and names are an amalgam of the JS device and host
  stats, not a byte-for-byte port.
- Reading guest memory with `Memory::read`/`write` and the exact empty/Grow
  behavior is a Wasmtime-glue concern.

---

## 6. Licensing

The kernel sources (`kwvsock.c`, `kwtty.c`) are GPL-2.0; the JavaScript
reference is MIT. This crate contains only ABI facts (constants, layouts,
error values, state transitions) and an independent Rust implementation;
it is provided under the workspace's MIT OR Apache-2.0.
