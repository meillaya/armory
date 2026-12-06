# armory-host-abi

Pure Rust protocol/state layer for the armory native host: the guest's
vsock device (`kwvsock`), the kwtty terminal protocol (ptys, pipes,
detachable sessions), and the 9p mount/`--put` surface.

- **No Wasmtime, no network, no async runtime.** Guest memory is copied
  through the [`GuestMemory`](https://docs.rs/armory-host-abi) trait; all
  time-dependent methods take a host-supplied monotonic `now_ms`.
- **The host integration contract** — import return values, IRQ handling,
  snapshot/restore, `ttys` and the vsock `keep` set — is in
  [`PROTOCOL.md`](PROTOCOL.md). Read that first.
- **Status:** vsock and kwtty are implemented and covered by 28 synthetic
  tests. The 9P2000.L wire server is a documented TODO; only the
  `MountSpec`/`PutSpec` planning surface exists.

## Quick look

```rust
use armory_host_abi::{KwttyHost, SpawnRequest, TermSize, VsockHost};

let mut vsock = VsockHost::new();       // enabled; init() comes from the guest import
let mut tty = KwttyHost::new();

// Called from wasm_driver_vsock_init:
assert_eq!(vsock.init(3, 65_536), 0);

// Start a detachable shell on a pty.
let key = tty.spawn(
    &mut vsock,
    &SpawnRequest::new("sh")
        .pty_size(TermSize::new(100, 30))
        .detach(armory_host_abi::DetachRequest::new("00112233445566778899aabbccddeeff")),
    0,
)?;

// In the host's switch/entry loop (now_ms = monotonic milliseconds):
let events = tty.poll(&mut vsock, now_ms);
for chunk in std::iter::from_fn(|| tty.take_stdout(key)) {
    print!("{}", String::from_utf8_lossy(&chunk));
}
if vsock.needs_irq() {
    // set WASM_IRQ_VSOCK (bit 6) before resuming the guest
}

// At the snapshot point:
let device = vsock.save_state().expect("no queued vsock packets");
let ttys = tty.ttys();
```

The Wasmtime host supplies the five `wasm_driver_vsock_*` imports with
`guest_send_from`/`recv_into`, calls `poll` between guest entries, and
stores/reloads `VsockSnapshot` and `TtySessionSnapshot` as described in
`PROTOCOL.md` §3.

## Modules

| Module | Contents |
|---|---|
| `vsock` | 44-byte virtio-vsock header, device imports, connection table, listeners, credit flow control, RST/shutdown, `keep`, snapshot/restore, `adopt` |
| `tty` | kwtty frame codec and parser, `OPEN`/`ATTACH` encoding, spawn/exec/attach sessions, pty/pipes I/O, resize/signals, `PtyEnd`, detachable `ttys` snapshots |
| `ninep` | 9p constants, `MountSpec`, `PutSpec`, `NinepConfig`, guest mount/copy command plans; wire server TODO |

## Tests

```sh
cd native
cargo test -p armory-host-abi
cargo fmt -p armory-host-abi --check
cargo clippy -p armory-host-abi --all-targets -- -D warnings
```

`tests/vsock.rs`, `tests/tty.rs` and `tests/ninep.rs` drive the state
machines with hand-built guest packets and frames, including partial
buffers, `-EAGAIN`, credit stalls, queue limits, detach/attach and
snapshot/restore.

## License

MIT OR Apache-2.0, matching the rest of `native/`. The GPL kernel sources
were used only for ABI facts, not copied.
