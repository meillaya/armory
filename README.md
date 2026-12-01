# armory

A rack of ready-to-fire Linux machines. Freeze one real Linux kernel into a
single file, then restore as many independent machines from it as you need, in
milliseconds — on Node or in a browser. No root, no VM, no daemon.

armory is built on [unkernel](https://github.com/pithings/unkernel): the kernel
is Linux 7.x compiled to WebAssembly, and user programs are unmodified aarch64
binaries running on a real MMU. A snapshot is the guest's memory, so a restore
continues exactly where the frozen machine stopped.

## Quick start

```sh
npm install

node src/cli.mjs snap --out base.armory --setup 'mkdir -p /work && echo ready > /work/marker'
node src/cli.mjs fire base.armory -n 4 -- 'cat /work/marker; echo machine=$ARMORY_MACHINE; uname -r'
node src/cli.mjs show base.armory
```

`demo` runs all three in one go:

```sh
node src/cli.mjs demo -n 4
```

## Commands

| Command | What it does |
|---|---|
| `snap` | Boot one machine, run `--setup`, freeze it into an artifact (default `base.armory`). `--distro none\|alpine\|debian`. |
| `fire FILE -n N -- CMD` | Restore N independent machines from `FILE` and run `CMD` in each. Each machine sees its index as `$ARMORY_MACHINE`. `--json` for machine output. |
| `show FILE` | Print the artifact header: kernel, distro, size, checksum. |
| `demo` | snap + fire + a summary, with timings. |

## The artifact

`ARMORY1\n`, a JSON header, then the gzip-compressed snapshot. The header
records the kernel release, distro, CPU count, setup command, sizes and a
SHA-256 of the snapshot, so a restore fails loudly instead of booting half a
machine.

Restoring needs the same disks the snapshot was taken with; for a distro image
that means the same image file. armory re-fetches it from the unkernel cache
when a distro is named in the header.

## Status

v0. Known limits:

- machines run in one process; CPU-heavy work across many machines will want
  worker threads (unkernel has a worker entry point).
- `fire` needs the artifact's distro image on disk again; there is no
  in-artifact distro yet.
- no browser page yet; the SDK is the same, so it is the next step.

armory is a reset of the old eBPF fleet project: the previous tree is in the
git history, and the fleet stack (control plane, Kafka, ClickHouse, dashboard)
is gone.

## License

MIT OR Apache-2.0.
