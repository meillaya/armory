# armory

A rack of ready-to-fire Linux machines. Freeze one real Linux kernel into a
single artifact, then restore as many independent machines from it as you need,
in milliseconds — on Node or in a browser. No root, no VM, no daemon.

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

With the traced kernel (`kernel/README.md`), `snap --trace` records the machine's
syscalls into the same artifact, and `trace` prints the syscalls a command made:

```sh
node src/cli.mjs snap --out traced.armory --kernel kernels/kwtrace.wasm --trace --setup 'cat /etc/passwd > /dev/null'
node src/cli.mjs show traced.armory --trace
node src/cli.mjs trace --kernel kernels/kwtrace.wasm -- 'cat /etc/passwd'
```

## Commands

| Command | What it does |
|---|---|
| `snap` | Boot one machine, run `--setup`, freeze it into an artifact. `--trace` records its syscalls too; `--inline` keeps one self-contained file; `--base` writes a delta against an earlier artifact; `--memory MiB` sets the guest's memory (the size every restore will use). |
| `fire FILE -n N -- CMD` | Restore N independent machines from `FILE` and run `CMD` in each, spread over `--workers N` worker threads (default: one per machine). Each machine sees its index as `$ARMORY_MACHINE`. `--json` for machine output. |
| `show FILE` | Print the artifact header. `--trace` adds the syscall timeline summary; `--json` dumps everything. |
| `demo` | snap + fire + a summary, with timings. |
| `trace` | Boot the traced kernel, run `CMD`, and print every syscall it made, with the paths it named. |

`--store DIR` (or `$ARMORY_STORE`) picks the chunk store; `--kernel FILE` picks
the kernel (`kernels/kwtrace.wasm`, or `$ARMORY_KERNEL`, for the tapped one).

## The artifact

`ARMORY2\n`, a JSON header, an optional gzip snapshot, an optional gzip trace.
The header records the kernel it was frozen on (release, path, sha256), the
distro and CPU count, the setup command, and a SHA-256 of the snapshot, so a
restore fails loudly instead of booting half a machine.

A snapshot lives in a content-addressed chunk store (`~/.cache/armory`, or
`$ARMORY_STORE`) by default: 256 KiB chunks, hashed raw, kept gzipped, shared
between artifacts. `--base earlier.armory` writes a delta that lists only the
chunk slots that changed, so a second machine that booted the same base is a
few kilobytes. `--inline` trades that for one self-contained file.

## Tracing

`armory trace` does not use eBPF, ptrace, or any host kernel facility. The kernel
is ours, so the tap is compiled into it: `arch/wasm/kernel/kwtrace.c` appends one
record per user syscall entry and exit to a lock-free ring per CPU in the guest's
own memory, and the host reads those rings through the wasm memory it already
owns. That is why it works on any host (Linux, macOS, a browser tab) and on any
kernel: there is no kernel version to support, no BTF, no verifier, and no root.

Each record carries the arguments, the return value, the thread and process, and
the path the syscall named (`openat`, `execve`, `statx`, ...), copied into the
record on entry, so a trace is readable without chasing pointers.

The traced kernel is a build artifact, not a dependency: `kernel/` holds the
patch, `kernel/README.md` how to build it, `kernel/pin.json` pins the unkernel
commit and the kernel's sha256, and `.github/workflows/kernel.yml` builds it on a
`kernel-*` tag.

## Status

v0. Known limits:

- `fire` spreads machines over worker threads; for a command that is instant,
  one inline thread is a little faster than the workers (452 ms vs 328 ms for
  eight restores), and for real work the workers win (8 CPU-bound machines:
  90.6 s on one thread, 22.0 s on eight).
- `fire` needs the artifact's distro image on disk again; there is no
  in-artifact distro yet.
- no browser page yet; the SDK is the same, so it is the next step.
- a traced artifact records from after boot: the boot's own syscalls are not in
  it.

## License

MIT OR Apache-2.0.
