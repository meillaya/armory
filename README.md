# armory

A rack of ready-to-fire Linux machines. Freeze one real Linux kernel into a
single artifact, then restore as many independent machines from it as you need,
in milliseconds — on Node or in a browser. No root, no VM, no daemon.

armory is built on [unkernel](https://github.com/pithings/unkernel): the kernel
is Linux 7.x compiled to WebAssembly, and user programs are unmodified aarch64
binaries running on a real MMU. A snapshot is the guest's memory, so a restore
continues exactly where the frozen machine stopped.

It also boots a whole machine the way unkernel does: `armory boot` puts a real
Alpine or Debian on your terminal, with your host's directories mounted and the
host's network. armory's own thing is what it does with that machine: record
what it did, replay and rewind it, run one checkpoint as many machines, and
enforce what it may do — or break its I/O on purpose and keep every state that
crashes.

## Boot a machine

`armory boot` is the whole unkernel experience: a real Linux (Alpine by
default, Debian with `--distro debian`, or the busybox base shell with
`--distro none`) with your terminal as its console, your host's network behind
it, and your host's directories mounted into it.

```sh
node src/cli.mjs boot                          # Alpine, interactive; Ctrl-] leaves
node src/cli.mjs boot --distro debian --memory 2048
node src/cli.mjs boot --mount .:/work          # this directory at /work in the guest
node src/cli.mjs boot --mount .:/work:ro       # read-only
node src/cli.mjs boot --no-net                 # without the host's network
node src/cli.mjs boot --data data.img          # a persistent /data, created on first use
node src/cli.mjs boot --input 'uname -a'       # scripted: type it, print the output
```

`--data FILE` attaches the persistent data disk: created sparse from the
kernel's bundled template on first use, mounted at `/data`, and kept between
boots, as unkernel does.

The machine is the same kernel the rest of armory runs on, so `record --distro
alpine`, `snap --distro alpine`, `trace` and the page act on the same guest
you can boot by hand.

## Quick start

```sh
npm install

node src/cli.mjs boot                    # Alpine, interactive; Ctrl-] leaves
node src/cli.mjs boot --distro none      # the base shell (busybox)
node src/cli.mjs boot --input 'uname -a' # scripted: type it, print the output

node src/cli.mjs snap --out base.armory --setup 'mkdir -p /work && echo ready > /work/marker'
node src/cli.mjs fire base.armory -n 4 -- 'cat /work/marker; echo machine=$ARMORY_MACHINE; uname -r'
node src/cli.mjs show base.armory

node src/cli.mjs serve .          # fire the same artifact from a browser tab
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
| `boot` | Boot a full machine on the traced kernel: Alpine by default (`--distro alpine|debian|none`), `--memory MiB`, `--kernel FILE`; the console is your terminal, Ctrl-] leaves. `--input TEXT` scripts it. |
| `snap` | Boot one machine, run `--setup`, freeze it into an artifact. `--trace` records its syscalls too; `--fail`/`--redirect`/`--policy` bake rules into it; `--inline` keeps one self-contained file; `--base` writes a delta against an earlier artifact; `--memory MiB` sets the guest's memory (the size every restore will use). |
| `policy DIR` | Derive the syscalls and paths a recorded run used, as allow rules (`--out FILE` writes them). |
| `fire FILE -n N -- CMD` | Restore N independent machines from `FILE` and run `CMD` in each, spread over `--workers N` worker threads (default: one per machine). Each machine sees its index as `$ARMORY_MACHINE`. `--json` for machine output. |
| `show FILE` | Print the artifact header. `--trace` adds the syscall timeline summary; `--json` dumps everything. |
| `demo` | snap + fire + a summary, with timings. |
| `trace` | Boot the traced kernel, run `CMD`, and print every syscall it made, with the paths it named. `--fail` / `--redirect` make a matching syscall answer an error or open another path. |
| `serve [ARTIFACT\|DIR]` | Put the rack in a browser tab: a local page that restores machines in Web Workers and caches snapshot chunks in OPFS. `--port`, `--host`, `--store`, `--kernel`. |
| `record DIR -- CMD` | Run `CMD` on the traced kernel and write a journal: its syscall trace, plus a checkpoint snapshot every `--every` records, one before the command and one after it. `--max-checkpoints` (default 64) bounds how many are kept; `--break SYSCALL[:PATH]` takes one the moment that syscall appears. `--put HOSTFILE:GUESTPATH[:MODE]` copies a host binary into the machine first (the setup and the command can then use it). `--points [--point-every N]` harvests mid-run `KW_TRAP_PARK` snapshots for `chaos`; the command runs on a detachable pty and writes `/run/armory/{out,err,status,done}`. |
| `rewind DIR --at N -- CMD` | Restore the last checkpoint at or before record `N` and run `CMD` in that machine. `--list` prints the checkpoints, `--trace` the replay's syscalls, `--fail`/`--redirect` change a syscall. |
| `cluster DIR [--at N] [--count N]` | Restore one checkpoint into `N` machines at once and replay the recorded command in each, comparing every trace with the recording. |
| `replay DIR [--at N]` | Re-run the command the journal recorded from a checkpoint (the start by default) and compare its syscalls with the recorded ones. `--exact-time` serves the wall clock values the recording saw; `--fail`/`--redirect` turn it into a what-if run. |
| `chaos DIR` / `fuzz DIR` | Turn a recorded run into a deterministic fault matrix: fail, shorten or crash each interesting I/O call, run the command in parallel workers, and write a finding artifact for every crash or failed `--check`. `--plan` shows the branches without running them. |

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
`kernel-*` tag. The latest release carries `kwtrace.wasm` and its sha256, so
`--kernel kwtrace.wasm` works without the toolchain.

## Time travel

`record` runs a command on the traced kernel and checkpoints the machine while
the command runs: one snapshot before it, one every `--every` syscall records
and one at the end. The syscall rings are drained inside each snapshot's commit,
so a checkpoint and the record count it carries describe the same instant:

```
run/journal.json          command, kernel, checkpoints, trace stats
run/trace.jsonl           every syscall record of the run
run/snapshots/000.armory  the machine before the command
run/snapshots/001.armory  ... every N records
```

```sh
node src/cli.mjs record run --every 500 --kernel kernels/kwtrace.wasm -- \
  'mkdir -p /tmp/w; i=0; while [ $i -lt 40 ]; do echo $i > /tmp/w/f; i=$((i+1)); done'
node src/cli.mjs rewind run --at 1200 -- 'cat /tmp/w/f'    # the value at that point
```

A rewind restores the machine of that moment — files, processes, clock — and
runs a new command in it; `--at 0` replays from the start. The checkpoints are
ordinary artifacts in the chunk store, so pages the command did not touch are
stored once, and the machine has no disks, so each checkpoint restores on its
own.

`cluster` is the same checkpoint in several machines at once: restore it `N`
times in parallel, replay the recorded command in each, and compare each trace
with the recording. Same state, same command, independent runs:

```sh
node src/cli.mjs cluster run --at 0 --count 4
# cluster run -> #0 · 4 machines in 1.2 s
#   #0  exit 0 · 761/761 calls match · 0.4 s
#   ...
#   all green
```

A break is the same checkpoint, triggered by what the command does rather than
by the record count:

```sh
node src/cli.mjs record run --break openat:/etc/passwd --kernel kernels/kwtrace.wasm -- cat /etc/passwd
# journal.json: checkpoints[1].break = "openat:/etc/passwd"
```

The gate asks the kernel for a park cycle itself (a matching rule with the
`KW_TRAP_PARK` flag), and the host has the snapshot waiter armed with the
snapshot request bit cleared, so the guest keeps running until the call
matches. The checkpoint is taken at the park cycle's consistent point, right
after that call (the trace and the checkpoint's record count say exactly
where), and its entry carries the rule that took it. An older kernel without
the park flag falls back to watching the trace, where the checkpoint lands
wherever the host last drained. The page shows the marked checkpoint on the
timeline.

`--put HOSTFILE:GUESTPATH[:MODE]` copies a host file into the machine before
the setup runs: armory mounts the file's directory read-only for the copy,
then unmounts it, so the binary is part of every checkpoint and replay and no
host mount has to follow the artifact. The journal records the file, its guest
path and its sha256.

Snapshots are taken while the command runs: the kernel yields to the host every
20 ms, and the host checkpoints when the interval has passed. The trace rings
hold 8192 records per CPU; `--every` below that keeps a busy run from dropping
records, and the journal reports what did drop.

`replay` re-runs the recorded command from a checkpoint and compares the
syscalls it makes with the recorded ones — same machine, same command, and on a
deterministic one, the same trace:

```sh
node src/cli.mjs replay run
# replay run -> #0 (4 records)
#   trace     761/761 records match (100.0%), recorded 761, replayed 761
node src/cli.mjs replay run --fail openat:/tmp/w/f=EACCES
#   trapped   openat:/tmp/w/f -> EACCES x40
#   trace     99/641 records match (15.4%), recorded 761, replayed 641
```

The comparison counts the command's own syscalls in order and ignores the exec
session's (`kwtty`) and the shell's launcher events, which belong to the host
rather than the program.

The other half of exact replay is time: the kernel's `kw_clock` has a `serve`
mode in which `clock_gettime(CLOCK_REALTIME)`/`gettimeofday` take their timespec
from a tape the host fills from the recording, so a command that reads the wall
clock replays exactly (`replay --exact-time`). Monotonic readings are not
served: the exec session's differ between a run and a replay.

A rewind can also make the replay take the other branch. `--fail` writes a rule
the kernel checks on the syscall path: a matching call does not run, and returns
the error instead. So a command that succeeded in the recording can fail on
demand, and the trace shows the call with its injected error:

```sh
node src/cli.mjs rewind run --at 1200 --fail openat:/tmp/w/f=EACCES -- 'cat /tmp/w/f'
# cat: can't open '/tmp/w/f': Permission denied
```

`--fail` takes `SYSCALL[:PATH][=ERRNO]` (`*` for any syscall, the errno defaults
to `EACCES`, `count` limits how many calls it catches), up to 16 rules. It is
the same tap, one more field: no ptrace, no seccomp, no eBPF, nothing for the
guest to detect.

`--redirect` goes further: `SYSCALL:FROM=TO` rewrites the path the call names
before it runs, so the program reads another file without knowing. The kernel
copies `TO` over the program's own argument buffer, so it must fit the original
path's bytes; a read-only argument (a string literal) answers `EFAULT` instead.
The trace marks the call as rewritten and still shows the path the program
asked for:

```sh
node src/cli.mjs trace --kernel kernels/kwtrace.wasm \
  --redirect openat:/etc/passwd=/etc/group -- 'cat /etc/passwd'
```

## Policies in the artifact

`--fail` and `--redirect` also work on `snap`: the rules are written into the
frozen machine before the snapshot, and the gate lives in the guest's memory,
so every restore enforces it — no host, no worker, no daemon.

A policy instead lists what the machine *may* do: `armory policy run/ --out
policy.txt` derives the syscalls and paths a recorded run used, and
`snap --policy policy.txt` bakes them as allow rules with `deny_unlisted`, so
any syscall not in the policy answers `EPERM`. A policy must include every
syscall the machine's own session needs (the exec server, init's wakeups); a
policy missing one wedges the machine rather than failing loudly, so try it
with `trace --policy` before baking it. Fire the artifact
from Node or from the browser page and the policy is already there:

```sh
node src/cli.mjs snap --out locked.armory --kernel kernels/kwtrace.wasm \
  --fail openat:/etc/passwd=EACCES
node src/cli.mjs fire locked.armory -n 4 -- 'cat /etc/passwd'   # denied on every machine
```

`show` prints the rules. A redirect redirects the path in place, so the
artifact's machines read the target instead. This is the part an eBPF/OCI
policy would need a kernel, a verifier and root for; here it is 16 rules the
host wrote into its own machine.

## Chaos: deterministic fault injection

`snap` answers “what did this machine do?”; `chaos` answers “what if this call
failed?”. Record a clean run, then let armory find every I/O call, replay the
command from the journal's checkpoint with one fault installed, and keep the
states that crash or fail a checker:

```sh
# put a real binary into the guest (or use one from the distro)
node src/cli.mjs record run --kernel kernels/kwtrace.wasm --memory 256 \
  --points --point-every 8 \
  --put ./mydb:/work/bin/mydb --setup 'mkdir -p /work' -- \
  '/work/bin/mydb write /work'

node src/cli.mjs chaos run --check '/work/bin/mydb check /work' \
  --path '/work/**' --fault errno,short,crash,powerloss --max 200 --parallel 8

node src/cli.mjs serve .
```

`record --points` runs the command on a detachable pty and harvests snapshots
at `KW_TRAP_PARK`: one after every `fsync`/`fdatasync` (the durable barrier)
and one every `--point-every` other I/O calls. The command writes its output
and a done/status marker to `/run/armory`, so its own process can be resumed
after a restore.

`chaos` then chooses, for every target, the latest harvested point before it,
patches the fault rule into the snapshot's guest memory **before restoring**,
reattaches the command's detachable session, and lets the original process run
on to the fault. The rule names the syscall, the task's `comm`, the path (for
the calls that name one), and a `skip` count: the planner counted the matching
calls from the point to the target. A branch that does not reach the target is
reported as `missed`, never counted as a finding. Journals recorded without
`--points` still work: they fall back to the command-boundary checkpoint and
replay the command.

The fault kinds are:

- `errno` — the call does not run; it returns `ENOENT`, `EACCES`, `EIO`,
  `ENOSPC`, `ECONNREFUSED`, … (before the call).
- `short` — the call's own length argument is reduced, so the kernel really
  copies fewer bytes (a short read/write, not a lying return value).
- `crash` — a short write followed by `SIGKILL` and a park cycle, so the
  process dies before it can repair the torn write.
- `eintr` — an interrupted call.
- `post-error` — the call runs, then reports an error (`fsync` returns `EIO`
  after the data was written).
- `powerloss` — for a write after a durable point, restore the point after
  the last `fsync`, kill the process before its first syscall, and run the
  checker against the durable state. This is the "we lost every write since
  the last fsync" branch: it catches a missing `fsync` after a rename, a WAL
  frame that was never flushed, or a commit order that relied on the page
  cache.

`--check CMD` is what turns a run into a crash-consistency test: armory runs
it once on the healthy machine, then after every branch. The command line
records the finding; the report includes the exit, the check output, the
changed 256 KiB state chunks, and a reproducible `armory fire` command.

```sh
node src/cli.mjs chaos run --list
# chaos mydb write /work
#   created    2026-12-06...
#   baseline   exit 0 · check ok
#   branches   64 (3 crash, 2 corrupt, 1 error, 58 survived)
#   #012  write:/work/a.db  write@before=short:2048+crash  crash  chaos/findings/012.armory
```

A finding is a normal `.armory` artifact under `chaos/findings/`, so
`armory fire run/chaos/findings/012.armory -- '/work/bin/mydb check /work'`
reproduces it from the command line, and `serve` lists it with an
**open live** button in the journal view. The page restores the finding in a
Web Worker and runs the checker in the tab.

The kernel half is `struct kw_fault` (`kernel/kwtrace.h`, written by
`src/fault.mjs`): it is separate from the policy gate, checks the rules on the
syscall path, and can change one argument, the return value, ask for a park
cycle, and send the caller `SIGKILL`. `short` changes the length argument
**before** the call, because changing the return value after a write would not
tear the write. No ptrace, seccomp, eBPF, FUSE or root is involved.

A run of the 50-file fixture (200 branches, 8 workers) took **9.0 s of branch
wall time**: 50 crash, 100 corrupt, 50 survived, including 49 power-loss
branches that rolled back to their last `fsync` point.

Limits, stated plainly: the power-loss branch models the durable state at the
last `fsync` by restoring that point and killing the process before it can
redo the un-synced writes. It does not reboot from a separate durable block
device (a data-disk power cut is the next step), and external input (stdin,
the network) is not recorded, so a branch that needs it can diverge; armory
reports that instead of hiding it.

## In a browser

```sh
node src/cli.mjs serve .          # or: serve path/to/artifacts
# armory serve: http://127.0.0.1:8080/
```

`serve` also lists recorded runs (`/api/journals`: each journal's checkpoints,
trace and checkpoint snapshots), which the page's run view uses.

The page lists the artifacts that directory holds and fires machines in the tab:
every machine is a Web Worker with its own kernel, so the restores and the guest
CPU time overlap instead of sharing the page's thread. The run is drawn as one
clock — a load band, then a track per machine with its restore and run slices on
the same axis, its terminal output beneath, and the syscall panel under that. Snapshot chunks are kept
in OPFS, keyed by sha256 and kept raw, so a reload restores without inflating
anything again — an artifact loads once per browser, and a second artifact reuses
every chunk it did not change.

The server hands the page chunk bytes, the kernel each artifact was frozen on
(so the snapshot's fingerprint check passes), and the distro image when one is
needed, with Range requests as the SDK reads them. A distro image beside the
artifacts (`alpine.erofs`, ...) is served from there, so a rack keeps working
offline. The page also shows a traced artifact's recorded syscalls: the timeline,
the syscall mix, and every call with the path it named.

Deep links make a rack reproducible — `?artifact=traced&count=4&fire=1&command=…`
opens the artifact, sets the machine count and fires. The page needs JSPI
(Chrome/Edge 137+); it says so and stays idle where the engine cannot boot.
Cross-origin isolation is on, so SharedArrayBuffers and SMP machines work.

## Status

v0.8. Known limits:

- `fire` spreads machines over worker threads; for a command that is instant,
  one inline thread is a little faster than the workers (452 ms vs 328 ms for
  eight restores), and for real work the workers win (8 CPU-bound machines:
  90.6 s on one thread, 22.0 s on eight).
- `fire` needs the artifact's distro image on disk again; there is no
  in-artifact distro yet.
- in a browser, a fired machine is a worker, and a worker does not expose the
  kernel's memory: the page can fire traced artifacts and show the trace they
  carry, but it cannot record a new trace from a restored machine yet.
- a replay reproduces the command's own syscalls closely but not always
  exactly: 761/761 on a test loop, 743/761 under load, a few timing-related
  calls shifting the order. The clock and process ids are the machine's, not
  the recording's, and external input (stdin, the network) is not recorded yet.
- the policy/break gate denies a syscall or redirects the path it names; rules
  are exact (syscall number, exact path, a count). The separate chaos fault
  gate adds `comm` matching, exact/prefix/glob paths, argument changes and
  return changes; it is used by `chaos`, not by `--fail`/`--policy`.
- a traced artifact records from after boot: the boot's own syscalls are not in
  it.
- `chaos` without `--points` replays from the command-boundary checkpoint.
  With `--points` it forks from harvested `KW_TRAP_PARK` points and resumes
  the original command on its detachable pty. Its power-loss branch restores
  the point after the last `fsync` and kills the process before it can redo the
  un-synced writes; a true power cut from a separate durable block device is
  the next step.
- `chaos` needs the kernel with the fault gate. Kernel builds are tied to the
  snapshot fingerprint, so a journal recorded on an older `kwtrace.wasm` must
  be re-recorded to be explored (old artifacts still restore with their old
  kernel).

## License

MIT OR Apache-2.0.
