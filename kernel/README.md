# The syscall tap

`armory trace` reads syscalls from a kernel that records them. The kernel is a
stock [unkernel](https://github.com/pithings/unkernel) build (Linux 7.x compiled
to WebAssembly) plus one patch, in the same spirit as its own `kwprof` profiler:

| Piece | What it does |
|---|---|
| `arch/wasm/include/asm/kwtrace.h` | `struct kw_trace`: the rings, the filters, the record layout the host reads |
| `arch/wasm/kernel/kwtrace.c` | appends enter/exit records; copies the path a syscall names into the record |
| `arch/wasm/kernel/traps.c` | two calls in `do_syscall()`: one before the tracer hooks, one after the call |
| `arch/wasm/kernel/Makefile` | `obj-y += kwtrace.o` |
| `arch/wasm/Makefile` | `--export=kw_trace`, next to `--export=kw_prof` |
| `include/linux/irq-entry-common.h` | the SMP build: the schedule hook's prototype only belongs with the `schedule()` fallback |

The host never calls into the guest for a record. Each CPU writes its own ring
in the guest's linear memory (`head` published with release, records appended
without locks, full rings counted as dropped) and the host is the single
consumer: it reads by offset, owns each ring's `tail`, and sets `flags` and the
filters. That is how `kwprof` works, and it means a syscall costs the guest a
copy into its own memory, not a trap to the host.

The record carries the arguments as the user passed them, the return value, the
thread and process ids, `comm`, and one path: for `openat`, `execve`,
`newfstatat`, `statx`, `unlinkat`, `mkdirat`, `renameat*`, `readlinkat`,
`linkat`, `symlinkat`, `execveat`, `openat2`, `faccessat{,2}` and `chdir`, the
path is copied from the user buffer on entry (`strncpy_from_user`), so the host
does not chase a pointer into another process or a later state.

## Build it

The toolchain is the hard part; use the versions unkernel pins.

```sh
git clone https://github.com/pithings/unkernel
cd unkernel
git checkout ad23026              # the commit this patch was written against

# Prereqs: clang 22 (23 breaks the SMP kernel), zig 0.16.x, cmake, ninja, bc,
# node 24, plus what setup.sh checks.
./setup.sh                        # stock build: patched wasm-ld, kwemu, kernel, bundle

python3 ../armory/kernel/apply.py vendor/src/linux-wasm-kernel
git -C vendor/src/linux-wasm-kernel commit -qam "wasm: add kwtrace, a syscall tap for the host"

kernel/build.sh kernel           # UP kernel + its 32-bit lowering
kernel/build.sh smp              # SMP kernel + its 32-bit lowering
kernel/build.sh lower            # the 32-bit memory builds the host runs
kernel/build.sh datadisk         # the bundle's data disk template
KW_SMP=1 kernel/build.sh base    # base initramfs + the bundle (with the SMP patch)

cp vendor/build/bundle/unkernel.wasm ../armory/kernels/kwtrace.wasm
```

Then:

```sh
cd ../armory
node src/cli.mjs trace -- 'cat /etc/hostname; ls /etc'
```

`apply.py` is idempotent: it copies the two files and patches `traps.c`, the two
Makefiles and `irq-entry-common.h`, skipping whatever is already there. It also
carries the SMP fix (`CONFIG_SMP` fails at the pinned commit without it).

CI does the same in `.github/workflows/kernel.yml` on a `kernel-*` tag, with the
same clang 22, zig 0.16 and patched `wasm-ld`, and attaches `kwtrace.wasm` and
its sha256 to the release. `kernel/pin.json` pins the unkernel commit and the
kernel this repository was developed against.

## The gate

The same tap can make a syscall answer an error instead of running, or open
another path: `struct kw_trap` (exported as `kw_trap`, written by
`src/trap.mjs`) holds up to 16 rules. A rule names a syscall (`nr`, `-1` for
any), an optional path the call must name, a `count` (`0`: every matching
call), and then one of:

- `err` > 0: the call does not run; the return value is `-err`, and the trace
  record has `KW_TRACE_REC_RAN` clear.
- `err` 0 with no `to`: an allow rule — the call runs. With the
  `KW_TRAP_DENY_UNLISTED` flag set, a call no rule allows answers `-EPERM` and
  does not run, which is the allowlist mode a policy uses.
- `KW_TRAP_PARK`: a matching rule also asks for a park cycle
  (`kw_park_request_snapshot()`), so a host that armed a snapshot (and cleared
  the IRQ so the guest does not park early) gets the machine at the park point
  right after the call. This is the kernel half of a breakpoint; the host half
  is `armory record --break`.
- `to`: the call runs, but the path argument is rewritten in place first. The
  replacement must fit the original string's bytes (the buffer is at least
  that long) or the call answers `ENAMETOOLONG`; a read-only argument answers
  `EFAULT`. The enter record keeps the path the program asked for and gets
  `KW_TRACE_REC_REWRITTEN`.

It is checked in `do_syscall()` after the tracer and seccomp hooks, so a call
they skipped is not gated twice. The host writes the rules with `on` clear and
turns it on last, so a running guest never sees a half-written rule.

## The fault gate

`struct kw_fault` (exported as `kw_fault`, written by `src/fault.mjs`) is the
chaos half: a second gate for deterministic fault injection, separate from the
policy gate so a policy, a redirect or a break keeps its exact behavior. A
rule matches the syscall number, the task's `comm`, and (for the calls that
name one) an exact, prefix or glob path; `skip` lets the matching calls before
the fault run, `count` bounds how many it catches.

| Action | When | What it does |
|---|---|---|
| `KW_FAULT_ERR` | enter | `x0 = -value`; the call does not run |
| `KW_FAULT_SET_ARG` | enter | `x[arg_index] = arg_value`; the call runs with the new argument |
| `KW_FAULT_RET` | exit | `x0 = value` |
| `KW_FAULT_ZERO` | exit | `x0 = 0` |
| `KW_FAULT_EINTR` | exit | `x0 = -EINTR` |
| `KW_FAULT_SHORT_RET` | exit | `x0 = max(0, ret - shrink)` |

`KW_FAULT_SET_ARG` is the short-I/O primitive: reducing `write()`'s length
argument makes the kernel copy fewer bytes, so a torn write is real. Changing
the return value after the call would only misreport work that was done.
A rule can also filter by `class`: a watch rule with `KW_FAULT_IO_MASK` parks
after every I/O call, and `KW_FAULT_CLASS_SYNC` parks after every
`fsync`/`fdatasync`, which is how `record --points` harvests mid-run checkpoints
without 16 separate per-syscall rules.
`KW_FAULT_F_PARK` asks for a park cycle after the call, and `KW_FAULT_F_KILL`
sends the caller `SIGKILL`; together they stop a process at the fault before
it can repair the damage.

An action that has to run on the exit claims a slot in a small global pending
table at entry (8 slots, `cmpxchg`; a task can migrate between entry and exit
on SMP, so per-CPU storage would be wrong). The slot is cleared on exit; a
task killed inside a syscall can leak a slot, so a full table counts
`dropped` and lets the call run clean rather than corrupting another task.
Every rule that applies marks the call's exit trace record with
`KW_TRACE_REC_FAULT`.

The host reads `rule_size`, `rules_off`, `pending_off` and `pending_count` from
the struct rather than assuming a layout; the rule fields themselves are fixed
by `KW_FAULT_VERSION`.

## The clock

`struct kw_clock` (exported as `kw_clock`, written by `src/clock.mjs`) has three
modes. `host` (0) is the wasi clock. `fixed` (1) makes the arch's monotonic
reader return `mono_ns`, for debugging — the realtime clock keeps its boot
offset (read once at boot, and that offset is in the snapshot), so moving the
monotonic clock moves `date` with it.

`serve` (2) is what a replay uses for exact time: `clock_gettime(CLOCK_REALTIME)`
and `gettimeofday` take their timespec from a tape (`KW_CLOCK_TAPE` entries)
instead of running. The tap records the timespec each such call wrote in the
record's `name` (`KW_TRACE_REC_TIMESPEC`), and the host builds the tape by
pairing each clock call's timespec with the clock id from its enter record.
Monotonic calls are not served: the exec session's readings differ between a
run and a replay, and would consume the tape. When the tape is spent, the calls
run on the host clock again.

## The Asyncify arena

A host without JSPI (Wasmtime + Binaryen Asyncify) cannot park a Wasm stack; it
saves the suspended stack into guest memory at every task switch. The kernel
reserves that memory at boot, before the page allocator exists:
`CONFIG_KW_ASYNCIFY` (default y) and `CONFIG_KW_ASYNCIFY_MIB` (32-64, default
64) carve an arena of 256 KiB strides with a 4 KiB guard after each task out of
memblock (`arch/wasm/kernel/asyncify.c`) and export `kw_asyncify_arena` and
`kw_asyncify_bytes` for the host to read. Harmless on a JSPI host, which never
reads it.

## ABI

`struct kw_trace` starts with:

| Offset | Field |
|---|---|
| 0 | `version` (1) |
| 4 | `flags` (host: 1 record entries, 2 also exits) |
| 8 | `only_nr` (-1 = all) |
| 12 | `filter_tgid` (0 = all) |
| 16 | `nr_rings` |
| 20 | `ring_size` (records per ring) |
| 24 | `rec_size` |
| 28 | `ring_stride` |
| 32 | `rings_off` |

Each ring starts with `head`, `dropped` and (at +32) the host-owned `tail`;
records start at +64. A record is 232 bytes: `ts`, `nr`, `ret`, `args[6]`,
`pid`, `tgid`, `cpu`, `kind`, `flags`, `comm[16]`, `name[128]`.

`struct kw_fault` starts with version 2, `on`, `nr_rules`, `flags`,
`rule_size` (208), `rules_off`, `pending_off`, `pending_count` (8) and the
dropped count; the host reads the sizes/offsets and checks the version, so a
layout change fails loudly instead of writing into the wrong field. Version 2
adds the rule's `class` mask; the host patches a decoded snapshot through the
same offsets, which is what lets a restored mid-run process start with its
fault already armed.

The version is checked on attach (`src/trace.mjs`), so a kernel built with a
different ABI fails loudly instead of printing garbage.

## License

The kernel patch is GPL-2.0-only, like the kernel; the armory host stays
MIT OR Apache-2.0.
