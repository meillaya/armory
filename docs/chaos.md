# armory chaos

`armory chaos` turns one recorded run into a deterministic matrix of I/O
failures. It is the fault-injection companion to `record`/`replay`, built on
the kernel's `kw_fault` gate (`kernel/kwtrace.h`, `src/fault.mjs`).

## Workflow

```sh
armory record run --kernel kernels/kwtrace.wasm --memory 256 \
  --points --point-every 8 \
  --put ./mydb:/work/bin/mydb --setup 'mkdir -p /work' -- \
  '/work/bin/mydb write /work'

armory chaos run --check '/work/bin/mydb check /work' --path '/work/**' \
  --fault errno,short,crash,powerloss --max 200 --parallel 8
armory chaos run --plan          # the same matrix, no VMs
armory chaos run --list          # an existing report
armory serve .
```

## A branch

`record --points` runs the command on a **detachable pty** and harvests
`KW_TRAP_PARK` snapshots: after every `fsync`/`fdatasync` (the durable
barrier) and after every N-th other I/O call. The command writes its output
and a done/status marker to `/run/armory`, so the branch can tell when the
original process has finished.

With a point:

1. Read the point artifact and decode it.
2. Patch one `kw_fault` rule (or a power-loss kill rule) into the snapshot's
   guest memory at the journal's `faultAddr`, before restoring it.
3. Restore the point, reattach the command's detachable pty, and let the
   **original** process continue to the target syscall.
4. Poll the done marker; detach the rule; run `--check`; classify.
5. For `crash`/`corrupt`, snapshot the final machine (rule off) as
   `chaos/findings/NNN.armory`.

Without a point (a journal recorded before `--points`, or a target before the
first point), the branch restores the command-boundary checkpoint and runs the
command, as before.

A power-loss branch restores the point after the **last fsync before a target
write** and patches a rule that skips the process's first syscall and kills it.
The process never redoes the un-fsynced writes; the checker sees the durable
state. This catches a missing fsync after a rename, an un-flushed WAL frame,
or an ordering bug that only shows when the page cache is lost.

The branches run in Node worker threads, one inline VM each, all restoring the
same `SharedArrayBuffer` snapshot. The main thread writes every finding, so the
chunk store has a single writer. A worker that does not answer is terminated
and reported as `hang`.

## Report: `chaos/report.json` (`armory/chaos/1`)

```json
{
  "format": "armory/chaos/1",
  "created": "2026-12-06T...",
  "journal": { "command": "...", "kernel": {}, "memory": 256, "cpus": 1, "events": 549 },
  "baseline": {
    "checkpoint": 0,
    "exitCode": 0,
    "check": { "command": "/work/bin/mydb check /work", "exitCode": 0, "stdout": "ok", "stderr": "" }
  },
  "plan": { "calls": 120, "eligible": 14, "branches": 16, "faults": { "errno": 6, "short": 4, "crash": 2 }, "skipped": [] },
  "summary": {
    "branches": 16, "completed": 16, "findings": 5,
    "crash": 2, "corrupt": 2, "error": 1, "hang": 0, "missed": 0, "survived": 11,
    "uniqueStates": 4, "wallMs": 2400, "parallel": 2
  },
  "branches": [
    {
      "id": "008",
      "target": { "traceIndex": 210, "nr": 64, "name": "write", "comm": "mydb", "path": "", "fdPath": "/work/a.db", "baselineRet": 4096 },
      "fault": { "kind": "powerloss", "text": "powerloss:write", "when": "enter", "action": 1, "shrink": 0, "flags": ["kill"] },
      "mode": "resume",
      "artifact": "points/000.armory",
      "point": { "index": 0, "events": 634, "sync": true },
      "checkpoint": { "index": 0, "events": 634, "point": true },
      "skip": 1,
      "replayEvents": 210,
      "outcome": "crash",
      "crashed": true,
      "crashParked": true,
      "result": { "exitCode": null, "signal": 9, "stdout": "", "stderr": "", "ms": 180 },
      "check": { "command": "/work/bin/mydb check /work", "exitCode": 1, "stdout": "CORRUPT a.db", "stderr": "" },
      "applied": 1,
      "novelCalls": 3,
      "finding": {
        "artifact": "chaos/findings/008.armory",
        "sha256": "...",
        "bytes": 12345,
        "changedChunks": 2,
        "repro": "armory fire 'chaos/findings/008.armory' -- '/work/bin/mydb check /work'"
      },
      "duplicateOf": null,
      "error": null
    }
  ]
}
```

`changedChunks` compares the finding snapshot's resolved 256 KiB chunk list
with the checkpoint's. `uniqueStates` groups findings by `snapshot.sha256`.
`stdout`/`stderr` are truncated to 4 KiB; the finding artifact's inline trace
holds the full events.

## Finding artifact

A normal `armory/2` artifact:

- `snapshot`: the machine after the fault and checker, as a normal chunked
  snapshot (unchanged chunks are shared through the store; `--inline-findings`
  writes one self-contained file).
- `trace`: the branch's syscall records, with `faulted` set on the faulted exit.
- `chaos`: the fault, target, check, baseline, outcome and repro.
- `kernel`, `distro`, `cpus`, `memory`, `setup` copied from the journal.

`armory show finding.armory` prints the chaos fields. `armory fire` and
`armory serve` treat it like any other machine.

## What is not deterministic

Wall-clock and random reads are not taped in v0.8, and stdin/network are not
recorded. A branch that diverges before the target is reported
(`missed`/`diverged`); it is never counted as a finding. The fault is exact in
the *call* it targets, not in an instruction offset. The power-loss branch
uses the in-memory root's last-fsync point; a true power cut from a durable
block device is the next step.

## Security

No host kernel facility is used: the gate is compiled into the guest kernel
and written through the wasm memory the host already owns. No root, ptrace,
seccomp, eBPF or FUSE. The guest can still read the host directory it is given
(and only that), as `record`/`boot` already allow.
