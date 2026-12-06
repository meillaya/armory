# armory chaos

`armory chaos` turns one recorded run into a deterministic matrix of I/O
failures. It is the fault-injection companion to `record`/`replay`, built on
the kernel's `kw_fault` gate (`kernel/kwtrace.h`, `src/fault.mjs`).

## Workflow

```sh
armory record run --kernel kernels/kwtrace.wasm --memory 256 \
  --put ./mydb:/work/bin/mydb --setup 'mkdir -p /work' -- \
  '/work/bin/mydb write /work'

armory chaos run --check '/work/bin/mydb check /work' --path '/work/**'
armory chaos run --plan          # the same matrix, no VMs
armory chaos run --list          # an existing report
armory serve .
```

## A branch

1. Restore the journal's checkpoint (default 0, before the command).
2. Install one `kw_fault` rule: `(syscall, comm, path, skip, action)`.
3. Run the recorded command with the rule on.
4. Detach the rule, run `--check` (if given), classify the outcome.
5. For `crash`/`corrupt`, snapshot the final machine (with the rule off) as
   `chaos/findings/NNN.armory`, a delta against the checkpoint.
6. Compare the branch's trace with the recording. `matched === 0` or a
   mismatched target is `missed`, never a finding.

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
      "fault": { "kind": "crash", "text": "write@before=short:2048+crash", "when": "enter", "action": 2, "shrink": 2048, "flags": ["park", "kill"] },
      "checkpoint": { "index": 0, "events": 0 },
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

The branch replays from the command boundary. Wall-clock and random reads are
not taped in v0.8, and stdin/network are not recorded. A branch that diverges
before the target is reported (`missed`/`diverged`); it is never counted as a
finding. The fault is exact in the *call* it targets, not in an instruction
offset. Exact mid-run forks and a true power-cut (a durable data disk and a
fresh boot) are the next step.

## Security

No host kernel facility is used: the gate is compiled into the guest kernel
and written through the wasm memory the host already owns. No root, ptrace,
seccomp, eBPF or FUSE. The guest can still read the host directory it is given
(and only that), as `record`/`boot` already allow.
