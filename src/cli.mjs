#!/usr/bin/env node
// armory: a rack of ready-to-fire Linux machines.
import { parseArgs } from "node:util";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";

import { artifactSize } from "./artifact.mjs";
import { boot } from "./boot.mjs";
import { readChaosReport, runChaos } from "./chaos.mjs";
import { cluster, readJournal, record, replay, rewind } from "./journal.mjs";
import { derivePolicy, formatRule, parsePolicy, policyRules } from "./policy.mjs";
import { fire, show, snap } from "./rack.mjs";
import { ChunkStore } from "./store.mjs";
import { serve } from "./serve.mjs";
import { errnoName, parseRule } from "./trap.mjs";
import { syscallName, traceCommand } from "./traced.mjs";

const HELP = `armory — a rack of ready-to-fire Linux machines

Usage:
  armory snap [--out FILE] [--distro none|alpine|debian] [--setup CMD]
              [--cpus N] [--memory MiB] [--note TEXT] [--trace] [--kernel FILE]
              [--fail RULE] [--redirect RULE] [--policy FILE]
              [--inline | --base FILE] [--store DIR]
  armory fire FILE [-n COUNT] [--workers N] [--kernel FILE] [--store DIR]
                   [--json] -- COMMAND
  armory show FILE [--json] [--trace] [--store DIR]
  armory demo [-n COUNT]
  armory trace [--kernel FILE] [--cpus N] [--only-nr N] [--max N] [--fail RULE]
               [--redirect RULE] [--policy FILE] [--json] -- COMMAND
  armory policy DIR [--out FILE] [--json]
  armory boot [--distro alpine|debian|none] [--memory MiB] [--kernel FILE]
              [--mount HOSTDIR:GUESTPATH[:ro]] [--data FILE] [--no-net]
              [--input TEXT]
  armory serve [ARTIFACT|DIR] [--port N] [--host HOST] [--store DIR] [--kernel FILE]
  armory record DIR [--every N] [--max-checkpoints N] [--memory MiB] [--cpus N]
                    [--setup CMD] [--put HOSTFILE:GUESTPATH[:MODE]]
                    [--points] [--point-every N] [--point-comm NAME]
                    [--kernel FILE] [--distro NAME] [--store DIR] -- COMMAND
  armory rewind DIR [--list] [--at N] [--trace] [--fail RULE] [--redirect RULE]
                    [--json] [--kernel FILE] -- [COMMAND]
  armory replay DIR [--at N] [--trace] [--fail RULE] [--redirect RULE]
                    [--exact-time] [--no-compare] [--json] [--kernel FILE]
  armory cluster DIR [--at N] [--count N] [--json]
  armory chaos DIR [--at N] [--max N] [--parallel N] [--fault KIND]
                   [--path GLOB] [--comm NAME] [--all-io] [--check CMD]
                   [--chaos-timeout MS] [--plan] [--list] [--json] [--force]
                   [--kernel FILE]
  armory --help | --version

snap freezes one real Linux kernel into a single .armory file. fire restores
COUNT independent machines from it and runs COMMAND in each; every machine sees
its index as $ARMORY_MACHINE. The default distro is "none" (the base busybox
system, no download); "alpine" and "debian" fetch a distro image once.

A snapshot lives in the chunk store (default $ARMORY_STORE or ~/.cache/armory)
unless --inline asks for one self-contained file; --base keeps only the chunks
that differ from an earlier artifact. --trace records the machine's syscalls
into the same artifact (it needs the traced kernel).

trace boots the traced kernel (default kernels/kwtrace.wasm, or $ARMORY_KERNEL)
and prints the syscalls COMMAND made, with the paths they named.

serve hands a browser page the artifacts of a directory (or one file), their
snapshot chunks, and the kernels they were frozen on; the page fires machines
in tabs, one Web Worker each, and keeps chunks in OPFS. Open the printed URL.

record runs COMMAND on the traced kernel and writes a journal: the syscall
trace, plus a checkpoint snapshot every N records (and one before and after
the command). rewind restores the last checkpoint at or before --at and runs a
command in that machine — the files, processes and clock of that moment.

boot puts a whole machine in front of you: a distro (Alpine by default) on the
traced kernel, its console on this terminal, Ctrl-] to leave. --input scripts
it: the text is typed at the prompt and the output printed. The base shell is
--distro none. record, snap, trace and cluster then run on the same kernel.

policy derives the syscalls and paths a recorded run used and writes them as
allow rules. snap --policy FILE bakes that allowlist into the artifact: every
restore denies a syscall no rule allows (EPERM). trace --policy FILE runs a
command under the allowlist.

replay re-runs the command a journal recorded, from a checkpoint (the start by
default), and compares the syscalls it makes with the recorded ones: how many
match, and the first divergences. It is how a run is checked for determinism,
and with --fail/--redirect it is a what-if run. --exact-time serves the wall
clock values the recording saw, so a command that reads the clock replays
exactly.

chaos (alias fuzz) turns a recorded run into a fault matrix: it finds the I/O
calls, replays each one with a kw_fault rule, and reports crashes, failed
checks and missed faults. --fault picks errno, short, crash, eintr,
post-error or powerloss. --check runs a checker after each branch; a corrupt
result is a finding. A finding is a normal .armory artifact under
chaos/findings/, so serve can open it in the tab and fire can run it from the
command line.

record --points harvests mid-run snapshots at KW_TRAP_PARK: one after every
fsync and one every --point-every I/O calls. The command runs on a detachable
pty with its output and a done/status marker in /run/armory, so a chaos branch
can restore a nearby point and resume the original process instead of replaying
from the start. A powerloss branch restores the point after the last fsync
before a write, kills the process before it can redo the lost writes, and runs
the checker against the durable state.

--fail RULE makes a syscall answer an error instead of running: RULE is
SYSCALL[:PATH][=ERRNO], for example openat:/etc/passwd=EACCES, openat=ENOENT
or *=EIO (ERRNO defaults to EACCES). --redirect RULE sends a path-naming call
somewhere else instead: SYSCALL:FROM=TO, e.g. openat:/etc/passwd=/etc/group
(TO is written over the program's own argument, so it must fit). Both need the
traced kernel; on rewind they are how a replayed run diverges from the
recorded one.`;

const safeId = (name) =>
	basename(name)
		.replace(/[^A-Za-z0-9._-]+/g, "-")
		.replace(/^[-.]+/, "") || "run";

const kb = (bytes) => `${(bytes / 1024).toFixed(1)} KiB`;
const mib = (bytes) => `${(bytes / 1024 / 1024).toFixed(1)} MiB`;

function printRun(run) {
  if (run.error) {
    console.log(`  #${run.index}  restore ${run.restoreMs ?? "-"} ms  run ${run.runMs} ms  ERROR`);
    console.log(`      ${run.error}`);
    return;
  }
  const code = run.exitCode ?? `signal ${run.signal}`;
  console.log(`  #${run.index}  restore ${run.restoreMs} ms  run ${run.runMs} ms  exit ${code}`);
  const text = (run.stdout + run.stderr).replace(/\n+$/, "");
  if (text) console.log(text.split("\n").map((line) => `      ${line}`).join("\n"));
}

function printPolicy(policy) {
  if (!policy?.length) return;
  const lines = policy.map((rule) => {
    const call = rule.nr === -1 ? "any" : syscallName(rule.nr);
    return `${call}${rule.path ? ":" + rule.path : ""} -> ${rule.to ?? errnoName(rule.err)}`;
  });
  console.log(`  policy    ${lines.join(", ")}`);
}

async function cmdSnap(values) {
  const explicit = [...(values.fail ?? []), ...(values.redirect ?? [])].map((rule) => parseRule(rule));
  const policy = values.policy ? parsePolicy(await readFile(values.policy, "utf8")) : null;
  const result = await snap({
    out: values.out,
    distro: values.distro ?? "none",
    setup: values.setup,
    cpus: Number(values.cpus),
    memory: Number(values.memory),
    note: values.note,
    kernel: values.kernel,
    trace: values.trace,
    inline: values.inline,
    base: values.base,
    store: values.store ? new ChunkStore(values.store) : undefined,
    rules: [...explicit, ...(policy ?? [])],
    denyUnlisted: !!policy,
  });
  const header = result.header;
  const size = await artifactSize(result.out);
  console.log(`snap ${result.out}`);
  console.log(`  kernel    ${header.kernel.release} (${header.kernel.source}${header.kernel.path ? ": " + header.kernel.path : ""})`);
  console.log(`  boot      ${result.bootMs} ms`);
  console.log(`  memory    ${header.memory} MiB (${header.cpus} cpu)`);
  console.log(`  snapshot  ${result.snapshotMs} ms, ${mib(header.snapshot.bytes)} raw`);
  if (header.snapshot.storage === "inline") {
    console.log(`  artifact  ${mib(size)} (inline)`);
  } else {
    const own = header.snapshot.chunks.filter(Boolean).length;
    const inherited = header.snapshot.inherited ?? 0;
    console.log(`  chunks    ${own} new, ${result.store.reused} reused, ${mib(result.store.newBytes)} written to the store`);
    if (header.snapshot.base) console.log(`  base      ${header.snapshot.base.path} (${inherited} inherited)`);
    console.log(`  artifact  ${mib(size)}`);
  }
  if (result.traceRecords) {
    console.log(`  trace     ${result.traceRecords} syscalls${header.traceDropped ? `, ${header.traceDropped} dropped` : ""}`);
  }
  if (header.setup) console.log(`  setup     ${header.setup}`);
  printPolicy(header.policy);
}

async function cmdFire(values, positionals) {
  const [file, ...rest] = positionals;
  if (!file) throw new Error("fire needs an artifact: armory fire FILE -- COMMAND");
  const command = rest.join(" ");
  const result = await fire(file, {
    count: Number(values.count),
    command,
    workers: Number(values.workers),
    kernel: values.kernel,
    store: values.store ? new ChunkStore(values.store) : undefined,
  });
  if (values.json) {
    console.log(JSON.stringify({ file, ...result }, null, 2));
  } else {
    console.log(
      `fire ${file}: ${result.runs.length} machines in ${result.wallMs} ms ` +
        `on ${result.workers} ${result.workerMode ? "workers" : "thread"} ` +
        `(kernel ${result.header.kernel.release}, ${mib(result.header.snapshot.bytes)} snapshot)`,
    );
    for (const run of result.runs) printRun(run);
  }
  const failed = result.runs.filter((run) => run.error || run.exitCode !== 0);
  return failed.length === 0 ? 0 : 1;
}

function printTraceSummary(events) {
  const counts = new Map();
  let enters = 0;
  for (const event of events) {
    if (event.kind !== "enter") continue;
    enters++;
    const name = syscallName(event.nr);
    counts.set(name, (counts.get(name) ?? 0) + 1);
  }
  console.log(`  timeline  ${enters} syscalls`);
  for (const [name, count] of [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10)) {
    console.log(`    ${name.padEnd(18)} ${count}`);
  }
}

async function cmdShow(values, positionals) {
  const [file] = positionals;
  if (!file) throw new Error("show needs an artifact: armory show FILE");
  const { header, trace } = await show(file, {
    trace: values.trace,
    store: values.store ? new ChunkStore(values.store) : undefined,
  });
  if (values.json) {
    console.log(JSON.stringify({ file, header, trace }, null, 2));
    return 0;
  }
  const size = await artifactSize(file);
  console.log(`${file}`);
  console.log(`  format    ${header.format}`);
  console.log(`  created   ${header.created}`);
  console.log(`  kernel    ${header.kernel.release} (${header.kernel.source}${header.kernel.path ? ": " + header.kernel.path : ""}, ${header.cpus} cpu)`);
  console.log(`  snapshot  ${mib(header.snapshot.bytes)} ${header.snapshot.storage}, artifact ${mib(size)}`);
  if (header.snapshot.base) {
    console.log(`  base      ${header.snapshot.base.path} (${header.snapshot.inherited} of ${header.snapshot.chunks.length} chunks inherited)`);
  }
  if (header.trace) {
    console.log(`  trace     ${header.trace.records} records, ${mib(header.trace.packedBytes)} packed${header.traceDropped ? `, ${header.traceDropped} dropped` : ""}`);
  }
  if (header.chaos) {
    console.log(`  chaos     ${header.chaos.outcome} · ${header.chaos.fault?.text ?? "?"}${header.chaos.check?.command ? ` · check ${header.chaos.check.command}` : ""}`);
  }
  for (const put of header.puts ?? []) console.log(`  put       ${put.host} -> ${put.guest} (${put.mode ?? "755"})`);
  if (header.setup) console.log(`  setup     ${header.setup}`);
  if (header.note) console.log(`  note      ${header.note}`);
  printPolicy(header.policy);
  if (trace) printTraceSummary(trace);
  return 0;
}

async function cmdTrace(values, positionals) {
  const command = positionals.join(" ");
  if (!command) throw new Error("trace needs a command: armory trace -- COMMAND");
  const kernel = values.kernel ?? process.env.ARMORY_KERNEL ?? "kernels/kwtrace.wasm";
  const onlyNr = values["only-nr"] === undefined ? -1 : Number(values["only-nr"]);
  const max = Number(values.max);
  const policy = values.policy ? parsePolicy(await readFile(values.policy, "utf8")) : null;
  const { result, events, elapsedMs, dropped, trap } = await traceCommand(kernel, command, {
    memoryMiB: Number(values.memory),
    cpus: Number(values.cpus),
    onlyNr,
    fails: values.fail ?? [],
    redirects: values.redirect ?? [],
    policy,
  });

  // Pair each enter with its exit so a row can show the return value.
  const pending = new Map();
  const rows = [];
  for (const event of events) {
    const key = event.pid + ":" + event.nr;
    if (event.kind === "enter") {
      const row = { ...event, ret: undefined };
      pending.set(key, row);
      rows.push(row);
    } else if (pending.has(key)) {
      pending.get(key).ret = event.ret;
      pending.delete(key);
    }
  }
  const t0 = events.length ? events[0].ts : 0;

  if (values.json) {
    console.log(JSON.stringify({ command, exitCode: result.exitCode, stdout: result.stdout, stderr: result.stderr, elapsedMs, dropped, trap, syscalls: rows }, null, 2));
    return result.exitCode ?? 0;
  }
  console.log(
    `trace: exit ${result.exitCode} in ${elapsedMs} ms, ${rows.length} syscalls, ${dropped} dropped (kernel ${values.kernel ?? "default"})`,
  );
  printTrapped(trap);
  if (result.stdout.trim()) process.stdout.write(result.stdout.endsWith("\n") ? result.stdout : result.stdout + "\n");
  const show = (value) => {
    if (value < 0) return String(value);
    if (value > 4095) return "0x" + value.toString(16);
    return String(value);
  };
  for (const row of rows.slice(0, max)) {
    const at = ((row.ts - t0) / 1e6).toFixed(2).padStart(8);
    const ret = row.ret === undefined ? "" : ` = ${show(row.ret)}`;
    const name = row.name ? ` ${row.name}` : "";
    console.log(`  ${at}ms [${row.cpu}] ${row.comm}:${row.pid} ${syscallName(row.nr)}(${row.args.slice(0, 3).map(show).join(", ")})${name}${ret}`);
  }
  if (rows.length > max) console.log(`  ... ${rows.length - max} more`);
  return result.exitCode ?? 0;
}

async function cmdServe(values, positionals) {
	const [target] = positionals;
	const server = await serve({
		target: target ? resolve(target) : undefined,
		port: Number(values.port),
		host: values.host,
		store: values.store ? new ChunkStore(values.store) : undefined,
		kernel: values.kernel,
		log: (line) => console.log(line),
	});
	try {
		const response = await fetch(`${server.url}api/artifacts`);
		const data = await response.json();
		console.log(`  target    ${data.target}`);
		console.log(`  store     ${data.store}`);
		console.log(`  artifacts ${data.artifacts.length}`);
		for (const artifact of data.artifacts) {
			const header = artifact.header;
			const memory = header.memory ?? (artifact.facts?.memoryBytes ? Math.round(artifact.facts.memoryBytes / 1024 / 1024) : null);
			const bits = [
				`${header.kernel?.release ?? "?"}`,
				`${artifact.facts?.cpus ?? header.cpus ?? 1} cpu`,
				memory ? `${memory} MiB` : "memory in snapshot",
				`${artifact.chunks?.length ?? 0} chunks`,
			];
			if (header.trace) bits.push(`${header.trace.records} syscalls`);
			console.log(`    ${artifact.id.padEnd(14)} ${bits.join(" · ")}`);
		}
	} catch (error) {
		console.log(`  (could not list artifacts: ${error?.message ?? error})`);
	}
	console.log("  open the URL above; ctrl-c to stop.");
	await new Promise((resolvePromise) => {
		const stop = async () => {
			await server.close();
			resolvePromise();
		};
		process.once("SIGINT", stop);
		process.once("SIGTERM", stop);
	});
	return 0;
}

async function cmdBoot(values) {
	const scripted = values.input !== undefined;
	if (scripted) {
		let typed = values.input.replace(/\\n/g, "\n").replace(/\\t/g, "\t");
		if (!typed.endsWith("\n")) typed += "\n";
		const result = await boot({
			distro: values.distro ?? "alpine",
			memory: Number(values.memory),
			kernel: values.kernel,
			mounts: values.mount ?? [],
			data: values.data,
			net: !values["no-net"],
			input: typed,
		});
		process.stdout.write(result.output);
		return 0;
	}
	const result = await boot({
		distro: values.distro ?? "alpine",
		memory: Number(values.memory),
		kernel: values.kernel,
		mounts: values.mount ?? [],
		data: values.data,
		net: !values["no-net"],
		timeoutMs: Number(values.timeout) * 1000,
	});
	return result ? 0 : 1;
}

async function cmdRecord(values, positionals) {
	const [dir, ...rest] = positionals;
	if (!dir) throw new Error("record needs a directory: armory record DIR -- COMMAND");
	const command = rest.join(" ");
	if (!command) throw new Error("record needs a command after --");
	const result = await record(dir, {
		command,
		every: Number(values.every),
		memory: Number(values.memory),
		cpus: Number(values.cpus),
		setup: values.setup,
		kernel: values.kernel,
		distro: values.distro ?? "none",
		store: values.store ? new ChunkStore(values.store) : undefined,
		timeoutMs: Number(values.timeout),
		maxCheckpoints: Number(values["max-checkpoints"]),
		breaks: values.break ?? [],
		puts: values.put ?? [],
		points: !!values.points,
		pointEvery: Number(values["point-every"]),
		pointComm: values["point-comm"] ?? "",
	});
	const journal = result.journal;
	if (values.json) {
		console.log(JSON.stringify(journal, null, 2));
		return 0;
	}
	console.log(`record ${dir}`);
	console.log(`  command     ${command}`);
	console.log(`  kernel      ${journal.kernel.release} (${journal.kernel.source}${journal.kernel.path ? ": " + journal.kernel.path : ""})`);
	console.log(`  syscalls    ${journal.events} records${journal.dropped ? `, ${journal.dropped} DROPPED` : ""}`);
	if (journal.result) console.log(`  command     exit ${journal.result.exitCode}`);
	if (journal.error) console.log(`  command     failed: ${journal.error}`);
	for (const put of journal.puts ?? []) console.log(`  put         ${put.host} -> ${put.guest} (${put.mode}, ${put.sha256.slice(0, 12)})`);
	if (journal.points?.length) console.log(`  points      ${journal.points.length} mid-run park checkpoint${journal.points.length === 1 ? "" : "s"} (${journal.points.filter((point) => point.sync).length} after fsync)`);
	console.log(`  checkpoints ${journal.checkpoints.length}`);
	for (const entry of journal.checkpoints) {
		const inherited = entry.inherited ? ` (${entry.inherited} chunks inherited)` : "";
		console.log(`    #${entry.index}  ${String(entry.events).padStart(6)} records  ${mib(entry.bytes)}  ${entry.artifact}${inherited}`);
	}
	for (const warning of journal.warnings ?? []) console.log(`  warning     ${warning}`);
	for (const failure of journal.failures) console.log(`  warning     ${failure}`);
	return 0;
}

function printTrapped(trap) {
	for (const rule of trap ?? []) {
		if (!rule.matched) continue;
		const call = rule.nr === -1 ? "any syscall" : syscallName(rule.nr);
		const action = rule.to ? `-> ${rule.to}` : `-> ${errnoName(rule.err)}`;
		console.log(`  trapped   ${call}${rule.path ? ":" + rule.path : ""} ${action} x${rule.matched}`);
	}
}

async function cmdPolicy(values, positionals) {
	const [dir] = positionals;
	if (!dir) throw new Error("policy needs a journal: armory policy DIR [--out FILE]");
	const { journal } = await readJournal(dir);
	if (!journal.trace) throw new Error(`${dir}: the journal has no trace to derive a policy from`);
	const events = (await readFile(join(dir, journal.trace.file), "utf8"))
		.split("\n")
		.filter(Boolean)
		.map((line) => JSON.parse(line));
	const policy = derivePolicy(events);
	const rules = policyRules(policy);
	if (values.out) await writeFile(values.out, rules.map(formatRule).join("\n") + "\n");
	if (values.json) {
		console.log(JSON.stringify({ policy, rules: rules.map(formatRule) }, null, 2));
		return 0;
	}
	console.log(`policy ${dir}: ${policy.calls} calls, ${policy.syscalls.length} syscalls, ${rules.length} allow rules`);
	for (const syscall of policy.syscalls.slice(0, 20)) console.log(`  ${syscall.name.padEnd(18)} ${syscall.count}`);
	if (policy.syscalls.length > 20) console.log(`  ... ${policy.syscalls.length - 20} more`);
	if (values.out) console.log(`  written   ${values.out} (${rules.length} rules)`);
	return 0;
}

async function cmdCluster(values, positionals) {
	const [dir] = positionals;
	if (!dir) throw new Error("cluster needs a journal: armory cluster DIR [--at N] [--count N]");
	const count = values.count === undefined ? 4 : Number(values.count);
	const { runs, wallMs } = await cluster(dir, {
		at: values.at === undefined ? 0 : Number(values.at),
		count,
		store: values.store ? new ChunkStore(values.store) : undefined,
		timeoutMs: Number(values.timeout),
	});
	const failed = runs.filter((run) => run.error || (run.result?.exitCode ?? 1) !== 0);
	if (values.json) {
		console.log(JSON.stringify({
			count,
			wallMs,
			runs: runs.map((run) => ({
				index: run.index,
				ms: run.ms,
				error: run.error ?? null,
				checkpoint: run.checkpoint?.index ?? null,
				exitCode: run.result?.exitCode ?? null,
				match: run.match ?? null,
			})),
		}, null, 2));
		return failed.length ? 1 : 0;
	}
	const checkpoint = runs[0]?.checkpoint;
	console.log(`cluster ${dir} -> #${checkpoint?.index ?? "?"} · ${count} machines in ${(wallMs / 1000).toFixed(1)} s`);
	for (const run of runs) {
		const label = `  #${run.index}`;
		if (run.error) {
			console.log(`${label}  error: ${run.error}`);
			continue;
		}
		const exit = run.result?.exitCode ?? run.result?.signal ?? "?";
		const match = run.match ? `${run.match.matched}/${run.match.compared}` : "not compared";
		console.log(`${label}  exit ${exit} · ${match} calls match · ${(run.ms / 1000).toFixed(1)} s`);
	}
	console.log(failed.length ? `  ${failed.length} failed` : "  all green");
	return failed.length ? 1 : 0;
}

async function cmdReplay(values, positionals) {
	const [dir] = positionals;
	if (!dir) throw new Error("replay needs a journal: armory replay DIR [--at N]");
	const result = await replay(dir, {
		at: values.at === undefined ? 0 : Number(values.at),
		kernel: values.kernel,
		store: values.store ? new ChunkStore(values.store) : undefined,
		fails: values.fail ?? [],
		redirects: values.redirect ?? [],
		compare: !values["no-compare"],
		exactTime: values["exact-time"],
		timeoutMs: Number(values.timeout),
	});
	const entry = result.checkpoint;
	if (values.json) {
		console.log(JSON.stringify({ checkpoint: entry, result: result.result, match: result.match, trap: result.trap }, null, 2));
		return result.result?.exitCode ?? 0;
	}
	console.log(`replay ${dir} -> #${entry.index} (${entry.events} records)`);
	const output = (result.result.stdout + result.result.stderr).replace(/\n+$/, "");
	if (output) console.log(output.split("\n").map((line) => `  ${line}`).join("\n"));
	console.log(`  exit ${result.result.exitCode ?? result.result.signal}`);
	printTrapped(result.trap);
	if (result.match) {
		const { compared, matched, recorded, replayed, diverged } = result.match;
		const percent = compared ? ((matched / compared) * 100).toFixed(1) : "0.0";
		console.log(`  trace     ${matched}/${compared} records match (${percent}%), recorded ${recorded}, replayed ${replayed}`);
		for (const row of diverged.slice(0, 5)) console.log(`    at ${row.at}: expected ${row.expected}, got ${row.actual}`);
	}
	if (values.trace) printTraceSummary(result.events);
	return result.result?.exitCode ?? 0;
}

async function cmdChaos(values, positionals) {
	const [dir] = positionals;
	if (!dir) throw new Error("chaos needs a journal: armory chaos DIR");
	if (values.list) {
		const { report } = await readChaosReport(dir);
		if (values.json) {
			console.log(JSON.stringify(report, null, 2));
			return 0;
		}
		console.log(`chaos ${report.journal.command}`);
		console.log(`  created     ${report.created}`);
		console.log(`  baseline    exit ${report.baseline.exitCode}${report.baseline.check ? ` · check ${report.baseline.check.exitCode === 0 ? "ok" : `exit ${report.baseline.check.exitCode}`}` : ""}`);
		console.log(`  branches    ${report.summary.branches} (${report.summary.crash} crash, ${report.summary.corrupt} corrupt, ${report.summary.error} error, ${report.summary.hang} hang, ${report.summary.missed} missed, ${report.summary.survived} survived)`);
		for (const branch of report.branches.filter((row) => row.finding && !row.duplicateOf)) {
			console.log(`    #${branch.id}  ${branch.target.name}${branch.target.path ? ":" + branch.target.path : ""}  ${branch.fault.text}  ${branch.outcome}  ${branch.finding.artifact}`);
		}
		return 0;
	}
	const faults = (values.fault ?? ["all"]).flatMap((value) => String(value).split(",")).map((value) => value.trim()).filter(Boolean);
	const failOn = (values["fail-on"] ?? "crash,corrupt").split(",").map((value) => value.trim()).filter(Boolean);
	const result = await runChaos(dir, {
		at: values.at === undefined ? 0 : Number(values.at),
		max: values.max === undefined ? 200 : Number(values.max),
		parallel: values.parallel === undefined ? 0 : Number(values.parallel),
		faults,
		paths: values.path ?? [],
		comm: values.comm ?? null,
		allIo: !!values["all-io"],
		check: values.check ?? null,
		timeoutMs: Number(values["chaos-timeout"] ?? values.timeout),
		maxReplay: Number(values["max-replay"]),
		strategy: values.strategy ?? "coverage",
		keepState: !!values["keep-state"],
		noDedupe: !!values["no-dedupe"],
		inlineFindings: !!values["inline-findings"],
		force: !!values.force,
		kernel: values.kernel,
		store: values.store ? new ChunkStore(values.store) : undefined,
		planOnly: !!values.plan,
		failOn,
	});
	if (values.json) {
		console.log(JSON.stringify(result.report ?? { plan: result.plan, reason: result.reason }, null, 2));
	} else if (result.plan) {
		if (values.plan) {
			console.log(`chaos ${dir}: ${result.plan.branches.length} branches from ${result.plan.eligible.length} eligible calls`);
			console.log(`  checkpoint  #${result.plan.checkpoint.index} (${result.plan.checkpoint.events} records) · comm ${result.plan.comm ?? "?"}`);
		} else {
			console.log(`chaos ${dir}: ${result.plan.branches.length} branches from ${result.plan.eligible.length} eligible calls · comm ${result.plan.comm ?? "?"} · checkpoint #${result.plan.checkpoint.index}`);
		}
		for (const warning of result.plan.warnings ?? []) console.log(`  warning     ${warning}`);
		if (values.plan) {
			for (const branch of result.plan.branches) {
				console.log(`  #${branch.id}  ${branch.target.name}${branch.target.path ? ":" + branch.target.path : branch.target.fdPath ? ":" + branch.target.fdPath : ""}  ${branch.fault.text}  skip ${branch.skip}  replay ${branch.replayEvents}`);
			}
			for (const skipped of result.plan.skipped ?? []) console.log(`  skipped     record ${skipped.traceIndex}: ${skipped.reason}`);
		}
		if (!result.report) {
			console.log(`  (plan only; run without --plan to execute)`);
			return 0;
		}
	}
	if (!result.report) {
		console.log(result.reason ?? "no branches");
		return 0;
	}
	const report = result.report;
	console.log(`chaos ${dir} -> ${report.summary.branches} branches in ${(report.summary.wallMs / 1000).toFixed(1)} s on ${report.summary.parallel} workers`);
	console.log(`  baseline    exit ${report.baseline.exitCode}${report.baseline.check ? ` · check ${report.baseline.check.exitCode === 0 ? "ok" : `exit ${report.baseline.check.exitCode}`}` : ""}`);
	console.log(`  findings    ${report.summary.crash} crash, ${report.summary.corrupt} corrupt, ${report.summary.error} error, ${report.summary.hang} hang, ${report.summary.survived} survived · ${report.summary.uniqueStates} unique state${report.summary.uniqueStates === 1 ? "" : "s"}`);
	const findings = report.branches.filter((branch) => branch.finding && !branch.duplicateOf);
	for (const branch of findings.slice(0, 20)) {
		const exit = branch.result?.signal ? `signal ${branch.result.signal}` : `exit ${branch.result?.exitCode ?? "?"}`;
		const check = branch.check ? (branch.check.exitCode === 0 ? "check ok" : "check FAILED") : "";
		console.log(`  #${branch.id}  ${branch.target.name}${branch.target.path ? ":" + branch.target.path : ""}  ${branch.fault.text}  ${branch.outcome}  ${exit}${check ? " · " + check : ""}  ${branch.finding.artifact}`);
	}
	if (findings.length > 20) console.log(`  ... ${findings.length - 20} more findings in ${join(dir, "chaos/report.md")}`);
	console.log(`  report      ${join(dir, "chaos/report.json")}, ${join(dir, "chaos/report.md")}`);
	console.log(`  serve       node src/cli.mjs serve ${dir}`);
	if (findings[0]) {
		const found = findings[0];
		const id = `${safeId(dir)}-f${found.id}`;
		const command = values.check ?? "";
		console.log(`  open        http://127.0.0.1:8080/?artifact=${encodeURIComponent(id)}&count=1&fire=1&command=${encodeURIComponent(command)}`);
	}
	const failed = report.branches.filter((branch) => failOn.includes(branch.outcome));
	return failed.length ? 1 : 0;
}

async function cmdRewind(values, positionals) {
	const [dir, ...rest] = positionals;
	if (!dir) throw new Error("rewind needs a journal: armory rewind DIR --at N -- COMMAND");
	const { journal } = await readJournal(dir);
	const command = rest.join(" ");
	if (values.list || !command) {
		console.log(`${dir}`);
		console.log(`  command     ${journal.command}`);
		console.log(`  kernel      ${journal.kernel.release} (${journal.kernel.source}${journal.kernel.path ? ": " + journal.kernel.path : ""})`);
		console.log(`  syscalls    ${journal.events} records${journal.dropped ? `, ${journal.dropped} dropped` : ""}`);
		for (const entry of journal.checkpoints) {
			console.log(`    #${entry.index}  ${String(entry.events).padStart(6)} records  guest ${entry.guestMs} ms  ${entry.artifact}`);
		}
		if (!command) console.log("  rewind to one with: armory rewind DIR --at N -- COMMAND");
		return 0;
	}
	const result = await rewind(dir, {
		at: values.at === undefined ? undefined : Number(values.at),
		command,
		kernel: values.kernel,
		store: values.store ? new ChunkStore(values.store) : undefined,
		trace: values.trace,
		fails: values.fail ?? [],
		redirects: values.redirect ?? [],
		timeoutMs: Number(values.timeout),
	});
	if (values.json) {
		console.log(JSON.stringify({ checkpoint: result.checkpoint, result: result.result, events: result.events, trap: result.trap }, null, 2));
		return result.result?.exitCode ?? 0;
	}
	const entry = result.checkpoint;
	console.log(`rewind ${dir} -> #${entry.index} (${entry.events} records, guest ${entry.guestMs} ms)`);
	if (result.result) {
		const output = (result.result.stdout + result.result.stderr).replace(/\n+$/, "");
		if (output) console.log(output.split("\n").map((line) => `  ${line}`).join("\n"));
		console.log(`  exit ${result.result.exitCode ?? result.result.signal}`);
	}
	printTrapped(result.trap);
	if (values.trace) {
		printTraceSummary(result.events);
		if (result.dropped) console.log(`  dropped ${result.dropped} records`);
	}
	return result.result?.exitCode ?? 0;
}

async function cmdDemo(values) {
  const dir = await mkdtemp(join(tmpdir(), "armory-demo-"));
  const out = join(dir, "base.armory");
  try {
    await cmdSnap({
      out,
      distro: "none",
      setup: "mkdir -p /work && echo ready > /work/marker",
      cpus: "1",
      note: "armory demo",
      trace: false,
      inline: false,
      base: null,
      store: null,
      kernel: null,
    });
    const code = await cmdFire({ count: values.count, json: false }, [
      out,
      "uname -r; cat /work/marker; echo machine=$ARMORY_MACHINE; echo 6*7=$((6*7))",
    ]);
    return code;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      out: { type: "string", short: "o", default: "base.armory" },
      distro: { type: "string" },
      input: { type: "string" },
      mount: { type: "string", multiple: true },
      "no-net": { type: "boolean", default: false },
      data: { type: "string" },
  setup: { type: "string" },
      put: { type: "string", multiple: true },
      points: { type: "boolean", default: false },
      "point-every": { type: "string", default: "16" },
      "point-comm": { type: "string", default: "" },
      cpus: { type: "string", default: "1" },
      note: { type: "string" },
      count: { type: "string", short: "n", default: "4" },
      kernel: { type: "string" },
      workers: { type: "string", default: "0" },
      trace: { type: "boolean", default: false },
      inline: { type: "boolean", default: false },
      base: { type: "string" },
      store: { type: "string" },
      "only-nr": { type: "string" },
      every: { type: "string", default: "1000" },
      "max-checkpoints": { type: "string", default: "64" },
      break: { type: "string", multiple: true },
      fail: { type: "string", multiple: true },
      redirect: { type: "string", multiple: true },
      "no-compare": { type: "boolean", default: false },
      "exact-time": { type: "boolean", default: false },
      policy: { type: "string" },
      at: { type: "string" },
      list: { type: "boolean", default: false },
      timeout: { type: "string", default: "600000" },
      port: { type: "string", short: "p", default: "8080" },
      host: { type: "string", default: "127.0.0.1" },
      memory: { type: "string", default: "1024" },
      max: { type: "string", default: "200" },
      fault: { type: "string", multiple: true },
      path: { type: "string", multiple: true },
      comm: { type: "string" },
      "all-io": { type: "boolean", default: false },
      check: { type: "string" },
      parallel: { type: "string", default: "0" },
      "max-replay": { type: "string", default: "50000" },
      strategy: { type: "string", default: "coverage" },
      "keep-state": { type: "boolean", default: false },
      "no-dedupe": { type: "boolean", default: false },
      "inline-findings": { type: "boolean", default: false },
      plan: { type: "boolean", default: false },
      force: { type: "boolean", default: false },
      "fail-on": { type: "string", default: "crash,corrupt" },
      "chaos-timeout": { type: "string", default: "60000" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
      version: { type: "boolean", default: false },
    },
  });

  if (values.version) {
    console.log("armory 0.8.0");
    return 0;
  }
  if (values.help || positionals.length === 0) {
    console.log(HELP);
    return 0;
  }

  const [command, ...rest] = positionals;
  switch (command) {
    case "snap":
      await cmdSnap(values);
      return 0;
    case "fire":
      return await cmdFire(values, rest);
    case "show":
      return await cmdShow(values, rest);
    case "trace":
      return await cmdTrace(values, rest);
    case "serve":
      return await cmdServe(values, rest);
    case "boot":
      return await cmdBoot(values);
    case "record":
      return await cmdRecord(values, rest);
    case "rewind":
      return await cmdRewind(values, rest);
    case "replay":
      return await cmdReplay(values, rest);
    case "cluster":
      return await cmdCluster(values, rest);
    case "chaos":
    case "fuzz":
      return await cmdChaos(values, rest);
    case "policy":
      return await cmdPolicy(values, rest);
    case "demo":
      return await cmdDemo(values);
    default:
      throw new Error(`unknown command ${command}; armory --help`);
  }
}

try {
  const code = await main();
  process.exitCode = code;
  // unkernel's wasm keeps some host handles alive after the last machine stops;
  // a batch tool should not make the shell wait for them.
  setTimeout(() => process.exit(code), 2000).unref();
} catch (error) {
  console.error(`armory: ${error?.message ?? error}`);
  process.exit(1);
}
