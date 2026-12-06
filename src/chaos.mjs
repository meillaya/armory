// armory chaos: deterministic syscall-fault exploration of a recorded run.
//
// A journal is a clean run: the command's syscalls, and a checkpoint before it.
// The planner turns every interesting I/O call into a fault plan; a worker
// restores the checkpoint, installs one fault rule, runs the command, and
// checks the result. A crash or a failed checker check becomes a normal
// .armory artifact, so the browser page and `armory fire` can open it.
//
// The fault is aimed by (syscall, comm, path, nth match): the planner counts
// the matching calls the recording made before the target, and the gate skips
// that many. If the replay drifts, the branch is reported as missed instead of
// producing a false finding.
import { mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { availableParallelism } from "node:os";
import { join, relative, resolve } from "node:path";
import { Worker } from "node:worker_threads";

import { createKernel, decodeSnapshot, fetchDistro } from "unkernel";

import { readArtifact, snapshotChunks, writeArtifact } from "./artifact.mjs";
import { checkpointAt, readJournal } from "./journal.mjs";
import { ChunkStore, sha256 } from "./store.mjs";
import { MATCH, WHEN, ACTION, FLAGS, ERRNO, errnoName, formatFault, matchPath } from "./fault.mjs";
import { SYSCALLS } from "./syscalls.mjs";
import { syscallName } from "./trace.mjs";

export const CHAOS_FORMAT = "armory/chaos/1";
export const CHAOS_DIR = "chaos";
export const REPORT_FILE = join(CHAOS_DIR, "report.json");
export const REPORT_MD = join(CHAOS_DIR, "report.md");
export const FINDINGS_DIR = join(CHAOS_DIR, "findings");

const INFRA = new Set(["kwtty", "kwhotplug"]);
const SYSTEM = ["/proc/", "/sys/", "/dev/", "/usr/lib/", "/lib/", "/bin/", "/sbin/", "/etc/ld.so"];

const NR = Object.fromEntries(Object.entries(SYSCALLS).map(([nr, name]) => [name, Number(nr)]));
const PATH_CALLS = new Set([
	"openat", "openat2", "execve", "execveat", "faccessat", "faccessat2",
	"statx", "newfstatat", "unlinkat", "mkdirat", "renameat", "renameat2",
	"readlinkat", "linkat", "symlinkat", "chdir",
]);

const MATRIX = [
	{ names: ["openat", "openat2", "execve", "execveat", "faccessat", "faccessat2", "statx", "newfstatat"], faults: [
		{ kind: "errno", errno: ERRNO.ENOENT },
		{ kind: "errno", errno: ERRNO.EACCES },
		{ kind: "errno", errno: ERRNO.EIO },
	] },
	{ names: ["read", "pread64"], faults: [
		{ kind: "errno", errno: ERRNO.EIO },
		{ kind: "eintr" },
		{ kind: "short" },
	] },
	{ names: ["write", "pwrite64"], faults: [
		{ kind: "errno", errno: ERRNO.ENOSPC },
		{ kind: "errno", errno: ERRNO.EIO },
		{ kind: "eintr" },
		{ kind: "short" },
		{ kind: "crash" },
		{ kind: "powerloss" },
	] },
	{ names: ["fsync", "fdatasync"], faults: [
		{ kind: "errno", errno: ERRNO.EIO },
		{ kind: "post-error", errno: ERRNO.EIO },
	] },
	{ names: ["renameat", "renameat2", "linkat", "symlinkat", "unlinkat", "mkdirat"], faults: [
		{ kind: "errno", errno: ERRNO.EIO },
		{ kind: "errno", errno: ERRNO.ENOSPC },
		{ kind: "errno", errno: ERRNO.EACCES },
	] },
	{ names: ["getdents64"], faults: [
		{ kind: "errno", errno: ERRNO.EIO },
		{ kind: "short" },
	] },
	{ names: ["connect"], faults: [
		{ kind: "errno", errno: ERRNO.ECONNREFUSED },
		{ kind: "errno", errno: ERRNO.ETIMEDOUT },
	] },
	{ names: ["sendto"], faults: [{ kind: "errno", errno: ERRNO.EPIPE }, { kind: "errno", errno: ERRNO.EIO }] },
	{ names: ["recvfrom"], faults: [{ kind: "errno", errno: ERRNO.EIO }, { kind: "eintr" }] },
	{ names: ["mmap"], faults: [{ kind: "errno", errno: ERRNO.ENOMEM }, { kind: "errno", errno: ERRNO.EAGAIN }] },
	{ names: ["fallocate"], faults: [{ kind: "errno", errno: ERRNO.ENOSPC }, { kind: "errno", errno: ERRNO.EIO }] },
];

const FAULT_NAMES = ["errno", "short", "crash", "eintr", "post-error", "powerloss"];
const SNAPSHOT_OUTCOMES = new Set(["crash", "corrupt"]);
const now = () => performance.now();
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const traceShape = (event) => `${event.nr}:${event.name ?? ""}:${event.comm ?? ""}`;

const exists = async (path) => {
	try {
		await stat(path);
		return true;
	} catch {
		return false;
	}
};

const truncate = (text, limit = 4096) => {
	const value = String(text ?? "");
	return value.length > limit ? value.slice(0, limit) + "…" : value;
};

export function normalizeCheck(result) {
	return {
		exitCode: result?.exitCode ?? null,
		signal: result?.signal ?? null,
		stdout: String(result?.stdout ?? "").replace(/\s+$/, ""),
		stderr: String(result?.stderr ?? "").replace(/\s+$/, ""),
	};
}

export function checkMatches(baseline, result) {
	if (!baseline) return true;
	const now = normalizeCheck(result);
	return now.exitCode === baseline.exitCode && now.stdout === baseline.stdout && now.stderr === baseline.stderr;
}

const pathCall = (name) => PATH_CALLS.has(name);

function systemPath(path) {
	return SYSTEM.some((prefix) => path.startsWith(prefix));
}

function pathWanted(path, patterns) {
	if (!patterns.length) return !systemPath(path);
	return patterns.some((pattern) => {
		if (/[*?]/.test(pattern)) return matchPath(pattern, path, MATCH.glob);
		if (pattern.endsWith("/")) return path.startsWith(pattern);
		return path === pattern || path.startsWith(pattern + "/");
	});
}

/** Pair enter records with their exits, and follow the fds each call names. */
export function pairCalls(events) {
	const pending = new Map();
	const fds = new Map();
	const calls = [];
	for (let index = 0; index < events.length; index++) {
		const event = events[index];
		if (event.kind === "exit") {
			const stack = pending.get(`${event.pid}:${event.nr}`);
			const enter = stack?.pop();
			if (enter) {
				enter.exit = event;
				enter.ret = event.ret;
				enter.exitIndex = index;
				if (event.nr === NR.openat || event.nr === NR.openat2) {
					if (event.ret >= 0 && enter.path) fds.set(`${event.tgid}:${event.ret}`, enter.path);
				} else if (event.nr === NR.close) {
					if (enter.args[0] >= 0) fds.delete(`${event.tgid}:${enter.args[0]}`);
				} else if (event.nr === NR.dup || event.nr === NR.dup3) {
					if (event.ret >= 0) {
						const from = fds.get(`${event.tgid}:${enter.args[0]}`);
						if (from) fds.set(`${event.tgid}:${event.ret}`, from);
					}
				}
			}
			continue;
		}
		if (event.kind !== "enter") continue;
		const name = syscallName(event.nr);
		const fd = event.args?.[0];
		const call = {
			traceIndex: index,
			nr: event.nr,
			name,
			comm: event.comm,
			pid: event.pid,
			tgid: event.tgid,
			path: pathCall(name) ? event.name ?? "" : "",
			args: event.args ?? [],
			ts: event.ts,
			exit: null,
			ret: null,
			fdPath: !pathCall(name) && Number.isFinite(fd) && fd >= 0 ? fds.get(`${event.tgid}:${fd}`) ?? null : null,
		};
		const stack = pending.get(`${event.pid}:${event.nr}`) ?? [];
		stack.push(call);
		pending.set(`${event.pid}:${event.nr}`, stack);
		calls.push(call);
	}
	return calls;
}

const matrixFor = (name) => MATRIX.find((entry) => entry.names.includes(name));

function shortLength(call) {
	const ret = Number(call.ret);
	if (!Number.isFinite(ret) || ret <= 0) return 0;
	if (call.name === "getdents64") {
		const count = Number(call.args?.[2] ?? ret);
		const want = Math.min(Math.max(1, ret - 24), Math.max(1, count));
		return want < ret ? want : Math.max(1, ret - 1);
	}
	return Math.max(1, Math.floor(ret / 2));
}

function faultRule(call, spec) {
	const rule = {
		nr: call.nr,
		comm: call.comm ?? "",
		path: call.path ?? "",
		match: MATCH.exact,
		skip: 0,
		count: 1,
		when: WHEN.enter,
		action: ACTION.err,
		value: 0,
		argIndex: -1,
		argValue: 0,
		shrink: 0,
		flags: 0,
	};
	if (spec.kind === "errno") {
		rule.status = "errno";
		rule.action = ACTION.err;
		rule.value = spec.errno;
	} else if (spec.kind === "eintr") {
		rule.status = "eintr";
		rule.when = WHEN.exit;
		rule.action = ACTION.eintr;
	} else if (spec.kind === "post-error") {
		rule.status = "post-error";
		rule.when = WHEN.exit;
		rule.action = ACTION.ret;
		rule.value = -spec.errno;
	} else if (spec.kind === "short" || spec.kind === "crash") {
		const length = shortLength(call);
		if (length <= 0) return null;
		rule.status = spec.kind;
		rule.action = ACTION.setArg;
		rule.argIndex = 2;
		rule.argValue = length;
		if (spec.kind === "crash") rule.flags = FLAGS.park | FLAGS.kill;
	} else {
		return null;
	}
	return rule;
}

/** Count the calls matching a rule before `to`, the way the kernel counts. */
export function countMatches(events, from, to, rule) {
	let count = 0;
	for (let index = Math.max(0, from); index < to && index < events.length; index++) {
		const event = events[index];
		if (event.kind !== "enter") continue;
		if (rule.nr >= 0 && event.nr !== rule.nr) continue;
		if (rule.comm && event.comm !== rule.comm) continue;
		if (rule.path) {
			if (!event.name) continue;
			if (!matchPath(rule.path, event.name, rule.match)) continue;
		}
		count++;
	}
	return count;
}

const strategyPick = (list, max, strategy) => {
	if (list.length <= max) return list;
	if (strategy === "first") return list.slice(0, max);
	if (strategy === "coverage") {
		const groups = new Map();
		for (const candidate of list) {
			const group = groups.get(candidate.spec.kind) ?? [];
			group.push(candidate);
			groups.set(candidate.spec.kind, group);
		}
		const queues = [...groups.values()].map((group) => group.slice().sort((a, b) => a.call.traceIndex - b.call.traceIndex));
		const picked = [];
		while (picked.length < max && queues.some((queue) => queue.length)) {
			for (const queue of queues) {
				if (picked.length >= max) break;
				if (queue.length) picked.push(queue.shift());
			}
		}
		return picked.sort((a, b) => a.call.traceIndex - b.call.traceIndex);
	}
	if (strategy.startsWith("random:")) {
		let seed = Number(strategy.slice("random:".length)) || 1;
		const picked = list.slice();
		for (let i = picked.length - 1; i > 0; i--) {
			seed = (seed * 1664525 + 1013904223) >>> 0;
			const j = seed % (i + 1);
			[picked[i], picked[j]] = [picked[j], picked[i]];
		}
		return picked.slice(0, max).sort((a, b) => a.call.traceIndex - b.call.traceIndex);
	}
	const picked = [];
	const seen = new Set();
	for (let i = 0; i < max; i++) {
		const at = Math.round((i * (list.length - 1)) / Math.max(1, max - 1));
		if (seen.has(at)) continue;
		seen.add(at);
		picked.push(list[at]);
	}
	return picked;
};

/**
 * Turn a journal and its trace into fault branches. Pure: no VMs, no writes.
 * The returned branches carry the exact rule (with its skip count) and the
 * target call, ready for the runner.
 */
export function planChaos({ journal, events, at = 0, max = 200, faults = null, paths = [], comm = null, allIo = false, strategy = "coverage", maxReplay = 50_000 } = {}) {
	if (!journal) throw new Error("chaos: no journal");
	if (!Array.isArray(events) || !events.length) throw new Error("the journal has no trace to plan from");
	if (journal.dropped) throw new Error(`the journal dropped ${journal.dropped} trace records; re-record with a smaller --every or a larger ring`);
	const checkpoint = checkpointAt(journal, at);
	if (!checkpoint) throw new Error("the journal has no checkpoint to restore");
	const journalPoints = (journal.points ?? []).slice().sort((a, b) => a.events - b.events);
	const pointBefore = (index, sync = false) => {
		let found = null;
		for (const point of journalPoints) {
			if (point.events > index) break;
			if (!sync || point.sync) found = point;
		}
		return found;
	};
	const wanted = typeof faults === "string" ? faults.split(",").map((value) => value.trim()).filter(Boolean) : faults;
	const allowed = wanted === null || wanted?.includes("all") ? new Set(FAULT_NAMES) : new Set(wanted);
	const unknown = [...allowed].filter((name) => !FAULT_NAMES.includes(name));
	if (unknown.length) throw new Error(`--fault takes ${FAULT_NAMES.join(", ")} or all, not ${unknown.join(", ")}`);
	const pathList = typeof paths === "string" ? [paths] : paths ?? [];
	if (allowed.size === 0) throw new Error(`--fault takes ${FAULT_NAMES.join(", ")} or all`);

	const calls = pairCalls(events);
	const eligible = [];
	for (const call of calls) {
		const matrix = matrixFor(call.name);
		if (!matrix) continue;
		if (INFRA.has(call.comm)) continue;
		if (comm && call.comm !== comm) continue;
		const target = call.path || call.fdPath;
		if (target) {
			if (!pathWanted(target, pathList)) continue;
		} else if (pathList.length || !allIo) {
			continue;
		}
		if (!Number.isFinite(call.ret) || call.ret < 0) continue;
		if ((call.name === "read" || call.name === "pread64" || call.name === "write" || call.name === "pwrite64" || call.name === "getdents64") && call.ret <= 0) continue;
		call.matrix = matrix;
		eligible.push(call);
	}

	let targetComm = comm;
	if (!targetComm) {
		const counts = new Map();
		for (const call of eligible) counts.set(call.comm, (counts.get(call.comm) ?? 0) + 1);
		targetComm = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
	}
	const warnings = [];
	if (targetComm && ["sh", "ash", "busybox", "dash"].includes(targetComm)) {
		warnings.push(`the command's comm is "${targetComm}", which the shell shares; skip counts may drift. Use a real binary or --comm.`);
	}

	const candidates = [];
	const skipped = [];
	for (const call of eligible) {
		if (targetComm && call.comm !== targetComm) continue;
		for (const spec of call.matrix.faults) {
			if (!allowed.has(spec.kind)) continue;
			let rule;
			if (spec.kind === "powerloss") {
				// Power loss: roll back to the last fsync before this write and
				// kill the process before it can redo the lost writes.
				const point = pointBefore(call.traceIndex, true);
				if (!point) {
					skipped.push({ traceIndex: call.traceIndex, reason: "no fsync point before this write" });
					continue;
				}
				rule = {
					nr: -1,
					comm: call.comm,
					path: "",
					match: MATCH.exact,
					skip: 0,
					count: 1,
					when: WHEN.enter,
					action: ACTION.err,
					value: ERRNO.EINTR,
					argIndex: -1,
					argValue: 0,
					shrink: 0,
					flags: FLAGS.kill,
					class: 0,
					status: "powerloss",
					point,
				};
			} else {
				rule = faultRule(call, spec);
			}
			if (!rule) continue;
			const key = `${call.traceIndex}:${spec.kind}:${spec.errno ?? rule.argValue}`;
			if (candidates.some((candidate) => candidate.key === key)) continue;
			candidates.push({ key, call, spec, rule });
		}
	}
	const selected = strategyPick(candidates, Math.max(1, Number(max)), strategy);
	const branches = [];
	let id = 0;
	for (const candidate of selected) {
		const { call, spec, rule } = candidate;
		const point = spec.kind === "powerloss" ? rule.point : pointBefore(call.traceIndex);
		const start = point && point.events >= checkpoint.events ? point : null;
		const startEvents = start ? start.events : checkpoint.events;
		const replayEvents = call.traceIndex - startEvents;
		if (replayEvents > maxReplay) {
			skipped.push({ traceIndex: call.traceIndex, reason: `replay distance ${replayEvents} > ${maxReplay}` });
			continue;
		}
		if (replayEvents < 0) {
			skipped.push({ traceIndex: call.traceIndex, reason: `the checkpoint starts after the call (${startEvents})` });
			continue;
		}
		rule.skip = spec.kind === "powerloss" ? 0 : countMatches(events, startEvents, call.traceIndex, rule);
		id++;
		branches.push({
			id: String(id).padStart(3, "0"),
			kind: spec.kind,
			status: rule.status,
			mode: start ? "resume" : "replay",
			artifact: start ? start.artifact : checkpoint.artifact,
			point: start ? { index: start.index, events: start.events, sync: !!start.sync } : null,
			target: {
				traceIndex: call.traceIndex,
				nr: call.nr,
				name: call.name,
				comm: call.comm,
				path: call.path,
				fdPath: call.fdPath,
				baselineRet: call.ret,
			},
			fault: {
				kind: spec.kind,
				text: spec.kind === "powerloss" ? `powerloss:${call.name}${call.path ? ":" + call.path : ""}` : formatFault(rule),
				when: rule.when === WHEN.exit ? "exit" : "enter",
				action: rule.action,
				errno: spec.errno ? errnoName(spec.errno) : null,
				shrink: spec.kind === "short" || spec.kind === "crash" ? Number(rule.argValue) : 0,
				flags: [...(rule.flags & FLAGS.park ? ["park"] : []), ...(rule.flags & FLAGS.kill ? ["kill"] : [])],
			},
			rule,
			checkpoint: { index: start ? start.index : checkpoint.index, events: startEvents, point: !!start },
			skip: rule.skip,
			replayEvents,
			expectedRet: spec.kind === "powerloss" ? -ERRNO.EINTR : spec.kind === "errno" ? -spec.errno : spec.kind === "eintr" ? -ERRNO.EINTR : spec.kind === "post-error" ? -spec.errno : Number(rule.argValue),
		});
	}
	return {
		calls,
		eligible,
		branches,
		skipped,
		comm: targetComm,
		checkpoint,
		warnings,
		faults: FAULT_NAMES.filter((name) => allowed.has(name)),
	};
}

async function baselineCheck(dir, journal, { check, kernel, store, timeoutMs }) {
	const entry = journal.checkpoints[journal.checkpoints.length - 1];
	if (!entry) throw new Error("the journal has no checkpoint after the command");
	const { snapshot } = await readArtifact(join(resolve(dir), entry.artifact), { store });
	const image = journal.distro && journal.distro !== "none" ? await fetchDistro(journal.distro) : undefined;
	const vm = await createKernel({
		restore: decodeSnapshot(snapshot),
		...(kernel ? { kernel: resolve(kernel) } : journal.kernel?.path ? { kernel: journal.kernel.path } : {}),
		...(image ? { distro: image } : {}),
	});
	try {
		const result = await vm.exec("sh", ["-c", check], { timeout: timeoutMs });
		return normalizeCheck(result);
	} finally {
		await vm.stop().catch(() => {});
	}
}

function reportMarkdown(report) {
	const lines = [
		`# armory chaos: ${report.journal.command}`,
		"",
		`- created: ${report.created}`,
		`- baseline: exit ${report.baseline.exitCode}${report.baseline.check ? ` · check ${report.baseline.check.exitCode === 0 ? "ok" : `exit ${report.baseline.check.exitCode}`}` : ""}`,
		`- plan: ${report.plan.branches} branches from ${report.plan.eligible} eligible calls`,
		`- result: ${report.summary.findings} finding${report.summary.findings === 1 ? "" : "s"} (${report.summary.crash} crash, ${report.summary.corrupt} corrupt, ${report.summary.error} error), ${report.summary.survived} survived, ${report.summary.missed} missed`,
		"",
	];
	const findings = report.branches.filter((branch) => branch.finding && !branch.duplicateOf);
	if (findings.length) {
		lines.push("## Findings", "", "| # | call | path | fault | outcome | exit | check |", "|---|---|---|---|---|---|---|");
		for (const branch of findings) {
			const check = branch.check ? `${branch.check.exitCode === 0 ? "ok" : "fail"}` : "—";
			lines.push(`| ${branch.id} | ${branch.target.name} | ${branch.target.path || branch.target.fdPath || ""} | ${branch.fault.text} | ${branch.outcome} | ${branch.result?.signal ? `signal ${branch.result.signal}` : branch.result?.exitCode} | ${check} |`);
		}
		lines.push("", "```sh", findings[0].finding.repro, "```", "");
	}
	return lines.join("\n") + "\n";
}

function workerData(snapshot, kernelModule, kernelPath, distroPath, cpus, memoryMiB, command, check, baseline, timeoutMs, extra = {}) {
	return {
		snapshot,
		kernelModule,
		kernelPath,
		distroPath,
		cpus,
		memoryMiB,
		command,
		check,
		baselineCheck: baseline,
		timeoutMs,
		...extra,
	};
}

function runJob(worker, job, timeoutMs) {
	return new Promise((resolvePromise, reject) => {
		let settled = false;
		const done = (value) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			worker.off("message", onMessage);
			worker.off("error", onError);
			worker.off("exit", onExit);
			resolvePromise(value);
		};
		const fail = (error) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			worker.off("message", onMessage);
			worker.off("error", onError);
			worker.off("exit", onExit);
			reject(error);
		};
		const onMessage = (message) => {
			if (message?.job === job.id && message.type === "result") done(message);
		};
		const onError = (error) => fail(error);
		const onExit = (code) => fail(new Error(`the chaos worker exited (${code})`));
		const timer = setTimeout(() => fail(new Error(`branch ${job.id} timed out after ${timeoutMs} ms`)), timeoutMs + 10_000);
		worker.on("message", onMessage);
		worker.once("error", onError);
		worker.once("exit", onExit);
		worker.postMessage({ type: "run", job });
	});
}

/**
 * Run the planned branches. The main thread owns all artifact writes: a worker
 * only returns the encoded snapshot of a finding, which avoids two workers
 * racing on the chunk store and keeps the store a single writer.
 */
export async function runChaos(dir, options = {}) {
	const {
		at = 0,
		max = 200,
		parallel = 0,
		faults = null,
		paths = [],
		comm = null,
		allIo = false,
		check = null,
		timeoutMs = 60_000,
		maxReplay = 50_000,
		strategy = "coverage",
		keepState = false,
		noDedupe = false,
		inlineFindings = false,
		force = false,
		kernel = null,
		store,
		planOnly = false,
		failOn = ["crash", "corrupt"],
	} = options;
	const out = resolve(dir);
	const { journal } = await readJournal(out);
	if (journal.error) throw new Error(`the recorded command did not finish: ${journal.error}`);
	if (journal.result && journal.result.exitCode !== 0) throw new Error(`the recorded command exited ${journal.result.exitCode}; record a clean run (or fix the command) first`);
	if (!journal.trace) throw new Error("the journal has no trace: record it on the traced kernel");
	if (!planOnly && (await exists(join(out, REPORT_FILE))) && !force) throw new Error(`${join(out, REPORT_FILE)} already exists (pass --force)`);
	const traceText = await readFile(join(out, journal.trace.file), "utf8");
	const events = traceText.split("\n").filter(Boolean).map((line) => JSON.parse(line));
	const plan = planChaos({ journal, events, at, max, faults, paths, comm, allIo, strategy, maxReplay });
	if (!plan.branches.length) {
		return { dir: out, plan, report: null, reason: "no eligible calls (try --path, --comm, --all-io or --fault)" };
	}
	if (planOnly) {
		return { dir: out, plan, baseline: null, report: null };
	}
	if (!journal.kernel?.path) {
		throw new Error("this journal was recorded on the SDK's bundled kernel; record it with --kernel kernels/kwtrace.wasm so chaos has the kernel file and the fault gate");
	}

	const kernelPath = resolve(kernel ?? journal.kernel?.path ?? "kernels/kwtrace.wasm");
	if (!(await exists(kernelPath))) throw new Error(`the kernel ${kernelPath} is missing; pass --kernel`);
	const kernelBytes = await readFile(kernelPath);
	if (journal.kernel?.sha256 && sha256(kernelBytes) !== journal.kernel.sha256) {
		throw new Error(`${kernelPath} is not the kernel this journal was recorded on (sha256 differs); pass the journal's kernel`);
	}
	const kernelModule = await WebAssembly.compile(kernelBytes);
	if (!WebAssembly.Module.exports(kernelModule).some((entry) => entry.name === "kw_fault" && entry.kind === "global")) {
		throw new Error(`${kernelPath} has no kw_fault; rebuild the traced kernel with the fault gate (kernel/README.md)`);
	}
	const distroPath = journal.distro && journal.distro !== "none" ? await fetchDistro(journal.distro) : undefined;

	const chunkStore = store ?? new ChunkStore();
	const checkpoint = plan.checkpoint;
	const checkpointPath = join(out, checkpoint.artifact);
	const { snapshot } = await readArtifact(checkpointPath, { store: chunkStore });
	const shared = new SharedArrayBuffer(snapshot.length);
	new Uint8Array(shared).set(snapshot);

	let baseline = null;
	if (check) {
		baseline = { command: check, ...(await baselineCheck(out, journal, { check, kernel: kernelPath, store: chunkStore, timeoutMs })) };
		if (baseline.exitCode !== 0) {
			throw new Error(`the baseline check failed (exit ${baseline.exitCode}): ${truncate(baseline.stderr || baseline.stdout, 500)}`);
		}
	}

	const started = now();
	const count = Math.max(1, Math.min(plan.branches.length, Number(parallel) || Math.min(8, availableParallelism())));
	const staticData = workerData(
		shared,
		kernelModule,
		kernelPath,
		distroPath,
		journal.cpus ?? 1,
		journal.memory ?? 512,
		journal.command,
		check,
		baseline,
		timeoutMs,
		{
			journalDir: out,
			storePath: chunkStore.dir,
			faultAddr: journal.faultAddr ?? 0,
			wrap: journal.wrap ?? null,
		},
	);
	const results = new Map();
	let next = 0;
	const take = () => (next < plan.branches.length ? plan.branches[next++] : null);

	const workerLoop = async () => {
		let worker = new Worker(new URL("./chaos-worker.mjs", import.meta.url), { workerData: staticData, execArgv: [] });
		try {
			while (true) {
				const branch = take();
				if (!branch) break;
				const job = {
					id: branch.id,
					mode: branch.mode ?? "replay",
					artifact: branch.artifact,
					point: branch.point ?? null,
					kind: branch.kind,
					rule: branch.rule,
					command: journal.wrap?.wrapped ?? journal.command,
					wrap: journal.wrap ?? null,
					expectedRet: branch.expectedRet,
					check: !!check,
					baselineCheck: baseline,
					snapshotOutcomes: [...SNAPSHOT_OUTCOMES],
					keepState,
				};
				let message;
				try {
					message = await runJob(worker, job, timeoutMs);
				} catch (error) {
					await worker.terminate().catch(() => {});
					worker = new Worker(new URL("./chaos-worker.mjs", import.meta.url), { workerData: staticData, execArgv: [] });
					message = { type: "result", job: job.id, outcome: "hang", error: String(error?.message ?? error), events: [], shapes: [], faulted: false };
				}
				results.set(branch.id, { branch, message });
			}
		} finally {
			await worker.terminate().catch(() => {});
		}
	};
	await Promise.all(Array.from({ length: count }, workerLoop));

	const wallMs = Math.round(now() - started);
	const mkdirFindings = async () => {
		await mkdir(join(out, FINDINGS_DIR), { recursive: true });
		await mkdir(join(out, CHAOS_DIR), { recursive: true });
	};
	await mkdirFindings();
	const baselineShapes = new Set(events.filter((event) => event.kind === "enter" && !INFRA.has(event.comm)).map(traceShape));

	// Dedupe before writing: a branch that reached the same state as another
	// finding does not need its own expensive artifact.
	const groups = new Map();
	const branches = [];
	for (const branch of plan.branches) {
		const entry = results.get(branch.id);
		if (!entry) continue;
		const { message } = entry;
		const outcome = message.outcome ?? "error";
		let duplicateOf = null;
		const key = message.encoded
			? `${outcome}|${message.check?.exitCode}|${message.check?.stdout}|${sha256(Buffer.from(message.encoded))}`
			: null;
		if (key && !noDedupe) {
			const found = groups.get(key);
			if (found) duplicateOf = found;
			else groups.set(key, branch.id);
		}
		const row = {
			...branch,
			outcome,
			crashed: outcome === "crash",
			powered: !!message.powered,
			crashParked: !!message.crashParked,
			result: message.result ? {
				exitCode: message.result.exitCode ?? null,
				signal: message.result.signal ?? null,
				stdout: truncate(message.result.stdout),
				stderr: truncate(message.result.stderr),
				ms: message.result.ms ?? null,
			} : null,
			check: message.check ? { command: check, ...normalizeCheck(message.check) } : null,
			applied: message.applied ?? message.fault?.matched ?? 0,
			novelCalls: (message.shapes ?? []).filter((shape) => !baselineShapes.has(shape)).length,
			duplicateOf,
			finding: null,
			error: message.error ?? message.checkError ?? null,
		};
		if (message.encoded && !duplicateOf) {
			const findingPath = join(out, FINDINGS_DIR, `${branch.id}.armory`);
			const meta = {
				kernel: { ...journal.kernel, path: kernelPath, sha256: sha256(kernelBytes) },
				distro: journal.distro ?? "none",
				cpus: journal.cpus ?? 1,
				memory: journal.memory ?? 512,
				setup: journal.setup ?? null,
				puts: journal.puts ?? [],
				note: `chaos finding ${branch.id}: ${branch.fault.text} on ${branch.target.path || branch.target.fdPath || `fd ${branch.target.name}`} (${outcome}${row.check ? `, check ${row.check.exitCode === 0 ? "ok" : "failed"}` : ""})`,
				chaos: {
					format: CHAOS_FORMAT,
					finding: branch.id,
					outcome,
					fault: branch.fault,
					target: branch.target,
					checkpoint: branch.checkpoint,
					skip: branch.skip,
					command: journal.command,
					check: row.check,
					baseline,
					repro: `armory fire '${relative(out, findingPath)}' -- '${check ?? "true"}'`,
				},
			};
			try {
				const header = await writeArtifact(findingPath, {
					snapshot: Buffer.from(message.encoded),
					trace: message.events ?? null,
					store: chunkStore,
					inline: inlineFindings,
					meta,
				});
				const findingChunks = await snapshotChunks(findingPath, { store: chunkStore });
				const baseChunks = await snapshotChunks(checkpointPath, { store: chunkStore });
				let changed = 0;
				if (findingChunks && baseChunks) for (let i = 0; i < Math.max(findingChunks.length, baseChunks.length); i++) if (findingChunks[i]?.sha256 !== baseChunks[i]?.sha256) changed++;
				row.finding = {
					artifact: relative(out, findingPath),
					sha256: header.snapshot.sha256,
					bytes: (await stat(findingPath)).size,
					changedChunks: changed,
					repro: meta.chaos.repro,
				};
			} catch (error) {
				row.error = `writing the finding: ${error?.message ?? error}`;
			}
		} else if (message.encoded && duplicateOf) {
			row.finding = branches.find((candidate) => candidate.id === duplicateOf)?.finding ?? null;
		}
		branches.push(row);
	}

	const summary = {
		branches: branches.length,
		completed: branches.length,
		findings: branches.filter((branch) => ["crash", "corrupt", "error", "hang"].includes(branch.outcome)).length,
		crash: branches.filter((branch) => branch.outcome === "crash").length,
		corrupt: branches.filter((branch) => branch.outcome === "corrupt").length,
		error: branches.filter((branch) => branch.outcome === "error").length,
		hang: branches.filter((branch) => branch.outcome === "hang").length,
		missed: branches.filter((branch) => branch.outcome === "missed").length,
		survived: branches.filter((branch) => branch.outcome === "survived").length,
		uniqueStates: new Set(branches.filter((branch) => branch.finding).map((branch) => branch.finding.sha256)).size,
		wallMs,
		parallel: count,
	};
	const report = {
		format: CHAOS_FORMAT,
		created: new Date().toISOString(),
		journal: {
			dir: out,
			command: journal.command,
			kernel: journal.kernel,
			memory: journal.memory,
			cpus: journal.cpus,
			events: journal.events,
		},
		baseline: {
			checkpoint: checkpoint.index,
			exitCode: journal.result?.exitCode ?? null,
			check: baseline,
		},
		plan: {
			calls: plan.calls.length,
			eligible: plan.eligible.length,
			branches: branches.length,
			faults: Object.fromEntries(plan.faults.map((kind) => [kind, plan.branches.filter((branch) => branch.kind === kind).length])),
			skipped: plan.skipped,
		},
		summary,
		branches,
	};
	await writeFile(join(out, REPORT_FILE), JSON.stringify(report, null, 2) + "\n");
	await writeFile(join(out, REPORT_MD), reportMarkdown(report));
	return { dir: out, plan, baseline, report, findings: branches.filter((branch) => branch.finding) };
}

/** Read a chaos report's header, for serve and --list. */
export async function readChaosReport(dir) {
	const out = resolve(dir);
	const report = JSON.parse(await readFile(join(out, REPORT_FILE), "utf8"));
	if (report.format !== CHAOS_FORMAT) throw new Error(`${out}: ${REPORT_FILE} is ${report.format ?? "not a chaos report"}, want ${CHAOS_FORMAT}`);
	return { dir: out, report };
}

export { MATRIX, FAULT_NAMES, SNAPSHOT_OUTCOMES };
