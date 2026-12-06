// One chaos branch, in its own worker thread. The snapshot is shared with the
// owner as a SharedArrayBuffer; this worker restores it, installs one fault
// rule, runs the recorded command, and returns a finding's encoded snapshot.
//
// The owner writes every artifact: the worker never touches the chunk store,
// so concurrent branches cannot race on the store's temp files.
import { parentPort, workerData } from "node:worker_threads";

import { createKernel, decodeSnapshot, encodeSnapshot } from "unkernel";

import { ACTION, attachFault } from "./fault.mjs";
import { armSnapshot } from "./journal.mjs";
import { attachTrace } from "./trace.mjs";

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

function normalize(result) {
	return {
		exitCode: result?.exitCode ?? null,
		signal: result?.signal ?? null,
		stdout: String(result?.stdout ?? "").replace(/\s+$/, ""),
		stderr: String(result?.stderr ?? "").replace(/\s+$/, ""),
	};
}

function checkMatches(baseline, result) {
	if (!baseline) return true;
	const value = normalize(result);
	return value.exitCode === baseline.exitCode && value.stdout === baseline.stdout && value.stderr === baseline.stderr;
}

function shape(event) {
	return `${event.nr}:${event.name ?? ""}:${event.comm ?? ""}`;
}

async function branch(job) {
	const started = performance.now();
	const snap = decodeSnapshot(new Uint8Array(workerData.snapshot));
	const vm = await createKernel({
		restore: snap,
		...(workerData.kernelModule ? { kernel: workerData.kernelModule } : { kernel: workerData.kernelPath }),
		...(workerData.distroPath ? { distro: workerData.distroPath } : {}),
		cpus: workerData.cpus,
	});
	const events = [];
	const reader = attachTrace(vm);
	const timer = setInterval(() => events.push(...reader.drain()), 5);
	const fault = attachFault(vm, [job.rule]);
	let crashParked = false;
	let armed = null;
	let result = null;
	let error = null;
	let hang = false;
	let check = null;
	let checkError = null;
	try {
		if (job.rule.flags & (1 | 2)) {
			armed = armSnapshot(vm, {
				dropCaches: false,
				commit: () => {
					crashParked = true;
				},
				hold: () => "continue",
			}).catch(() => {});
		}
		try {
			result = await vm.exec("sh", ["-c", workerData.command], { timeout: workerData.timeoutMs });
		} catch (failure) {
			hang = true;
			error = String(failure?.message ?? failure);
		}
		events.push(...reader.drain());
		if (armed && !crashParked) vm.kernel.snapshotWaiter = null;
		if (armed) await Promise.race([armed, sleep(500)]);
		const state = fault.read()[0] ?? { matched: 0, seen: 0, overflow: 0 };
		fault.off();
		events.push(...reader.drain());
		if (!hang && workerData.check) {
			try {
				const checkResult = await vm.exec("sh", ["-c", workerData.check], { timeout: workerData.timeoutMs });
				check = normalize(checkResult);
			} catch (failure) {
				checkError = String(failure?.message ?? failure);
			}
			events.push(...reader.drain());
		}
		const faulted = events.some((event) => event.kind === "exit" && event.faulted);
		const exitCode = result?.exitCode ?? null;
		const signal = result?.signal ?? (typeof exitCode === "number" && exitCode > 128 ? exitCode - 128 : null);
		const matchedExit = state.matched > 0 && (faulted || events.some((event) =>
			event.kind === "exit" &&
			event.nr === job.rule.nr &&
			(!job.rule.comm || event.comm === job.rule.comm) &&
			event.ret === job.expectedRet));
		let outcome;
		if (hang) outcome = "hang";
		else if (!matchedExit) outcome = "missed";
		else if (checkError) outcome = "error";
		else if (signal) outcome = "crash";
		else if (workerData.check && !checkMatches(workerData.baselineCheck, check)) outcome = "corrupt";
		else if ((exitCode ?? 1) !== 0) outcome = "error";
		else outcome = "survived";

		const finding = job.keepState || (job.snapshotOutcomes ?? []).includes(outcome);
		let encoded = null;
		if (finding && !hang) {
			const final = await vm.snapshot({ stop: true, dropCaches: false });
			const bytes = encodeSnapshot(final);
			encoded = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
		}
		const shapes = events.filter((event) => event.kind === "enter" && event.comm !== "kwtty" && event.comm !== "kwhotplug").map(shape);
		return {
			type: "result",
			job: job.id,
			outcome,
			crashParked,
			result: result ? {
				exitCode,
				signal,
				stdout: result.stdout ?? "",
				stderr: result.stderr ?? "",
				ms: Math.round(performance.now() - started),
			} : null,
			check,
			checkError,
			applied: matchedExit,
			fault: { matched: state.matched, seen: state.seen, overflow: state.overflow, faulted },
			expectedRet: job.expectedRet,
			events: finding ? events : null,
			shapes,
			encoded,
			error,
		};
	} finally {
		clearInterval(timer);
		reader.close();
		await vm.stop().catch(() => {});
	}
}

parentPort.on("message", async (message) => {
	if (message?.type !== "run") return;
	try {
		const result = await branch(message.job);
		const transfer = result.encoded ? [result.encoded] : [];
		parentPort.postMessage(result, transfer);
	} catch (error) {
		parentPort.postMessage({
			type: "result",
			job: message.job?.id,
			outcome: "error",
			error: String(error?.message ?? error),
			events: null,
			shapes: [],
		});
	}
});
