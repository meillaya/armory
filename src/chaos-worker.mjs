// One chaos branch, in its own worker thread.
//
// `replay` branches restore the command-boundary checkpoint and run the
// recorded command (the old model). `resume` branches restore a mid-run
// KW_TRAP_PARK point, patch the fault rule into the snapshot before the first
// instruction, reattach the command's detachable pty, and let the *original*
// process continue to the fault. That is what makes a 200-branch fan-out fast:
// the branch starts at the checkpoint nearest its target, not at syscall zero.
//
// The owner writes every artifact: the worker never touches the chunk store,
// so concurrent branches cannot race on the store's temp files.
import { join } from "node:path";
import { parentPort, workerData } from "node:worker_threads";

import { createKernel, decodeSnapshot, encodeSnapshot } from "unkernel";

import { readArtifact } from "./artifact.mjs";
import { attachFault, inspectFault, patchFault } from "./fault.mjs";
import { armSnapshot } from "./journal.mjs";
import { ChunkStore } from "./store.mjs";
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

function pump(pty) {
	return (async () => {
		try {
			for await (const chunk of pty.output) void chunk;
		} catch {}
	})();
}

async function attachSessions(vm, snap, errors) {
	const pumps = [];
	for (const tty of snap.ttys ?? []) {
		try {
			const pty = await vm.attach(tty);
			pumps.push(pump(pty));
		} catch (error) {
			errors.push(`attaching the command session: ${error?.message ?? error}`);
		}
	}
	return pumps;
}

async function text(vm, path, max = 8192) {
	try {
		// busybox applets through exec, not a shell: a shell poll would share
		// the comm of a shell command and could be caught by its own fault rule.
		const result = await vm.exec("head", ["-c", String(max), path], { timeout: 10_000 });
		return result.stdout ?? "";
	} catch {
		return "";
	}
}

async function fileExists(vm, path) {
	try {
		const result = await vm.exec("test", ["-f", path], { timeout: 10_000 });
		return result.exitCode === 0;
	} catch {
		return false;
	}
}

async function waitFor(vm, path, timeoutMs) {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		if (await fileExists(vm, path)) return true;
		await sleep(50);
	}
	return false;
}

async function branch(job) {
	const started = performance.now();
	const errors = [];
	const events = [];
	let timer = null;
	let reader = null;
	let vm = null;
	let fault = null;
	let result = null;
	let error = null;
	let hang = false;
	let check = null;
	let checkError = null;
	let crashParked = false;
	let powered = false;
	let armed = null;
	try {
		if (job.mode === "resume") {
			// Read the point artifact, patch the rule into its memory, then
			// restore: the resumed process sees the fault from its first
			// instruction, with no host race.
			const { snapshot } = await readArtifact(join(workerData.journalDir, job.artifact), {
				store: new ChunkStore(workerData.storePath),
			});
			const snap = decodeSnapshot(snapshot);
			patchFault(snap, workerData.faultAddr, [job.rule], { on: true });
			vm = await createKernel({
				restore: snap,
				...(workerData.kernelModule ? { kernel: workerData.kernelModule } : { kernel: workerData.kernelPath }),
				...(workerData.distroPath ? { distro: workerData.distroPath } : {}),
				cpus: workerData.cpus,
			});
			const pumps = await attachSessions(vm, snap, errors);
			reader = attachTrace(vm, { keepTail: true });
			timer = setInterval(() => events.push(...reader.drain()), 5);
			fault = inspectFault(vm, 1, workerData.faultAddr);
			const done = workerData.wrap?.done;
			const deadline = workerData.timeoutMs;
			if (done) {
				const ok = await waitFor(vm, done, deadline);
				if (!ok) {
					hang = true;
					error = `the resumed command did not finish within ${deadline} ms`;
				}
			} else {
				hang = true;
				error = "the journal has no command done marker";
			}
			events.push(...reader.drain());
			fault.off();
			if (workerData.wrap) {
				const status = await text(vm, workerData.wrap.status, 64);
				const exitCode = Number.parseInt(status.trim(), 10);
				const stdout = await text(vm, workerData.wrap.out);
				const stderr = await text(vm, workerData.wrap.err);
				result = {
					exitCode: Number.isFinite(exitCode) ? exitCode : null,
					signal: Number.isFinite(exitCode) && exitCode > 128 ? exitCode - 128 : null,
					stdout,
					stderr,
					ms: Math.round(performance.now() - started),
				};
			}
			void Promise.all(pumps);
		} else {
			// The command-boundary replay: restore the checkpoint before the
			// command and run it (wrapped, when the journal has --points).
			const snap = decodeSnapshot(new Uint8Array(workerData.snapshot));
			vm = await createKernel({
				restore: snap,
				...(workerData.kernelModule ? { kernel: workerData.kernelModule } : { kernel: workerData.kernelPath }),
				...(workerData.distroPath ? { distro: workerData.distroPath } : {}),
				cpus: workerData.cpus,
			});
			reader = attachTrace(vm);
			timer = setInterval(() => events.push(...reader.drain()), 5);
			fault = attachFault(vm, [job.rule]);
			if (job.rule.flags & 1) {
				armed = armSnapshot(vm, {
					dropCaches: false,
					commit: () => {
						crashParked = true;
					},
					hold: () => "continue",
				}).catch(() => {});
			}
			try {
				result = await vm.exec("sh", ["-c", job.command ?? workerData.command], { timeout: workerData.timeoutMs });
			} catch (failure) {
				hang = true;
				error = String(failure?.message ?? failure);
			}
			events.push(...reader.drain());
			if (armed && !crashParked) vm.kernel.snapshotWaiter = null;
			if (armed) await Promise.race([armed, sleep(500)]);
			fault.off();
			if (workerData.wrap && !hang) {
				const status = await text(vm, workerData.wrap.status, 64);
				const exitCode = Number.parseInt(status.trim(), 10);
				result = {
					exitCode: Number.isFinite(exitCode) ? exitCode : null,
					signal: Number.isFinite(exitCode) && exitCode > 128 ? exitCode - 128 : null,
					stdout: await text(vm, workerData.wrap.out),
					stderr: await text(vm, workerData.wrap.err),
					ms: Math.round(performance.now() - started),
				};
			}
		}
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
		const state = fault.read()[0] ?? { matched: 0, seen: 0, overflow: 0 };
		const faulted = events.some((event) => event.kind === "exit" && event.faulted);
		const exitCode = result?.exitCode ?? null;
		const signal = result?.signal ?? (typeof exitCode === "number" && exitCode > 128 ? exitCode - 128 : null);
		powered = job.kind === "powerloss";
		const matchedExit = state.matched > 0 && (faulted || events.some((event) =>
			event.kind === "exit" &&
			event.nr === job.rule.nr &&
			(!job.rule.comm || event.comm === job.rule.comm) &&
			event.ret === job.expectedRet));
		let outcome;
		if (hang) outcome = "hang";
		else if (!matchedExit) outcome = "missed";
		else if (checkError) outcome = "error";
		else if (powered) outcome = workerData.check && !checkMatches(workerData.baselineCheck, check) ? "corrupt" : "survived";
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
			powered,
			mode: job.mode ?? "replay",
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
			errors,
		};
	} finally {
		if (timer) clearInterval(timer);
		if (reader) reader.close();
		if (vm) await vm.stop().catch(() => {});
	}
}

parentPort.on("message", async (message) => {
	if (message?.type !== "run") return;
	try {
		const result = await branch(message.job);
		parentPort.postMessage(result, result.encoded ? [result.encoded] : []);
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
