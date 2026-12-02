// The rack: freeze one Linux, fire many copies of it.
//
// unkernel boots a real Linux 7.x kernel compiled to WebAssembly. It can park
// every task and write the guest memory out as one snapshot; restoring that
// snapshot gives a machine that continues exactly where the frozen one stopped.
// armory turns that into a working tool: build once (snap), run a command on N
// independent machines (fire).
import { readFile, stat } from "node:fs/promises";
import { availableParallelism } from "node:os";
import { resolve } from "node:path";

import { createKernel, decodeSnapshot, encodeSnapshot, fetchDistro } from "unkernel";

import { readArtifact, readHeader, writeArtifact } from "./artifact.mjs";
import { ChunkStore, sha256 } from "./store.mjs";
import { attachTrace } from "./trace.mjs";
import { attachTrap } from "./trap.mjs";

const now = () => performance.now();
const ms = (start) => Math.round(now() - start);

async function distroPath(name) {
	if (!name || name === "none") return undefined;
	return await fetchDistro(name);
}

/**
 * Boot one machine, optionally run a setup command, and freeze it into an
 * artifact. With `trace`, the kernel's syscall rings are part of the artifact
 * too: they are drained while the machine is held for the snapshot, so the
 * records and the state they describe are one cut.
 */
export async function snap({
	out,
	distro = "none",
	setup,
	cpus = 1,
	memory = 1024,
	note,
	kernel,
	trace = false,
	inline = false,
	base = null,
	store,
	rules = [],
	denyUnlisted = false,
}) {
	const chunkStore = store ?? new ChunkStore();
	const bootStart = now();
	const distroImage = await distroPath(distro);
	const kernelPath = kernel ? resolve(kernel) : null;
	const vm = await createKernel({
		cpus,
		memoryMiB: memory,
		...(kernelPath ? { kernel: kernelPath } : {}),
		...(distroImage ? { distro: distroImage } : {}),
	});
	const bootMs = ms(bootStart);

	const release = (await vm.exec("uname", ["-r"])).stdout.trim();
	const kernelInfo = {
		release,
		source: kernelPath ? "file" : "bundled",
		path: kernelPath,
		sha256: kernelPath ? sha256(await readFile(kernelPath)) : null,
	};

	const events = [];
	const reader = trace ? attachTrace(vm) : null;
	const drain = () => {
		if (reader) events.push(...reader.drain());
	};
	const timer = reader ? setInterval(drain, 5) : null;

	try {
		if (setup) {
			const result = await vm.exec("sh", ["-c", setup]);
			if (result.exitCode !== 0) {
				throw new Error(`setup failed with exit ${result.exitCode}: ${(result.stderr || result.stdout).trim()}`);
			}
		}

		// The gate lives in the guest's memory, so a policy written before the
		// snapshot is part of the artifact: every restore enforces it, without
		// a host or a worker to set it up again.
		if (rules.length) {
			try {
				attachTrap(vm, rules, { denyUnlisted });
			} catch (error) {
				throw new Error(`a policy needs the traced kernel: ${error?.message ?? error}`);
			}
		}

		const snapStart = now();
		let encoded;
		if (reader) {
			await vm.snapshot({
				commit: (snapshot) => {
					drain();
					encoded = encodeSnapshot(snapshot);
				},
			});
		} else {
			encoded = encodeSnapshot(await vm.snapshot({ stop: true }));
		}
		const snapshotMs = ms(snapStart);

		const header = await writeArtifact(out, {
			snapshot: encoded,
			trace: reader ? events : null,
			store: chunkStore,
			inline,
			base,
			meta: {
				kernel: kernelInfo,
				distro,
				cpus,
				memory,
				setup: setup ?? null,
				note: note ?? null,
				policy: rules.length ? rules.map(({ nr, path, to, err, count }) => ({ nr, path, to: to || null, err, count })) : null,
				traceDropped: reader ? reader.dropped : null,
			},
		});
		return {
			out,
			bootMs,
			snapshotMs,
			header,
			traceRecords: reader ? events.length : 0,
			store: { newBytes: chunkStore.newBytes, reused: chunkStore.reused, written: chunkStore.written },
		};
	} finally {
		if (timer) clearInterval(timer);
	}
}

/** The kernel an artifact's snapshot was taken with (a restore needs that build). */
async function kernelFor(header, override) {
	const path = override ?? header.kernel?.path;
	if (!path) return undefined; // the SDK's bundled kernel
	try {
		await stat(path);
	} catch {
		throw new Error(`the kernel this artifact was frozen on is gone: ${path} (pass --kernel)`);
	}
	return path;
}

/**
 * Restore `count` independent machines from one artifact and run `command` in
 * each. Every machine gets `ARMORY_MACHINE` (its index) in the environment.
 */
export async function fire(file, { count = 1, command, timeoutMs = 300_000, kernel, store, workers = 0 } = {}) {
	if (!command) throw new Error("fire needs a command");
	const chunkStore = store ?? new ChunkStore();
	const { header, snapshot } = await readArtifact(file, { store: chunkStore });
	const distroImage = await distroPath(header.distro);
	const kernelPath = await kernelFor(header, kernel);

	// Machines run in worker threads, so the restores and the guest CPU time
	// overlap instead of sharing this thread. One machine stays inline: a worker
	// costs more than it saves for a single restore.
	const parallel = Math.max(1, Math.min(count, workers || Math.min(count, availableParallelism())));
	const useWorkers = parallel > 1;

	const wallStart = now();
	const queue = Array.from({ length: count }, (_, index) => index);
	const runs = new Array(count);
	const runOne = async (index) => {
		const start = now();
		try {
			const vm = await createKernel({
				restore: decodeSnapshot(snapshot),
				worker: useWorkers,
				...(kernelPath ? { kernel: kernelPath } : {}),
				...(distroImage ? { distro: distroImage } : {}),
			});
			const restoreMs = ms(start);
			try {
				const result = await vm.exec("sh", ["-c", command], {
					env: { ARMORY_MACHINE: String(index) },
					timeout: timeoutMs,
				});
				return { index, restoreMs, runMs: ms(start), ...result };
			} finally {
				await vm.stop();
			}
		} catch (error) {
			return { index, restoreMs: null, runMs: ms(start), error: String(error?.message ?? error) };
		}
	};
	await Promise.all(
		Array.from({ length: parallel }, async () => {
			for (let index = queue.shift(); index !== undefined; index = queue.shift()) {
				runs[index] = await runOne(index);
			}
		}),
	);
	return { header, runs, wallMs: ms(wallStart), workers: parallel, workerMode: useWorkers };
}

/** Read an artifact's header, and with `trace` also its syscall records. */
export async function show(file, { trace = false, store } = {}) {
	const header = await readHeader(file);
	if (!trace) return { header, trace: null };
	const read = await readArtifact(file, { store: store ?? new ChunkStore() });
	return { header, trace: read.trace };
}
