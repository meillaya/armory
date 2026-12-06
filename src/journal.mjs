// A journal: one run of a command on a traced machine, recorded as a chain of
// checkpoint snapshots plus the syscall trace that indexes them. Any checkpoint
// can be restored and continued — or the same command run again from an earlier
// point — because the whole machine state is in the snapshot.
//
//   run/
//     journal.json          the header: command, kernel, checkpoints, trace
//     trace.jsonl           every syscall record of the run
//     snapshots/000.armory  checkpoint 0 (a normal artifact, chunks in the store)
//     snapshots/001.armory  checkpoint 1 (a delta against 000)
//     ...
//
// Checkpoints are taken while the command runs: the kernel's trace rings are
// drained in the snapshot's commit (the machine is held at that exact point),
// then the machine continues. The ring size bounds how many records a busy
// stretch can hold between two times the host gets to run; `dropped` says what
// did not fit.
import { mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { basename, dirname, join, relative, resolve } from "node:path";

import { createKernel, decodeSnapshot, encodeSnapshot, fetchDistro, nodeFs } from "unkernel";

import { readArtifact, writeArtifact } from "./artifact.mjs";
import { ACTION, CLASS, FLAGS, WHEN, attachFault } from "./fault.mjs";
import { ChunkStore, sha256 } from "./store.mjs";
import { attachTrace } from "./trace.mjs";
import { attachTrap, parseRule } from "./trap.mjs";
import { serveClock } from "./clock.mjs";
import { SYSCALLS } from "./syscalls.mjs";

export const JOURNAL_FORMAT = "armory/journal/1";
export const POINT_DIR = "points";
export const WRAP_DIR = "/run/armory";

/** WASM_IRQ_SNAPSHOT (the kernel's asm/irq.h and the host SDK agree). */
const IRQ_SNAPSHOT = 8;

/**
 * Arm a snapshot without asking the guest to park: `snapshot()` raises
 * WASM_IRQ_SNAPSHOT, which would park the machine at its next poll. Clear that
 * bit in the same tick, before the guest runs again; the waiter stays armed and
 * resolves when the kernel parks for its own reason (the gate's break rule).
 */
export function armSnapshot(vm, options) {
	const pending = vm.snapshot(options);
	vm.kernel.clearIrqBits(1 << IRQ_SNAPSHOT);
	return pending;
}
export const JOURNAL_FILE = "journal.json";

const exists = async (path) => {
	try {
		await stat(path);
		return true;
	} catch {
		return false;
	}
};

async function distroImage(name) {
	if (!name || name === "none") return undefined;
	return await fetchDistro(name);
}

const SYNC_NRS = new Set(Object.entries(SYSCALLS)
	.filter(([, name]) => name === "fsync" || name === "fdatasync" || name === "syncfs")
	.map(([nr]) => Number(nr)));

/** Run the command with its stdio in files and a done/status marker. */
function wrapCommand(command) {
	// The ready marker lets the host attach the park watch only after the
	// exec session's own shell startup is over: a checkpoint taken before the
	// command starts would restore a shell, not the command.
	return `mkdir -p ${WRAP_DIR}; : >${WRAP_DIR}/ready; sleep 1; ( ${command} ) </dev/null >${WRAP_DIR}/out 2>${WRAP_DIR}/err; echo $? >${WRAP_DIR}/status; : >${WRAP_DIR}/done`;
}

/**
 * Boot the traced kernel, run `command`, and write a journal of it: one
 * checkpoint every `every` syscall records (plus one before the command and one
 * at its end), each a delta against the previous, and the whole trace.
 */
export async function record(
	dir,
	{ command, every = 1000, memory = 512, cpus = 1, setup, kernel, distro = "none", store, timeoutMs = 600_000, maxCheckpoints = 64, breaks = [], puts = [], points = false, pointEvery = 16, pointComm = "", jit = true } = {},
) {
	if (!command) throw new Error("record needs a command");
	if (points && breaks.length) throw new Error("--points and --break cannot be combined: the park waiter is single");
	if (!Number.isSafeInteger(Number(pointEvery)) || Number(pointEvery) < 1) throw new Error("--point-every must be a positive integer");
	const pointStep = Number(pointEvery);
	const out = resolve(dir);
	if (await exists(join(out, JOURNAL_FILE))) throw new Error(`${out}: ${JOURNAL_FILE} already exists (pick another directory)`);
	const snapdir = join(out, "snapshots");
	await mkdir(snapdir, { recursive: true });

	const chunkStore = store ?? new ChunkStore();
	const image = await distroImage(distro);
	const putList = puts.map((spec, index) => {
		const match = /^(.+?):(\/[^:]*)(?::(\d+))?$/.exec(spec);
		if (!match) throw new Error(`--put HOSTFILE:GUESTPATH[:MODE], not ${JSON.stringify(spec)}`);
		const host = resolve(match[1]);
		const mode = match[3] ?? "755";
		if (!/^[0-7]{3,4}$/.test(mode)) throw new Error(`--put: the mode in ${JSON.stringify(spec)} must be octal, like 755 or 0644`);
		return { host, guest: match[2], mode, mount: `/run/armory-put/${index}` };
	});
	const mounts = {};
	for (const put of putList) mounts[put.mount] = { fs: nodeFs(dirname(put.host)), readOnly: true };
	const vm = await createKernel({
		cpus,
		memoryMiB: memory,
		jit,
		...(kernel ? { kernel: resolve(kernel) } : {}),
		...(image ? { distro: image } : {}),
		...(putList.length ? { mounts } : {}),
	});
	const release = (await vm.exec("uname", ["-r"])).stdout.trim();
	const kernelMeta = {
		release,
		source: kernel ? "file" : "bundled",
		path: kernel ? resolve(kernel) : null,
		sha256: kernel ? sha256(await readFile(resolve(kernel))) : null,
	};

	let setupResult = null;
	const putMeta = [];
	try {
		for (const put of putList) {
			const info = await stat(put.host);
			if (!info.isFile()) throw new Error(`${put.host} is not a file`);
			const result = await vm.exec("sh", ["-c", [
				`mkdir -p '${dirname(put.guest)}'`,
				`cp '${put.mount}/${basename(put.host)}' '${put.guest}'`,
				`chmod ${put.mode} '${put.guest}'`,
			].join(" && ")]);
			if (result.exitCode !== 0) throw new Error(`copying ${put.host} to ${put.guest}: ${(result.stderr || result.stdout).trim()}`);
			putMeta.push({ host: put.host, guest: put.guest, mode: put.mode, sha256: sha256(await readFile(put.host)) });
		}
	} catch (error) {
		await vm.stop().catch(() => {});
		throw error;
	} finally {
		for (const put of putList) {
			const mount = vm.mounts?.get(put.mount);
			if (mount?.mounted) await mount.unmount().catch(() => {});
		}
	}
	if (setup) {
		setupResult = await vm.exec("sh", ["-c", setup]);
		if (setupResult.exitCode !== 0) {
			await vm.stop();
			throw new Error(`setup failed with exit ${setupResult.exitCode}: ${(setupResult.stderr || setupResult.stdout).trim()}`);
		}
	}

	// The kernel must have run a task once before it can be parked for a
	// snapshot; this also keeps the boot's own syscalls out of the trace.
	await vm.exec("sh", ["-c", "true"]);
	let reader;
	try {
		reader = attachTrace(vm);
	} catch (error) {
		await vm.stop();
		throw new Error(`record needs the traced kernel: ${error?.message ?? error}`);
	}

	// A break takes one checkpoint at its syscall. With the v4 gate the kernel
	// parks the machine itself, so the host arms a snapshot waiter (the IRQ
	// cleared) and the checkpoint lands a few instructions after the call. One
	// break and an older kernel fall back to watching the trace, where the
	// checkpoint is a few calls after the match.
	let parkMode = false;
	if (breaks.length === 1) {
		try {
			attachTrap(vm, [parseRule(breaks[0], { err: 0, count: 1 })], { park: true });
			parkMode = true;
		} catch {
			parkMode = false;
		}
	}
	const monitorBreaks = parkMode ? [] : breaks;
	const breakRules = monitorBreaks.map((text) => ({ text, ...parseRule(text) }));
	const breakQueue = [];
	const fired = new Set();

	const warnings = [];
	if (every > reader.ringSize) {
		warnings.push(`--every ${every} is larger than the ${reader.ringSize}-record ring: a busy stretch can drop records`);
	}

	const events = [];
	let total = 0;
	const drain = () => {
		const batch = reader.drain();
		if (batch.length) {
			events.push(...batch);
			total += batch.length;
		}
		return batch;
	};

	// A checkpoint is a snapshot (the machine is held for ~10 ms while it is
	// copied) written to a raw file; turning that into a chunked artifact
	// (hash, compress, store) happens after the run, because it is far slower
	// than the interval between snapshots and would otherwise starve them.
	const checkpoints = [];
	let nextIndex = 0;
	let lastEvents = 0;
	let busy = false;
	let stopping = false;
	let limited = false;
	let writes = Promise.resolve();
	const failures = [];

	const checkpoint = async (breakText = null) => {
		let encoded;
		let guestMs = 0;
		await vm.snapshot({
			dropCaches: false,
			commit: (snapshot) => {
				drain();
				guestMs = Math.round(snapshot.monotonicMs);
				encoded = encodeSnapshot(snapshot);
			},
			hold: () => "continue",
		});
		const index = nextIndex++;
		const file = join(snapdir, `${String(index).padStart(3, "0")}.snap`);
		checkpoints.push({ index, events: total, guestMs, raw: file, bytes: encoded.length, ...(breakText ? { break: breakText } : {}) });
		writes = writes.then(() => writeFile(file, encoded)).catch((error) => failures.push(`writing checkpoint ${index}: ${error?.message ?? error}`));
	};

	// `--points` harvests mid-run snapshots at KW_TRAP_PARK. The sync rule
	// parks after every fsync/fdatasync (the durable barrier a power-loss branch
	// rolls back to); the I/O rule parks after every N-th other I/O call. Each
	// park is a consistent point with the command's process still in the
	// machine, so a branch can patch its rule into the snapshot and resume it.
	const pointDir = join(out, POINT_DIR);
	if (points) await mkdir(pointDir, { recursive: true });
	let pointWatch = null;
	let pointArmed = null;
	let pointStopping = true;
	let pointIndex = 0;
	let pointWrites = Promise.resolve();
	const pointsMeta = [];
	const faultAddr = points ? Number(vm.kernel?.exports?.kw_fault?.value ?? 0) : null;

	const armPoint = () => {
		if (!points || pointStopping) return;
		pointArmed = armSnapshot(vm, {
			dropCaches: false,
			commit: (snapshot) => {
				const batch = drain();
				const encoded = encodeSnapshot(snapshot);
				const index = pointIndex++;
				const raw = join(pointDir, `${String(index).padStart(3, "0")}.snap`);
				pointsMeta.push({
					index,
					events: total,
					guestMs: Math.round(snapshot.monotonicMs),
					raw,
					bytes: encoded.length,
					sync: batch.some((event) => event.kind === "exit" && SYNC_NRS.has(event.nr)),
				});
				pointWrites = pointWrites
					.then(() => writeFile(raw, encoded))
					.catch((failure) => failures.push(`writing point ${index}: ${failure?.message ?? failure}`));
			},
			hold: () => {
				const io = pointWatch.read()[1];
				pointWatch.setSkip(1, (io?.seen ?? 0) + pointStep - 1);
				return "continue";
			},
		}).catch(() => {});
		pointArmed.then(() => {
			if (!pointStopping) armPoint();
		});
	};

	const startPoints = () => {
		if (!points || pointWatch) return;
		pointWatch = attachFault(vm, [
			{ nr: -1, comm: pointComm, when: WHEN.exit, action: ACTION.none, class: CLASS.sync, flags: FLAGS.park, count: 0 },
			{ nr: -1, comm: pointComm, when: WHEN.exit, action: ACTION.none, class: CLASS.io, flags: FLAGS.park, count: 0, skip: pointStep - 1 },
		]);
		pointStopping = false;
		armPoint();
	};

	const stopPoints = async () => {
		if (!points) return;
		pointStopping = true;
		pointWatch?.off();
		if (pointArmed) vm.kernel.snapshotWaiter = null;
		await Promise.race([pointArmed?.catch(() => {}), new Promise((done) => setTimeout(done, 500))]);
		await pointWrites;
	};

	const timer = setInterval(() => {
		if (stopping) return;
		const batch = drain();
		if (points) {
			if (!pointWatch && batch.some((event) => event.kind === "enter" && event.name === `${WRAP_DIR}/ready`))
				startPoints();
			return;
		}
		for (let i = 0; i < breakRules.length; i++) {
			if (fired.has(i)) continue;
			const rule = breakRules[i];
			const hit = batch.some((event) =>
				event.kind === "enter" && event.nr === rule.nr && (!rule.path || event.name === rule.path));
			if (hit) {
				fired.add(i);
				breakQueue.push(rule.text);
			}
		}
		if (busy) return;
		if (breakQueue.length) {
			const text = breakQueue.shift();
			busy = true;
			void checkpoint(text)
				.catch((error) => failures.push(`break ${text}: ${error?.message ?? error}`))
				.finally(() => {
					busy = false;
				});
			return;
		}
		if (parkMode || total - lastEvents < every) return;
		if (nextIndex >= maxCheckpoints - 1) {
			// One slot is kept for the state after the command.
			if (!limited) {
				limited = true;
				warnings.push(`stopped at ${maxCheckpoints - 1} checkpoints (--max-checkpoints); the last one is the state after the command`);
			}
			return;
		}
		lastEvents = total;
		busy = true;
		void checkpoint()
			.catch((error) => failures.push(`checkpoint: ${error?.message ?? error}`))
			.finally(() => {
				busy = false;
			});
	}, 5);

	// Checkpoint 0 is the machine as the command finds it.
	await checkpoint();
	lastEvents = total;

	let result = null;
	let error = null;
	let breakTaken = false;
	let armed = null;
	if (parkMode) {
		try {
			armed = armSnapshot(vm, {
			dropCaches: false,
			commit: (snapshot) => {
				drain();
				const encoded = encodeSnapshot(snapshot);
				const index = nextIndex++;
				const file = join(snapdir, `${String(index).padStart(3, "0")}.snap`);
				checkpoints.push({
					index,
					events: total,
					guestMs: Math.round(snapshot.monotonicMs),
					raw: file,
					bytes: encoded.length,
					break: breaks[0],
				});
				writes = writes
					.then(() => writeFile(file, encoded))
					.catch((failure) => failures.push(`writing break checkpoint ${index}: ${failure?.message ?? failure}`));
				breakTaken = true;
			},
				hold: () => "continue",
			}).catch(() => {});
		} catch {
			// No armed snapshot: keep the rules but let the trace monitor take
			// the checkpoint (it does not need the park flag).
			attachTrap(vm, [parseRule(breaks[0], { err: 0 })]);
			parkMode = false;
			armed = null;
		}
	}
	if (points) {
		// A detachable pty, not an exec session: the command must survive the
		// vsock reset a snapshot restore performs, or a mid-run branch would
		// restore a machine whose command had been hung up. The wrapper's own
		// stdio is in files; the pty only carries the session.
		try {
			const pty = await vm.spawn("sh", ["-c", wrapCommand(command)], {
				detachable: true,
				detachTimeout: Math.max(timeoutMs, 600_000),
			});
			const pump = (async () => {
				try {
					for await (const chunk of pty.output) void chunk;
				} catch {}
			})();
			let timer;
			try {
				const ended = await Promise.race([
					pty.ended,
					new Promise((_, reject) => {
						timer = setTimeout(() => reject(new Error("the command timed out")), timeoutMs);
					}),
				]);
				result = { exitCode: ended?.exitCode ?? null, signal: null, stdout: "", stderr: "", durationMs: null };
			} catch (failure) {
				error = failure?.message ?? String(failure);
				try {
					pty.kill("KILL");
				} catch {}
			} finally {
				clearTimeout(timer);
				await pump;
			}
		} catch (failure) {
			error = failure?.message ?? String(failure);
		}
	} else {
		try {
			result = await vm.exec("sh", ["-c", command], { timeout: timeoutMs });
		} catch (failure) {
			error = failure?.message ?? String(failure);
		}
	}

	stopping = true;
	clearInterval(timer);
	await stopPoints();
	if (armed && !breakTaken) vm.kernel.snapshotWaiter = null;
	const rest = drain();
	for (let i = 0; i < breakRules.length; i++) {
		if (fired.has(i)) continue;
		const rule = breakRules[i];
		const hit = rest.some((event) => event.kind === "enter" && event.nr === rule.nr && (!rule.path || event.name === rule.path));
		if (hit) {
			fired.add(i);
			breakQueue.push(rule.text);
		}
	}
	while (busy) await new Promise((done) => setTimeout(done, 2));
	// A break the last drain found still gets its checkpoint, at the state the
	// command left behind if it ended first.
	for (const text of breakQueue.splice(0)) {
		try {
			await checkpoint(text);
		} catch (failure) {
			failures.push(`break ${text}: ${failure?.message ?? failure}`);
		}
	}
	try {
		await checkpoint(); // the state after the command
	} catch (failure) {
		failures.push(`final checkpoint: ${failure?.message ?? failure}`);
	}
	if (points) {
		// The wrapper's stdout/stderr went to files so a resumed mid-run
		// process keeps a working stdout after a restore; read the command's
		// own status and output back for the journal.
		try {
			const status = await vm.exec("sh", ["-c", `cat ${WRAP_DIR}/status 2>/dev/null || echo 1`]);
			const out = await vm.exec("sh", ["-c", `cat ${WRAP_DIR}/out 2>/dev/null`]);
			const err = await vm.exec("sh", ["-c", `cat ${WRAP_DIR}/err 2>/dev/null`]);
			result = {
				exitCode: Number(status.stdout.trim()) || 0,
				signal: null,
				stdout: out.stdout,
				stderr: err.stdout,
				durationMs: result?.durationMs ?? null,
			};
		} catch (failure) {
			failures.push(`reading the wrapped command: ${failure?.message ?? failure}`);
		}
	}
	const dropped = reader.dropped;
	if (dropped > 0) warnings.push(`${dropped} records were dropped: lower --every or grow the rings (kernel/kwtrace.h)`);
	reader.close();

	await writes;

	// The run is over: store each raw snapshot as an artifact in the chunk
	// store (identical chunks are shared between checkpoints by construction).
	const stored = [];
	for (const entry of checkpoints) {
		const artifact = join(snapdir, `${String(entry.index).padStart(3, "0")}.armory`);
		try {
			const encoded = await readFile(entry.raw);
			const header = await writeArtifact(artifact, {
				snapshot: encoded,
				store: chunkStore,
				meta: {
					kernel: kernelMeta,
					distro,
					cpus,
					memory,
					setup: setup ?? null,
					note: `checkpoint ${entry.index}: ${entry.events} syscall records`,
				},
			});
			stored.push({
				index: entry.index,
				events: entry.events,
				...(entry.break ? { break: entry.break } : {}),
				guestMs: entry.guestMs,
				artifact: relative(out, artifact),
				bytes: entry.bytes,
				chunks: header.snapshot.chunks?.length ?? 0,
				sha256: header.snapshot.sha256,
				artifactBytes: (await stat(artifact)).size,
			});
		} catch (error) {
			failures.push(`checkpoint ${entry.index}: ${error?.message ?? error}`);
		} finally {
			await rm(entry.raw, { force: true }).catch(() => {});
		}
	}

	// Mid-run parks become ordinary chunked artifacts too. They are not deltas:
	// the snapshot length changes as free pages come and go, and the store
	// already shares every unchanged 256 KiB chunk with the checkpoint.
	const pointsStored = [];
	for (const point of pointsMeta) {
		const artifact = join(pointDir, `${String(point.index).padStart(3, "0")}.armory`);
		try {
			const encoded = await readFile(point.raw);
			const header = await writeArtifact(artifact, {
				snapshot: encoded,
				store: chunkStore,
				meta: {
					kernel: kernelMeta,
					distro,
					cpus,
					memory,
					point: {
						index: point.index,
						events: point.events,
						guestMs: point.guestMs,
						sync: point.sync,
					},
					note: `point ${point.index}: ${point.events} syscall records${point.sync ? " after fsync" : ""}`,
				},
			});
			pointsStored.push({
				index: point.index,
				events: point.events,
				guestMs: point.guestMs,
				sync: point.sync,
				artifact: relative(out, artifact),
				bytes: point.bytes,
				chunks: header.snapshot.chunks?.length ?? 0,
				sha256: header.snapshot.sha256,
				artifactBytes: (await stat(artifact)).size,
			});
		} catch (error) {
			failures.push(`point ${point.index}: ${error?.message ?? error}`);
		} finally {
			await rm(point.raw, { force: true }).catch(() => {});
		}
	}

	const traceFile = join(out, "trace.jsonl");
	const traceBytes = Buffer.from(events.map((event) => JSON.stringify(event)).join("\n") + (events.length ? "\n" : ""), "utf8");
	await writeFile(traceFile, traceBytes);

	const journal = {
		format: JOURNAL_FORMAT,
		created: new Date().toISOString(),
		command,
		setup: setup ?? null,
		puts: putMeta,
		kernel: kernelMeta,
		distro,
		cpus,
		memory,
		every,
		ring: { size: reader.ringSize, rings: reader.nrRings },
		events: total,
		dropped,
		checkpoints: stored,
		points: pointsStored,
		faultAddr,
		pointEvery: points ? pointStep : null,
		wrap: points ? {
			done: `${WRAP_DIR}/done`,
			status: `${WRAP_DIR}/status`,
			out: `${WRAP_DIR}/out`,
			err: `${WRAP_DIR}/err`,
			wrapped: wrapCommand(command),
		} : null,
		trace: { records: events.length, file: "trace.jsonl", bytes: traceBytes.length, sha256: sha256(traceBytes) },
		result: result
			? { exitCode: result.exitCode, signal: result.signal ?? null, stdout: result.stdout, stderr: result.stderr, durationMs: result.durationMs ?? null }
			: null,
		error,
		failures,
		warnings,
	};
	await writeFile(join(out, JOURNAL_FILE), JSON.stringify(journal, null, 2) + "\n");
	await vm.stop();
	return { dir: out, journal, store: { newBytes: chunkStore.newBytes, reused: chunkStore.reused, written: chunkStore.written } };
}

/**
 * Restore one checkpoint into `count` machines at once and replay the recorded
 * command in each, comparing every trace with the recording. Same state, same
 * command, independent runs: the time-travel cluster.
 */
export async function cluster(dir, { at = 0, count = 4, store, timeoutMs = 300_000 } = {}) {
	if (!Number.isInteger(count) || count < 1 || count > 16) throw new Error("cluster: count must be between 1 and 16");
	const started = performance.now();
	const runs = await Promise.all(
		Array.from({ length: count }, async (_, index) => {
			const machineStarted = performance.now();
			try {
				const result = await replay(dir, { at, store, timeoutMs });
				return { index, ms: performance.now() - machineStarted, ...result };
			} catch (error) {
				return { index, ms: performance.now() - machineStarted, error: error?.message ?? String(error) };
			}
		}),
	);
	return { runs, wallMs: performance.now() - started };
}

/** Read and validate a journal's header. */
export async function readJournal(dir) {
	const out = resolve(dir);
	const journal = JSON.parse(await readFile(join(out, JOURNAL_FILE), "utf8"));
	if (journal.format !== JOURNAL_FORMAT) throw new Error(`${out}: ${JOURNAL_FILE} is ${journal.format ?? "not a journal"}, want ${JOURNAL_FORMAT}`);
	return { dir: out, journal };
}

/** The checkpoint at or before `at` records (the last one when `at` is undefined). */
export function checkpointAt(journal, at) {
	const list = journal.checkpoints;
	if (!list?.length) return null;
	if (at === undefined) return list[list.length - 1];
	const wanted = Math.max(0, Number(at) || 0);
	let found = list[0];
	for (const entry of list) if (entry.events <= wanted) found = entry;
	return found;
}

/** The wall-clock timespecs a recorded run saw, in the order it saw them. */
function clockTape(events) {
	const pending = new Map();
	const tape = [];
	for (const event of events) {
		if (event.kind === "enter" && (event.nr === 113 || event.nr === 169)) {
			const stack = pending.get(event.pid) ?? [];
			stack.push(event.nr === 113 ? Number(event.args[0]) : -1);
			pending.set(event.pid, stack);
		} else if (event.kind === "exit" && (event.nr === 113 || event.nr === 169) && event.timespec) {
			const clockid = pending.get(event.pid)?.pop();
			// CLOCK_REALTIME is 0; gettimeofday has no clockid (-1).
			if (clockid === 0 || clockid === -1 || event.nr === 169) tape.push(event.timespec);
		}
	}
	return tape;
}

function kernelFor(journal, override) {
	const path = override ?? journal.kernel?.path;
	if (!path) return undefined; // the SDK's bundled kernel
	return resolve(path);
}

/**
 * Restore a checkpoint and run `command` in it (or none: just restore and
 * report). The trace of the replayed command is returned when the kernel is the
 * traced one.
 */
export async function rewind(dir, { at, command, kernel, store, timeoutMs = 300_000, trace = false, fails = [], redirects = [] } = {}) {
	const { journal } = await readJournal(dir);
	const entry = checkpointAt(journal, at);
	if (!entry) throw new Error(`${dir}: the journal has no checkpoints`);
	const chunkStore = store ?? new ChunkStore();
	const { snapshot } = await readArtifact(join(resolve(dir), entry.artifact), { store: chunkStore });
	const image = await distroImage(journal.distro);
	const vm = await createKernel({
		restore: decodeSnapshot(snapshot),
		...(kernel ? { kernel: resolve(kernel) } : journal.kernel?.path ? { kernel: journal.kernel.path } : {}),
		...(image ? { distro: image } : {}),
	});

	const rules = [...fails, ...redirects];
	const trap = rules.length ? attachTrap(vm, rules) : null;

	let reader = null;
	if (trace || command) {
		try {
			reader = attachTrace(vm);
		} catch (error) {
			if (trace) {
				await vm.stop();
				throw new Error(`this journal's kernel has no trace: ${error?.message ?? error}`);
			}
		}
	}
	const events = [];
	const drain = () => {
		if (reader) events.push(...reader.drain());
	};
	const timer = reader ? setInterval(drain, 5) : null;
	try {
		if (!command) return { checkpoint: entry, journal, result: null, events: [], dropped: reader?.dropped ?? 0, trap: trap?.read() ?? null };
		const result = await vm.exec("sh", ["-c", command], { timeout: timeoutMs });
		drain();
		return { checkpoint: entry, journal, result, events, dropped: reader?.dropped ?? 0, trap: trap?.read() ?? null };
	} finally {
		if (timer) clearInterval(timer);
		if (reader) reader.close();
		await vm.stop();
	}
}

/**
 * Replay a journal's recorded command from a checkpoint (the start by default)
 * and compare the syscalls it makes with the recorded ones: the same machine,
 * the same command, and — for a deterministic one — the same trace.
 */
export async function replay(dir, { at = 0, kernel, store, timeoutMs = 300_000, fails = [], redirects = [], compare = true, exactTime = false } = {}) {
	const { journal } = await readJournal(dir);
	const entry = checkpointAt(journal, at);
	if (!entry) throw new Error(`${dir}: the journal has no checkpoints`);
	const chunkStore = store ?? new ChunkStore();
	const { snapshot } = await readArtifact(join(resolve(dir), entry.artifact), { store: chunkStore });
	const image = await distroImage(journal.distro);
	const vm = await createKernel({
		restore: decodeSnapshot(snapshot),
		...(kernel ? { kernel: resolve(kernel) } : journal.kernel?.path ? { kernel: journal.kernel.path } : {}),
		...(image ? { distro: image } : {}),
	});
	const rules = [...fails, ...redirects];
	const trap = rules.length ? attachTrap(vm, rules) : null;

	// The recorded trace from the checkpoint on: the clock tape (the timespecs
	// the recorded run saw) and the reference for the comparison below.
	let recorded = null;
	if (journal.trace) {
		const all = (await readFile(join(resolve(dir), journal.trace.file), "utf8"))
			.split("\n")
			.filter(Boolean)
			.map((line) => JSON.parse(line));
		recorded = all.slice(entry.events);
	}
	let clock = null;
	if (recorded && exactTime) {
		const times = clockTape(recorded);
		if (times.length) {
			try {
				clock = { served: serveClock(vm, times).count };
			} catch (error) {
				clock = { served: 0, error: error?.message ?? String(error) };
			}
		}
	}

	const reader = attachTrace(vm);
	const events = [];
	const timer = setInterval(() => events.push(...reader.drain()), 5);
	let result;
	try {
		result = await vm.exec("sh", ["-c", journal.command], { timeout: timeoutMs });
		events.push(...reader.drain());
	} finally {
		clearInterval(timer);
		reader.close();
		await vm.stop();
	}

	// How the replay differs from the recorded trace.
	let match = null;
	if (compare && recorded) {
		// The command's own syscalls, in order: the exec session's (kwtty) and
		// the kernel's hotplug helper differ between a run and a replay, and an
		// exit whose enter is before the checkpoint has no partner.
		const keep = (event) => event.kind === "enter" && event.comm !== "kwtty" && event.comm !== "kwhotplug" && event.comm !== "busybox";
		const shape = (event) => `${event.nr}:${event.name ?? ""}:${event.comm}`;
		const before = recorded.filter(keep);
		const after = events.filter(keep);

		// The replay's reader attaches a moment after the restore, so its trace
		// can start a few calls earlier or later than the checkpoint's. Try the
		// small shifts and compare at the best one; report it.
		let best = { offset: 0, compared: 0, matched: 0 };
		for (let offset = -512; offset <= 512; offset++) {
			let compared = 0;
			let matched = 0;
			for (let i = 0; i < before.length; i++) {
				const j = i + offset;
				if (j < 0 || j >= after.length) continue;
				compared++;
				if (shape(before[i]) === shape(after[j])) matched++;
			}
			if (compared && matched > best.matched) best = { offset, compared, matched };
		}
		const diverged = [];
		for (let i = 0; i < before.length && diverged.length < 10; i++) {
			const j = i + best.offset;
			if (j < 0 || j >= after.length) continue;
			if (shape(before[i]) !== shape(after[j])) diverged.push({ at: i, expected: shape(before[i]), actual: shape(after[j]) });
		}
		// The order of a task's syscalls can shift between a run and a replay on
		// an SMP kernel (signals, timers), so also compare the calls as a
		// multiset: the same calls, in whatever order the scheduler ran them.
		const counts = new Map();
		for (const event of before) counts.set(shape(event), (counts.get(shape(event)) ?? 0) + 1);
		let shapeMatched = 0;
		for (const event of after) {
			const key = shape(event);
			const count = counts.get(key) ?? 0;
			if (count > 0) {
				shapeMatched++;
				counts.set(key, count - 1);
			}
		}
		match = {
			compared: best.compared,
			matched: best.matched,
			offset: best.offset,
			recorded: before.length,
			replayed: after.length,
			diverged,
			shape: {
				compared: Math.max(before.length, after.length),
				matched: shapeMatched,
				ratio: before.length || after.length ? shapeMatched / Math.max(before.length, after.length) : 1,
			},
		};
	}
	return { checkpoint: entry, journal, result, events, match, trap: trap?.read() ?? null, clock };
}
