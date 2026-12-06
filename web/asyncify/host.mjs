// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 the armory authors
//
// The browser/Node Asyncify host for armory's v2 kernel.
//
// The kernel is `native/artifacts/kwtrace-asyncify.wasm`: the same v2 bundle
// the native Wasmtime host runs, transformed with Binaryen's plain
// `wasm-opt --asyncify`. This module is the JavaScript equal of
// `native/crates/armory-wasm/src/main.rs`:
//
//   * 84 imports: 13 WASI calls (console, clock, random, the initrd as a
//     read-only preopened "/"), 70 `unkernel` host calls (switching, snapshot
//     point, no-device stubs), the JIT trio, and the imported linear memory;
//   * the Asyncify task table: a slot per task in the kernel's arena, unwind on
//     `wasm_switch_to`, rewind the next task, a resumer on the replayed import,
//     and a guard word after every slot;
//   * boot from scratch (`_start`) and restore of a KWSNAP1 snapshot from an
//     armory/2 artifact (`kw_resume`), with the snapshot copied **after**
//     instantiation (the critical fix from `native/STATUS.md`), an empty task
//     table on restore, and no rewinding of stacks that no longer exist.
//
// It needs no JSPI, no WebAssembly.Suspending and no SharedArrayBuffer: the
// Asyncify pass turns a switch into an ordinary return, so the whole scheduler
// is one synchronous loop over the wasm entry exports.
//
// Known limits (see README.md): console only (no vsock/kwtty/pty), no device
// host objects (the artifact's `devices` are ignored and every driver is a
// no-device stub), no JIT, no snapshot capture.

export const VERSION = "0.1.0";

// Asyncify slot layout: 256 KiB saved-stack stride plus a 4 KiB guard, exactly
// as the native host and the ABI spec (§4.4) lay out `kw_asyncify_arena`.
const STRIDE = 256 * 1024;
const GUARD = 4 * 1024;
const GUARD_WORD = 0xdeadbeef;
const SLICE_STRIDE = STRIDE + GUARD;

// WASI errno (preview 1), matching native/crates/armory-wasm/src/main.rs.
const ESUCCESS = 0;
const EAGAIN = 6;
const EBADF = 8;
const ENODEV = 19;
const EINVAL = 28;
const ENOENT = 44;
const ENOTDIR = 54;
const EROFS = 69;

// `filestat.filetype` values (wasi.h).
const FILETYPE_CHARACTER_DEVICE = 2;
const FILETYPE_DIRECTORY = 3;
const FILETYPE_REGULAR_FILE = 4;

// The base shell's line editor asks the terminal for its cursor position
// (`ESC [ 6 n`); this is the reply it expects. It has to be in the input queue
// before the shell's first read, exactly as the native host does it.
export const CURSOR_REPLY = Uint8Array.from([0x1b, 0x5b, 0x31, 0x3b, 0x31, 0x52]);

const SNAPSHOT_MAGIC = new TextEncoder().encode("KWSNAP1\n");
const SNAPSHOT_CHUNK = 64 * 1024;
const ARMORY2_MAGIC = new TextEncoder().encode("ARMORY2\n");
const ARMORY1_MAGIC = new TextEncoder().encode("ARMORY1\n");

const ROOT_START = "start";
const ROOT_RESUME = "resume";
const ROOT_FORK = "fork";

// ---------------------------------------------------------------------------
// Small utilities (browser and Node)

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: false });

export function encodeText(text) {
	return encoder.encode(text);
}

export function decodeText(bytes) {
	return decoder.decode(bytes);
}

function nowMs() {
	return typeof performance === "object" && typeof performance.now === "function"
		? performance.now()
		: Date.now();
}

function sleep(ms = 0) {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

function isBytes(value) {
	return value instanceof Uint8Array || value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}

function bytesOf(value) {
	if (value instanceof Uint8Array) return value;
	if (value instanceof ArrayBuffer) return new Uint8Array(value);
	if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
	throw new TypeError("expected bytes (Uint8Array, ArrayBuffer or a typed array)");
}

function startsWith(bytes, prefix) {
	if (bytes.length < prefix.length) return false;
	for (let i = 0; i < prefix.length; i++) if (bytes[i] !== prefix[i]) return false;
	return true;
}

function readU32(bytes, at) {
	return (bytes[at] | (bytes[at + 1] << 8) | (bytes[at + 2] << 16) | (bytes[at + 3] << 24)) >>> 0;
}

function hex(value) {
	return `0x${value.toString(16)}`;
}

/** Fetch a URL (browser or Node) into one Uint8Array, reporting progress. */
export async function fetchBytes(url, { onProgress, fetch: fetchImpl } = {}) {
	const doFetch = fetchImpl ?? (typeof fetch === "function" ? fetch : null);
	if (!doFetch) throw new Error("no fetch() in this runtime; pass the bytes instead");
	const response = await doFetch(url);
	if (!response.ok) throw new Error(`GET ${url}: HTTP ${response.status}`);
	const total = Number(response.headers?.get?.("content-length") ?? 0) || 0;
	if (!onProgress || !response.body || typeof response.body.getReader !== "function") {
		return new Uint8Array(await response.arrayBuffer());
	}
	const reader = response.body.getReader();
	const parts = [];
	let loaded = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		parts.push(value);
		loaded += value.length;
		onProgress({ loaded, total });
	}
	const out = new Uint8Array(loaded);
	let at = 0;
	for (const part of parts) {
		out.set(part, at);
		at += part.length;
	}
	return out;
}

/** Read a kernel/artifact source: bytes, a typed array, a URL string or a Response. */
export async function readSource(source, { onProgress, fetch: fetchImpl } = {}) {
	if (isBytes(source)) return bytesOf(source);
	if (typeof source === "string") return await fetchBytes(source, { onProgress, fetch: fetchImpl });
	if (typeof Response !== "undefined" && source instanceof Response) {
		return new Uint8Array(await source.arrayBuffer());
	}
	throw new TypeError("source must be bytes, a URL string or a Response");
}

/** gunzip through DecompressionStream, falling back to Node's zlib. */
export async function gunzip(bytes) {
	const input = bytesOf(bytes);
	if (typeof DecompressionStream === "function") {
		const stream = new Blob([input]).stream().pipeThrough(new DecompressionStream("gzip"));
		return new Uint8Array(await new Response(stream).arrayBuffer());
	}
	const { gunzipSync } = await import("node:zlib");
	return new Uint8Array(gunzipSync(input));
}

/** SHA-256 as lowercase hex, through WebCrypto or Node's crypto. */
export async function sha256Hex(bytes) {
	const input = bytesOf(bytes);
	if (globalThis.crypto?.subtle) {
		const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", input));
		let text = "";
		for (const byte of digest) text += byte.toString(16).padStart(2, "0");
		return text;
	}
	const { createHash } = await import("node:crypto");
	return createHash("sha256").update(input).digest("hex");
}

// ---------------------------------------------------------------------------
// Minimal wasm binary reader: imports, function types, and the bundle's custom
// sections (`unkernel.initrd`, `unkernel.cmdline`).

function readLeb(bytes, at) {
	let value = 0;
	let shift = 0;
	for (;;) {
		const byte = bytes[at++];
		if (byte === undefined) throw new Error("truncated LEB128");
		value |= (byte & 0x7f) << shift;
		if ((byte & 0x80) === 0) return [value >>> 0, at];
		shift += 7;
		if (shift >= 35) throw new Error("LEB128 is too long");
	}
}

const VALUE_TYPES = new Map([
	[0x7f, "i32"],
	[0x7e, "i64"],
	[0x7d, "f32"],
	[0x7c, "f64"],
	[0x7b, "v128"],
	[0x70, "funcref"],
	[0x6f, "externref"],
]);

function readLimits(bytes, at) {
	const flags = bytes[at++];
	const [min, afterMin] = readLeb(bytes, at);
	at = afterMin;
	let max = null;
	if (flags & 1) {
		[max, at] = readLeb(bytes, at);
	}
	// flags bit 1 is `shared` and bit 2 is `memory64`; neither adds bytes here.
	return { flags, min, max, at };
}

/**
 * Parse the parts of a kernel bundle the host needs: its imports (with
 * signatures, so every stub returns the right wasm type), and the
 * `unkernel.initrd` / `unkernel.cmdline` custom sections.
 */
export function parseKernel(bytes) {
	const data = bytesOf(bytes);
	if (!startsWith(data, Uint8Array.from([0x00, 0x61, 0x73, 0x6d]))) {
		throw new Error("not a wasm module (bad \\0asm magic)");
	}
	const types = [];
	const imports = [];
	let initrd = null;
	let cmdline = null;
	let datadisk = null;
	let at = 8;
	while (at < data.length) {
		const id = data[at++];
		let size;
		[size, at] = readLeb(data, at);
		const end = at + size;
		if (end > data.length) throw new Error("truncated wasm section");
		if (id === 0) {
			// Custom section: name, then payload.
			let nameLen;
			[nameLen, at] = readLeb(data, at);
			const name = decoder.decode(data.subarray(at, at + nameLen));
			const payload = data.subarray(at + nameLen, end);
			if (name === "unkernel.initrd") initrd = payload;
			else if (name === "unkernel.cmdline") {
				cmdline = decoder.decode(payload).replace(/\0+$/, "");
			} else if (name === "unkernel.datadisk") datadisk = payload;
		} else if (id === 1) {
			let count;
			[count, at] = readLeb(data, at);
			for (let i = 0; i < count; i++) {
				const form = data[at++];
				if (form !== 0x60) throw new Error(`unsupported wasm type form ${form}`);
				let params;
				[params, at] = readLeb(data, at);
				const sigParams = [];
				for (let j = 0; j < params; j++) sigParams.push(VALUE_TYPES.get(data[at++]) ?? `?${data[at - 1]}`);
				let results;
				[results, at] = readLeb(data, at);
				const sigResults = [];
				for (let j = 0; j < results; j++) sigResults.push(VALUE_TYPES.get(data[at++]) ?? `?${data[at - 1]}`);
				types.push({ params: sigParams, results: sigResults });
			}
		} else if (id === 2) {
			let count;
			[count, at] = readLeb(data, at);
			for (let i = 0; i < count; i++) {
				let moduleLen;
				[moduleLen, at] = readLeb(data, at);
				const module = decoder.decode(data.subarray(at, at + moduleLen));
				at += moduleLen;
				let nameLen;
				[nameLen, at] = readLeb(data, at);
				const name = decoder.decode(data.subarray(at, at + nameLen));
				at += nameLen;
				const kind = data[at++];
				if (kind === 0) {
					let typeIndex;
					[typeIndex, at] = readLeb(data, at);
					const type = types[typeIndex];
					if (!type) throw new Error(`import ${module}.${name} names unknown type ${typeIndex}`);
					imports.push({ module, name, kind: "func", typeIndex, params: type.params, results: type.results });
				} else if (kind === 1) {
					at++; // funcref/externref
					const limits = readLimits(data, at);
					at = limits.at;
					imports.push({ module, name, kind: "table", min: limits.min, max: limits.max });
				} else if (kind === 2) {
					const limits = readLimits(data, at);
					at = limits.at;
					imports.push({ module, name, kind: "memory", min: limits.min, max: limits.max });
				} else if (kind === 3) {
					at += 2; // value type + mutability
					imports.push({ module, name, kind: "global" });
				} else {
					throw new Error(`unsupported import kind ${kind} for ${module}.${name}`);
				}
			}
		}
		at = end;
	}
	return { imports, types, initrd, cmdline, datadisk };
}

// ---------------------------------------------------------------------------
// armory/2 artifacts and the KWSNAP1 snapshot codec

function splitArmoryHeader(data) {
	if (startsWith(data, ARMORY2_MAGIC)) {
		const magic = ARMORY2_MAGIC;
		const newline = data.indexOf(0x0a, magic.length);
		if (newline < 0) throw new Error("armory artifact: truncated header");
		const header = JSON.parse(decoder.decode(data.subarray(magic.length, newline)));
		return { format: "armory/2", header, offset: newline + 1 };
	}
	if (startsWith(data, ARMORY1_MAGIC)) {
		const magic = ARMORY1_MAGIC;
		const newline = data.indexOf(0x0a, magic.length);
		if (newline < 0) throw new Error("armory artifact: truncated header");
		const header = JSON.parse(decoder.decode(data.subarray(magic.length, newline)));
		return { format: "armory/1", header, offset: newline + 1 };
	}
	throw new Error("not an armory artifact (bad magic)");
}

/**
 * Read an armory/2 (or armory/1) artifact into its snapshot bytes.
 *
 * `inline` snapshots are a gzip payload inside the file. `chunks` snapshots
 * are content-addressed pieces resolved through `readChunk(sha)`; the browser
 * demo fetches them from the static server, the Node test reads the same
 * `~/.cache/armory/chunks` store `src/store.mjs` writes. Base-delta artifacts
 * are not supported yet and fail with a clear message.
 */
export async function readArtifact(source, { readChunk, verify = true, onProgress } = {}) {
	const data = await readSource(source, { onProgress });
	const { format, header, offset } = splitArmoryHeader(data);
	let snapshot;
	if (format === "armory/1" || header.snapshot?.storage === "inline") {
		const packedBytes = format === "armory/1" ? header.packedBytes : header.snapshot.packedBytes;
		if (!Number.isInteger(packedBytes) || offset + packedBytes > data.length) {
			throw new Error("armory artifact: truncated inline snapshot");
		}
		snapshot = await gunzip(data.subarray(offset, offset + packedBytes));
	} else {
		const spec = header.snapshot;
		if (!spec || !Array.isArray(spec.chunks)) throw new Error("armory artifact: no snapshot chunks");
		if (!readChunk) throw new Error("armory artifact uses chunked storage; pass readChunk(sha)");
		if (spec.base) throw new Error("armory delta artifacts (snapshot.base) are not supported yet");
		if (spec.chunks.some((chunk) => !chunk)) throw new Error("armory artifact: an empty chunk slot has no base");
		const parts = [];
		let total = 0;
		for (let i = 0; i < spec.chunks.length; i++) {
			const chunk = spec.chunks[i];
			const raw = bytesOf(await readChunk(chunk.sha256));
			if (chunk.size && raw.length !== chunk.size) {
				throw new Error(`armory chunk ${chunk.sha256}: ${raw.length} bytes, header says ${chunk.size}`);
			}
			parts.push(raw);
			total += raw.length;
			if (onProgress) onProgress({ chunks: i + 1, of: spec.chunks.length, loaded: total, total: spec.bytes });
		}
		snapshot = new Uint8Array(total);
		let at = 0;
		for (const part of parts) {
			snapshot.set(part, at);
			at += part.length;
		}
		if (snapshot.length !== spec.bytes) {
			throw new Error(`armory artifact: snapshot is ${snapshot.length} bytes, header says ${spec.bytes}`);
		}
	}
	const expected = format === "armory/1" ? header.sha256 : header.snapshot?.sha256;
	if (verify && expected) {
		const actual = await sha256Hex(snapshot);
		if (actual !== expected) throw new Error(`armory artifact: snapshot sha256 ${actual} != ${expected}`);
	}
	return { format, header, snapshot };
}

/**
 * Decode the KWSNAP1 container enough to restore: the JSON header, the
 * console input the guest had not read, and the offsets of the non-zero 64 KiB
 * memory chunks. The full memory is never materialized in JS: the chunks are
 * copied into the wasm memory after instantiation.
 */
export function decodeSnapshot(bytes) {
	const data = bytesOf(bytes);
	if (!startsWith(data, SNAPSHOT_MAGIC)) throw new Error("not a KWSNAP1 snapshot");
	const headerLength = readU32(data, SNAPSHOT_MAGIC.length);
	let at = SNAPSHOT_MAGIC.length + 4;
	const headerEnd = at + headerLength;
	if (headerEnd > data.length) throw new Error("KWSNAP1: truncated header");
	const header = JSON.parse(decoder.decode(data.subarray(at, headerEnd)));
	at = headerEnd;
	if (header.version !== 1) throw new Error(`KWSNAP1: unsupported version ${header.version}`);
	if (header.memory64) throw new Error("KWSNAP1: memory64 snapshots are not supported (the kernel is wasm32)");
	const inputBytes = header.inputBytes ?? 0;
	if (at + inputBytes > data.length) throw new Error("KWSNAP1: truncated input");
	const input = data.subarray(at, at + inputBytes);
	at += inputBytes;
	const memoryBytes = header.memoryBytes;
	if (!Number.isInteger(memoryBytes) || memoryBytes <= 0 || memoryBytes % SNAPSHOT_CHUNK !== 0) {
		throw new Error(`KWSNAP1: memoryBytes ${memoryBytes} is not a whole number of 64 KiB chunks`);
	}
	const chunks = [];
	for (let i = 0; i < (header.chunks ?? 0); i++) {
		if (at + 4 + SNAPSHOT_CHUNK > data.length) throw new Error(`KWSNAP1: truncated chunk ${i}`);
		const index = readU32(data, at);
		at += 4;
		if ((index + 1) * SNAPSHOT_CHUNK > memoryBytes) {
			throw new Error(`KWSNAP1: chunk ${index} is outside the ${memoryBytes}-byte memory`);
		}
		chunks.push({ index, at });
		at += SNAPSHOT_CHUNK;
	}
	return { header, input, memoryBytes, chunks, data, trailing: data.length - at };
}

/** Copy a decoded snapshot over a wasm memory: zero it, then the saved chunks. */
export function applySnapshot(memoryView, snapshot) {
	memoryView.fill(0);
	const data = snapshot.data;
	for (const chunk of snapshot.chunks) {
		memoryView.set(data.subarray(chunk.at, chunk.at + SNAPSHOT_CHUNK), chunk.index * SNAPSHOT_CHUNK);
	}
}

// ---------------------------------------------------------------------------
// Compile

/**
 * Compile the Asyncify kernel bundle and keep the parsed bundle sections.
 * The compiled module can be shared by many `AsyncifyHost` instances.
 */
export async function compileKernel(source, { onProgress, fetch: fetchImpl } = {}) {
	const started = nowMs();
	const bytes = await readSource(source, {
		onProgress: onProgress
			? (progress) => onProgress({ phase: "download", ...progress })
			: undefined,
		fetch: fetchImpl,
	});
	const bundle = parseKernel(bytes);
	if (!bundle.initrd) throw new Error("the kernel bundle has no unkernel.initrd custom section");
	if (typeof WebAssembly?.compile !== "function") throw new Error("this runtime has no WebAssembly.compile");
	onProgress?.({ phase: "compile", bytes: bytes.length });
	const module = await WebAssembly.compile(bytes);
	const compileMs = nowMs() - started;
	onProgress?.({ phase: "compiled", compileMs, bytes: bytes.length });
	return {
		bytes,
		module,
		initrd: bundle.initrd,
		cmdline: bundle.cmdline ?? "console=hvc0 rdinit=/init",
		imports: bundle.imports,
		types: bundle.types,
		compileMs,
	};
}

// ---------------------------------------------------------------------------
// The host

/**
 * One Asyncify machine instance: a wasm memory, the kernel instance, the
 * Asyncify task table and the WASI console.
 *
 * `AsyncifyHost` is single-use: boot() or restore() creates the instance and
 * runs the scheduler until the switch budget is reached. run() continues a
 * paused machine (the guest is parked between switches, because every switch
 * is a `wasm_switch_to` unwind that returned to JS).
 */
export class AsyncifyHost {
	constructor(kernel, options = {}) {
		if (!kernel?.module) throw new TypeError("AsyncifyHost needs the result of compileKernel()");
		this.kernel = kernel;
		this.memoryMiB = options.memoryMiB ?? 256;
		this.commandLine = options.commandLine ?? kernel.cmdline;
		this.onStdout = options.onStdout ?? (() => {});
		this.onStderr = options.onStderr ?? (() => {});
		this.onLog = options.onLog ?? (() => {});
		this.onSwitch = options.onSwitch ?? null;
		this.onYield = options.onYield ?? null;
		this.answerCursor = options.answerCursor ?? true;
		this.yieldEvery = options.yieldEvery ?? 40;

		this.instance = null;
		this.exports = null;
		this.memory = null;
		this.mem = null;
		this.dv = null;
		this.phase = "empty"; // empty | paused | exited | returned | trapped
		this.mode = null; // boot | restore
		this.started = false;
		this.done = false;
		this.exit = null;
		this.trap = null;
		this.switches = 0;
		this.iterations = 0;
		this.clockOffsetMs = 0;

		this.tasks = new Map();
		this.freeSlices = [];
		this.current = null;
		this.pending = null;
		this.nextSlot = 0;
		this.arena = 0;
		this.arenaBytes = 0;
		this.arenaSym = 0;
		this.bytesSym = 0;
		this.guardChecks = 0;

		this.initialRoot = ROOT_START;
		this.snapshotFacts = null;
		this.artifactHeader = null;
		this.firstSwitch = null;
		this.irqAddress = null;

		this.wasi = null;
		this.output = { stdout: [], stderr: [] };
		this.outputBytes = { stdout: 0, stderr: 0 };
		this.lastSwitch = null;
		this.switchLog = [];
	}

	// -- machine setup ------------------------------------------------------

	setupWasi() {
		this.wasi = {
			args: [encoder.encode("vmlinux\0"), encoder.encode(`${this.commandLine}\0`)],
			fds: new Map(),
			nextFd: 4,
			stdin: new Uint8Array(0),
			stdinPos: 0,
			rng: 0x9e3779b97f4a7c15n ^ BigInt(Date.now() & 0xffffffff),
		};
		const files = new Map();
		files.set("initrd", this.kernel.initrd);
		this.wasi.fds.set(0, { kind: "stdin" });
		this.wasi.fds.set(1, { kind: "stdout" });
		this.wasi.fds.set(2, { kind: "stderr" });
		this.wasi.fds.set(3, { kind: "dir", name: encoder.encode("/"), files });
	}

	createMemory(pages) {
		if (this.kernel.imports.some((imp) => imp.kind === "memory" && imp.module === "env" && imp.name === "memory")) {
			const declared = this.kernel.imports.find(
				(imp) => imp.kind === "memory" && imp.module === "env" && imp.name === "memory",
			);
			if (pages < declared.min) throw new Error(`memory ${pages} pages is below the kernel's ${declared.min}`);
			if (declared.max !== null && pages > declared.max) throw new Error(`memory ${pages} pages exceeds ${declared.max}`);
		}
		this.memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
		this.mem = new Uint8Array(this.memory.buffer);
		this.dv = new DataView(this.memory.buffer);
	}

	async instantiate(pages) {
		this.createMemory(pages);
		const imports = {};
		for (const imp of this.kernel.imports) {
			const module = (imports[imp.module] ??= {});
			if (imp.kind === "func") {
				module[imp.name] = this.makeImport(imp);
			} else if (imp.kind === "memory") {
				module[imp.name] = this.memory;
			} else {
				throw new Error(`unsupported import ${imp.module}.${imp.name} (${imp.kind})`);
			}
		}
		// The kernel imports `env.memory`; make sure the object exists even if
		// the parse missed it (it is the 84th import).
		if (!imports.env?.memory) throw new Error("the kernel does not import env.memory");
		// `new WebAssembly.Instance(...)` is refused on a browser's main thread
		// for a module this large (the 8 MB synchronous-compilation limit); the
		// async form is allowed and also runs the module's start function.
		this.instance = await WebAssembly.instantiate(this.kernel.module, imports);
		this.exports = this.instance.exports;
		const required = ["_start", "kw_resume", "ret_from_fork", "asyncify_start_unwind", "asyncify_stop_unwind", "asyncify_start_rewind", "asyncify_stop_rewind", "asyncify_get_state"];
		for (const name of required) {
			if (typeof this.exports[name] !== "function") throw new Error(`the kernel has no ${name} export`);
		}
		this.arenaSym = Number(this.exports.kw_asyncify_arena.value);
		this.bytesSym = Number(this.exports.kw_asyncify_bytes.value);
		this.irqAddress = this.exports.wasm_host_irqs ? Number(this.exports.wasm_host_irqs.value) : null;
		this.phase = "paused";
	}

	readGlobalAddress(name) {
		const global = this.exports[name];
		return global ? Number(global.value) : 0;
	}

	readCString(pointer, max = 512) {
		if (!pointer) return "";
		const end = Math.min(this.mem.length, pointer + max);
		let at = pointer;
		while (at < end && this.mem[at] !== 0) at++;
		return decoder.decode(this.mem.subarray(pointer, at));
	}

	get banner() {
		return this.readCString(this.readGlobalAddress("linux_banner"), 512);
	}

	async boot({ command = "", maxSwitches = 600, maxWallMs = 4000, yieldEvery = this.yieldEvery, run = true } = {}) {
		if (this.instance) throw new Error("this host already has a machine; make a new AsyncifyHost");
		this.mode = "boot";
		this.initialRoot = ROOT_START;
		this.setupWasi();
		const pages = this.memoryMiB * 16;
		const started = nowMs();
		await this.instantiate(pages);
		this.log(`boot: ${pages} pages (${this.memoryMiB} MiB), cmdline ${JSON.stringify(this.commandLine)}`);
		void this.banner; // touch the banner early for a clear error if the export is absent
		this.clockOffsetMs = 0;
		this.prepareInput({ command });
		if (!run) return this.report();
		const report = await this.run({ maxSwitches, maxWallMs, yieldEvery });
		report.setupMs = nowMs() - started;
		return report;
	}

	async restore(source, { command = "", maxSwitches = 600, maxWallMs = 4000, yieldEvery = this.yieldEvery, run = true, readChunk, verify = true } = {}) {
		if (this.instance) throw new Error("this host already has a machine; make a new AsyncifyHost");
		this.mode = "restore";
		this.initialRoot = ROOT_RESUME;
		this.setupWasi();
		const artifact = await readArtifact(source, { readChunk, verify });
		this.artifactHeader = artifact.header;
		const snapshot = decodeSnapshot(artifact.snapshot);
		const pages = snapshot.memoryBytes / SNAPSHOT_CHUNK;
		const started = nowMs();
		await this.instantiate(pages);
		// THE critical fix (native/STATUS.md): data segments are applied at
		// instantiate, so the saved memory is copied *after* it. Copying before
		// lets the active segments overwrite the restored kernel state.
		applySnapshot(this.mem, snapshot);
		// The snapshot's IRQ word is host state: clear it and let the guest
		// raise what it needs (ABI spec §6.4 step 5).
		if (this.irqAddress) this.dv.setUint32(this.irqAddress, 0, true);
		this.clockOffsetMs = (snapshot.header.monotonicMs ?? 0) - nowMs();
		const cpus = snapshot.header.cpus ?? 1;
		if (cpus > 1) {
			this.log(`restore: the snapshot has ${cpus} cpus; this host runs one CPU (SMP is not supported yet)`);
		}
		const banner = this.banner;
		const fingerprint = snapshot.header.fingerprint ?? "";
		if (fingerprint.trim() && banner.trim() && fingerprint.trim() !== banner.trim()) {
			this.log(`restore: snapshot fingerprint does not match the kernel banner`, { fingerprint, banner });
		}
		this.snapshotFacts = {
			fingerprint,
			cpus: snapshot.header.cpus ?? 1,
			memoryBytes: snapshot.memoryBytes,
			freeBytes: snapshot.header.freeBytes ?? 0,
			monotonicMs: snapshot.header.monotonicMs ?? 0,
			consoleSize: snapshot.header.consoleSize ?? 0,
			devices: snapshot.header.devices ?? {},
			chunks: snapshot.chunks.length,
		};
		this.log(
			`restore: ${(snapshot.memoryBytes / (1024 * 1024)).toFixed(0)} MiB memory, ${snapshot.chunks.length} chunks, ` +
				`${snapshot.header.freeBytes ?? 0} free bytes, cpus ${snapshot.header.cpus ?? 1}; task table starts empty`,
		);
		this.prepareInput({ command, snapshotInput: snapshot.input });
		if (!run) return this.report({ artifactHeader: artifact.header });
		const report = await this.run({ maxSwitches, maxWallMs, yieldEvery, artifactHeader: artifact.header });
		report.setupMs = nowMs() - started;
		return report;
	}

	// -- console input ------------------------------------------------------

	queueInput(bytes) {
		const input = bytesOf(bytes);
		if (!input.length) return;
		const pending = this.wasi.stdin.length - this.wasi.stdinPos;
		const next = new Uint8Array(pending + input.length);
		next.set(this.wasi.stdin.subarray(this.wasi.stdinPos), 0);
		next.set(input, pending);
		this.wasi.stdin = next;
		this.wasi.stdinPos = 0;
	}

	prepareInput({ command = "", snapshotInput = null } = {}) {
		// Answer the shell's cursor-position probe before any command text.
		if (this.answerCursor) this.queueInput(CURSOR_REPLY);
		if (command) this.queueInput(encoder.encode(command.endsWith("\n") ? command : `${command}\n`));
		if (snapshotInput?.length) this.queueInput(snapshotInput);
	}

	/** Queue a line for the shell. The cursor reply was already sent at boot. */
	sendCommand(text) {
		this.requireMachine();
		this.queueInput(encoder.encode(text.endsWith("\n") ? text : `${text}\n`));
	}

	/** Raw console bytes (for a true terminal UI). */
	writeInput(bytes) {
		this.requireMachine();
		this.queueInput(bytes);
	}

	requireMachine() {
		if (!this.instance) throw new Error("no machine: call boot() or restore() first");
	}

	// -- scheduler ----------------------------------------------------------

	log(message, detail) {
		this.onLog(message, detail);
	}

	getAsyncifyState() {
		return Number(this.exports.asyncify_get_state());
	}

	startUnwind(slice) {
		this.exports.asyncify_start_unwind(slice);
	}

	stopUnwind() {
		this.exports.asyncify_stop_unwind();
	}

	startRewind(slice) {
		this.exports.asyncify_start_rewind(slice);
	}

	stopRewind() {
		this.exports.asyncify_stop_rewind();
	}

	readArena() {
		const arena = this.dv.getUint32(this.arenaSym, true);
		const bytes = this.dv.getUint32(this.bytesSym, true);
		if (!arena || !bytes) throw new Error("the kernel has no Asyncify arena (CONFIG_KW_ASYNCIFY)");
		this.arena = arena;
		this.arenaBytes = bytes;
		const slots = Math.floor(bytes / SLICE_STRIDE);
		this.log(
			`arena ${hex(arena)} (${(bytes / (1024 * 1024)).toFixed(0)} MiB), ${slots} slices`,
			{ arena, bytes, slots },
		);
		return slots;
	}

	ensureTask(pointer, root, reuseSlice = null) {
		const slots = Math.floor(this.arenaBytes / SLICE_STRIDE);
		let slice = reuseSlice;
		if (slice === null && this.freeSlices.length) slice = this.freeSlices.pop();
		if (slice === null) {
			if (this.nextSlot >= slots) {
				throw new Error(
					`asyncify arena exhausted (${slots} slices); task ${hex(Number(pointer))} cannot run`,
				);
			}
			slice = this.arena + this.nextSlot * SLICE_STRIDE;
			this.nextSlot++;
		}
		this.resetSlice(slice);
		this.tasks.set(pointer, { pointer, slice, root, resumer: 0n });
		return this.tasks.get(pointer);
	}

	resetSlice(slice) {
		const cursor = slice + 8;
		const end = slice + STRIDE;
		this.dv.setUint32(slice, cursor, true);
		this.dv.setUint32(slice + 4, end, true);
		this.dv.setUint32(slice + STRIDE, GUARD_WORD, true);
	}

	checkSlice(task) {
		if (!task) return;
		const cursor = this.dv.getUint32(task.slice, true);
		const end = this.dv.getUint32(task.slice + 4, true);
		if (cursor < task.slice + 8 || cursor > end) {
			throw new Error(`asyncify cursor ${hex(cursor)} outside slice ${hex(task.slice)}..${hex(end)}`);
		}
		const guard = this.dv.getUint32(task.slice + STRIDE, true);
		if (guard !== GUARD_WORD) {
			throw new Error(`asyncify slice ${hex(task.slice)} guard was ${hex(guard)}; stack overflow`);
		}
		this.guardChecks++;
		return cursor - (task.slice + 8);
	}

	callRoot(root) {
		switch (root.kind) {
			case ROOT_START:
				this.exports._start();
				return;
			case ROOT_RESUME:
				this.exports.kw_resume();
				return;
			case ROOT_FORK:
				this.exports.ret_from_fork(root.prev, root.next);
				return;
			default:
				throw new Error(`unknown asyncify root ${root.kind}`);
		}
	}

	/**
	 * Run the scheduler for at most `maxSwitches` task switches. The guest
	 * unwinds at every switch, so a pause is safe: `pending` (the switch the
	 * guest asked for) is kept for the next run().
	 */
	async run({ maxSwitches = 600, maxWallMs = 4000, yieldEvery = this.yieldEvery, artifactHeader = this.artifactHeader } = {}) {
		this.requireMachine();
		if (this.phase === "exited" || this.phase === "returned") return this.report();
		if (this.phase === "trapped") throw this.trap;
		let consumed = 0;
		let sinceYield = 0;
		const started = nowMs();
		try {
			if (!this.started) {
				this.started = true;
				this.callRoot({ kind: this.initialRoot });
			}
			for (;;) {
				const state = this.getAsyncifyState();
				if (state === 1) {
					this.stopUnwind();
				} else if (state === 2) {
					throw new Error("Asyncify is rewinding outside a switch replay");
				}
				if (this.exit !== null) {
					this.phase = "exited";
					this.done = true;
					this.log(`kernel exit ${this.exit} after ${this.switches} switches`);
					return this.report({ artifactHeader });
				}
				if (!this.pending) {
					this.phase = "returned";
					this.done = true;
					this.log(`the kernel returned without a pending switch after ${this.switches} switches`);
					return this.report({ artifactHeader });
				}
				if (consumed >= maxSwitches || (maxWallMs > 0 && nowMs() - started >= maxWallMs)) {
					this.phase = "paused";
					return this.report({ artifactHeader });
				}
				const sw = this.pending;
				this.pending = null;
				consumed++;
				this.switches++;
				this.iterations++;
				if (sw.prevDead) {
					const dead = this.tasks.get(sw.prev);
					if (dead) {
						this.tasks.delete(sw.prev);
						this.freeSlices.push(dead.slice);
					}
				}
				const currentTask = this.current === null ? null : this.tasks.get(this.current);
				const saved = currentTask ? this.checkSlice(currentTask) : 0;
				this.lastSwitch = { index: this.switches, prev: sw.prev, next: sw.next, isNew: sw.isNew, prevDead: sw.prevDead, saved, tasks: this.tasks.size };
				if (this.onSwitch) this.onSwitch(this.lastSwitch);
				if (this.switches <= 5 || this.switches % 100 === 0) {
					this.log(
						`switch #${this.switches}: prev=${hex(Number(sw.prev))} next=${hex(Number(sw.next))} ` +
							`new=${sw.isNew ? 1 : 0} dead=${sw.prevDead ? 1 : 0} saved=${saved}B tasks=${this.tasks.size}`,
					);
					this.switchLog.push(this.lastSwitch);
					if (this.switchLog.length > 20) this.switchLog.shift();
				}
				if (this.firstSwitch === null) this.firstSwitch = this.lastSwitch;
				if (sw.isNew) {
					// A fresh stack: drop the target's stale Asyncify image first
					// (the ABI spec §4.3); its saved stack will never run again.
					const stale = this.tasks.get(sw.next);
					const reuse = stale ? stale.slice : null;
					if (stale) this.tasks.delete(sw.next);
					this.ensureTask(sw.next, { kind: ROOT_FORK, prev: sw.prev, next: sw.next }, reuse);
					this.current = sw.next;
					this.callRoot({ kind: ROOT_FORK, prev: sw.prev, next: sw.next });
				} else {
					const task = this.tasks.get(sw.next);
					if (!task) throw new Error(`switch to unknown task ${hex(Number(sw.next))}`);
					task.resumer = sw.prev;
					this.startRewind(task.slice);
					this.current = sw.next;
					this.callRoot(task.root);
				}
				// Let the page paint / timers run every so often; the guest is
				// fully unwound here, so nothing is on the wasm stack.
				if (++sinceYield >= yieldEvery) {
					sinceYield = 0;
					if (this.onYield) this.onYield(this.report({ artifactHeader }));
					await sleep(0);
				}
			}
		} catch (error) {
			// proc_exit is allowed to be followed by the guest's own
			// `unreachable`; that is an exit, not a host bug.
			if (this.exit !== null) {
				this.phase = "exited";
				this.done = true;
				return this.report({ artifactHeader });
			}
			this.phase = "trapped";
			this.trap = error;
			this.elapsedMs = nowMs() - started;
			throw error;
		}
	}

	report({ artifactHeader = this.artifactHeader } = {}) {
		const memoryMiB = this.mem ? Math.round(this.mem.length / (1024 * 1024)) : 0;
		return {
			mode: this.mode,
			phase: this.phase,
			exit: this.exit,
			switches: this.switches,
			iterations: this.iterations,
			tasks: this.tasks.size,
			arena: this.arena ? { base: this.arena, bytes: this.arenaBytes, slots: Math.floor(this.arenaBytes / SLICE_STRIDE) } : null,
			firstSwitch: this.firstSwitch ?? null,
			lastSwitch: this.lastSwitch,
			memoryMiB,
			banner: this.instance ? this.banner : "",
			snapshot: this.snapshotFacts,
			artifact: artifactHeader
				? {
						format: artifactHeader.format,
						engine: artifactHeader.engine ?? null,
						kernel: artifactHeader.kernel ?? null,
						cpus: artifactHeader.cpus ?? null,
						distro: artifactHeader.distro ?? null,
					}
				: null,
			stdoutBytes: this.outputBytes.stdout,
			stderrBytes: this.outputBytes.stderr,
		};
	}

	// -- imports ------------------------------------------------------------

	makeImport(imp) {
		const key = `${imp.module}.${imp.name}`;
		const host = this;
		switch (key) {
			case "unkernel.wasm_switch_to":
				return (prev, next, isNew, prevDead) => host.wasmSwitchTo(prev, next, isNew, prevDead);
			case "unkernel.wasm_snapshot_point":
				return (result) => host.wasmSnapshotPoint(result);
			case "unkernel.wasm_dump_stacktrace":
				return () => {};
			case "unkernel.kw_host_jit_caps":
				return () => 0;
			case "unkernel.kw_host_jit_compile":
				return () => -1;
			case "unkernel.kw_host_jit_free":
				return () => {};
			case "wasi_snapshot_preview1.args_sizes_get":
				return (argc, size) => host.wasiArgsSizesGet(argc, size);
			case "wasi_snapshot_preview1.args_get":
				return (argv, buf) => host.wasiArgsGet(argv, buf);
			case "wasi_snapshot_preview1.random_get":
				return (ptr, len) => host.wasiRandomGet(ptr, len);
			case "wasi_snapshot_preview1.clock_time_get":
				return (id, precision, out) => host.wasiClockTimeGet(id, precision, out);
			case "wasi_snapshot_preview1.proc_exit":
				return (code) => host.wasiProcExit(code);
			case "wasi_snapshot_preview1.fd_write":
				return (fd, iovs, n, nwritten) => host.wasiFdWrite(fd, iovs, n, nwritten);
			case "wasi_snapshot_preview1.fd_read":
				return (fd, iovs, n, nread) => host.wasiFdRead(fd, iovs, n, nread);
			case "wasi_snapshot_preview1.poll_oneoff":
				return (input, output, nsubs, nevents) => host.wasiPollOneoff(input, output, nsubs, nevents);
			case "wasi_snapshot_preview1.sched_yield":
				return () => ESUCCESS;
			case "wasi_snapshot_preview1.fd_prestat_get":
				return (fd, buf) => host.wasiFdPrestatGet(fd, buf);
			case "wasi_snapshot_preview1.path_open":
				return (dirfd, dirflags, path, pathLen, oflags, rightsBase, rightsInh, fdflags, opened) =>
					host.wasiPathOpen(dirfd, dirflags, path, pathLen, oflags, rightsBase, rightsInh, fdflags, opened);
			case "wasi_snapshot_preview1.fd_close":
				return (fd) => host.wasiFdClose(fd);
			case "wasi_snapshot_preview1.fd_filestat_get":
				return (fd, buf) => host.wasiFdFilestatGet(fd, buf);
			default:
				return this.makeStub(imp);
		}
	}

	/** A no-device stub: `-ENODEV` for init entry points, 0 elsewhere. */
	makeStub(imp) {
		const init = imp.name.endsWith("_init") || imp.name === "wasm_driver_block_info" || imp.name === "wasm_driver_virtio_init";
		const type = imp.results[0];
		if (!type) return () => {};
		if (type === "i64") {
			const value = init ? BigInt(-ENODEV) : 0n;
			return () => value;
		}
		if (type === "f32" || type === "f64") return () => 0;
		return () => (init ? -ENODEV : 0);
	}

	// -- Asyncify switching -------------------------------------------------

	wasmSwitchTo(prev, next, isNew, prevDead) {
		const state = this.getAsyncifyState();
		if (state === 2) {
			// The replayed `wasm_switch_to` of a rewinding task: finish the
			// rewind and return the task that resumed it. The first return was
			// discarded by the Asyncify transform.
			this.stopRewind();
			const task = this.current === null ? null : this.tasks.get(this.current);
			return task ? task.resumer : 0n;
		}
		if (state !== 0) throw new Error(`wasm_switch_to in Asyncify state ${state}`);
		if (this.arena === 0) this.readArena();
		if (this.current === null) {
			// The first switch is the root task, started by _start on boot or
			// by kw_resume on restore.
			this.current = prev;
			this.ensureTask(prev, { kind: this.initialRoot });
		}
		if (this.pending) throw new Error("nested wasm_switch_to");
		this.pending = {
			prev,
			next,
			isNew: isNew !== 0,
			prevDead: prevDead !== 0,
		};
		const task = this.current === null ? null : this.tasks.get(this.current);
		if (!task) return 0n;
		this.resetSlice(task.slice);
		this.startUnwind(task.slice);
		return 0n;
	}

	wasmSnapshotPoint(result) {
		// Snapshot capture is not part of this prototype (the host is a
		// restore/boot console, not a recorder). The kernel only reaches this
		// point when a guest asks for a park; report no snapshot.
		if (result === 0) this.log("snapshot point reached; this host does not capture snapshots");
		return 0;
	}

	// -- WASI ---------------------------------------------------------------

	readIovs(iovs, count) {
		const out = [];
		for (let i = 0; i < count; i++) {
			const at = iovs + i * 8;
			out.push([this.dv.getUint32(at, true), this.dv.getUint32(at + 4, true)]);
		}
		return out;
	}

	wasiArgsSizesGet(argc, size) {
		let total = 0;
		for (const arg of this.wasi.args) total += arg.length;
		this.dv.setUint32(argc, this.wasi.args.length, true);
		this.dv.setUint32(size, total, true);
		return ESUCCESS;
	}

	wasiArgsGet(argv, buf) {
		let pointer = argv;
		let at = buf;
		for (const arg of this.wasi.args) {
			this.dv.setUint32(pointer, at, true);
			this.mem.set(arg, at);
			pointer += 4;
			at += arg.length;
		}
		return ESUCCESS;
	}

	wasiRandomGet(pointer, length) {
		let rng = this.wasi.rng;
		const bytes = new Uint8Array(length);
		const MASK = 0xffffffffffffffffn;
		for (let i = 0; i < length; i += 8) {
			rng ^= (rng << 13n) & MASK;
			rng ^= rng >> 7n;
			rng ^= (rng << 17n) & MASK;
			rng &= MASK;
			let value = rng;
			for (let j = 0; j < 8 && i + j < length; j++) {
				bytes[i + j] = Number(value & 0xffn);
				value >>= 8n;
			}
		}
		this.wasi.rng = rng;
		this.mem.set(bytes, pointer);
		return ESUCCESS;
	}

	wasiClockTimeGet(id, _precision, out) {
		// This is the kernel's clocksource and the hottest of the hot imports:
		// no BigInt and no allocation on the monotonic path, just two u32s.
		if (id === 0) {
			this.dv.setBigUint64(out, BigInt(Date.now()) * 1000000n, true);
			return ESUCCESS;
		}
		const ns = (nowMs() + this.clockOffsetMs) * 1e6;
		const high = Math.floor(ns / 4294967296);
		const low = ns - high * 4294967296;
		this.dv.setUint32(out, low >>> 0, true);
		this.dv.setUint32(out + 4, high >>> 0, true);
		return ESUCCESS;
	}

	wasiProcExit(code) {
		this.exit = code;
		this.log(`proc_exit(${code})`);
	}

	wasiFdWrite(fd, iovs, count, nwritten) {
		if (fd !== 1 && fd !== 2) return EBADF;
		const iov = this.readIovs(iovs, count);
		let total = 0;
		for (const [pointer, length] of iov) {
			if (!length) continue;
			const bytes = this.mem.slice(pointer, pointer + length);
			if (fd === 2) {
				this.output.stderr.push(bytes);
				this.outputBytes.stderr += bytes.length;
				this.onStderr(bytes);
			} else {
				this.output.stdout.push(bytes);
				this.outputBytes.stdout += bytes.length;
				this.onStdout(bytes);
			}
			total += length;
		}
		this.dv.setUint32(nwritten, total, true);
		return ESUCCESS;
	}

	wasiFdRead(fd, iovs, count, nread) {
		const iov = this.readIovs(iovs, count);
		if (fd === 0) {
			const available = this.wasi.stdin.length - this.wasi.stdinPos;
			if (available <= 0) return EAGAIN;
			let total = 0;
			for (const [pointer, length] of iov) {
				const take = Math.min(length, this.wasi.stdin.length - this.wasi.stdinPos);
				if (take <= 0) break;
				this.mem.set(this.wasi.stdin.subarray(this.wasi.stdinPos, this.wasi.stdinPos + take), pointer);
				this.wasi.stdinPos += take;
				total += take;
				if (take < length) break;
			}
			this.dv.setUint32(nread, total, true);
			return ESUCCESS;
		}
		const entry = this.wasi.fds.get(fd);
		if (entry?.kind !== "file") {
			if (entry?.kind === "stdin") return EAGAIN;
			return EBADF;
		}
		let total = 0;
		for (const [pointer, length] of iov) {
			const take = Math.min(length, entry.data.length - entry.pos);
			if (take <= 0) break;
			this.mem.set(entry.data.subarray(entry.pos, entry.pos + take), pointer);
			entry.pos += take;
			total += take;
			if (take < length) break;
		}
		this.dv.setUint32(nread, total, true);
		return ESUCCESS;
	}

	wasiPollOneoff(input, output, nsubs, nevents) {
		if (nsubs === 0) return EINVAL;
		// The synchronous host cannot park the engine thread, so a clock
		// subscription is always reported ready: the kernel's timer advances
		// and its scheduler runs the ready tasks. stdin is reported only when
		// the host actually queued bytes. The idle guest calls this in a tight
		// loop, so the body allocates nothing and stays in u32s.
		let written = 0;
		const mem = this.mem;
		const dv = this.dv;
		for (let i = 0; i < nsubs; i++) {
			const base = input + 48 * i;
			const tag = mem[base + 8];
			if (tag === 1) {
				const fd = dv.getUint32(base + 16, true);
				const available = this.wasi.stdin.length - this.wasi.stdinPos;
				if (fd !== 0 || available <= 0) continue;
			} else if (tag !== 0) {
				continue;
			}
			const at = output + 32 * written;
			mem.fill(0, at, at + 32);
			dv.setUint32(at, dv.getUint32(base, true), true);
			dv.setUint32(at + 4, dv.getUint32(base + 4, true), true);
			mem[at + 10] = tag;
			if (tag === 1) dv.setUint32(at + 16, this.wasi.stdin.length - this.wasi.stdinPos, true);
			written++;
		}
		dv.setUint32(nevents, written, true);
		return ESUCCESS;
	}

	wasiFdPrestatGet(fd, buf) {
		const entry = this.wasi.fds.get(fd);
		if (entry?.kind !== "dir") return EBADF;
		this.dv.setUint32(buf, 0, true);
		this.dv.setUint32(buf + 4, entry.name.length, true);
		return ESUCCESS;
	}

	wasiPathOpen(dirfd, _dirflags, path, pathLen, oflags, _rightsBase, _rightsInh, _fdflags, opened) {
		const raw = this.mem.subarray(path, path + pathLen);
		const name = decoder.decode(raw).replace(/^\/+/, "");
		const entry = this.wasi.fds.get(dirfd);
		if (!entry) return EBADF;
		if (entry.kind !== "dir") return ENOTDIR;
		const data = entry.files.get(name);
		if (!data) return ENOENT;
		if (oflags & 1 || oflags & 8) return EROFS; // O_CREAT | O_TRUNC
		const fd = this.wasi.nextFd++;
		this.wasi.fds.set(fd, { kind: "file", data, pos: 0 });
		this.dv.setUint32(opened, fd, true);
		return ESUCCESS;
	}

	wasiFdClose(fd) {
		const entry = this.wasi.fds.get(fd);
		if (entry?.kind !== "file") return EBADF;
		this.wasi.fds.delete(fd);
		return ESUCCESS;
	}

	wasiFdFilestatGet(fd, buf) {
		const entry = this.wasi.fds.get(fd);
		if (!entry) return EBADF;
		const out = new Uint8Array(64);
		const view = new DataView(out.buffer);
		if (entry.kind === "file") {
			view.setUint8(16, FILETYPE_REGULAR_FILE);
			view.setBigUint64(24, 1n, true);
			view.setBigUint64(32, BigInt(entry.data.length), true);
		} else if (entry.kind === "dir") {
			view.setUint8(16, FILETYPE_DIRECTORY);
			view.setBigUint64(24, 1n, true);
		} else {
			view.setUint8(16, FILETYPE_CHARACTER_DEVICE);
		}
		this.mem.set(out, buf);
		return ESUCCESS;
	}

	// -- output / teardown --------------------------------------------------

	/** All stdout/stderr decoded as text (handy for tests). */
	text() {
		return {
			stdout: decodeText(concatBytes(this.output.stdout)),
			stderr: decodeText(concatBytes(this.output.stderr)),
		};
	}

	close() {
		this.instance = null;
		this.exports = null;
		this.memory = null;
		this.mem = null;
		this.dv = null;
		this.tasks.clear();
		this.freeSlices = [];
		this.pending = null;
		this.phase = "empty";
		this.started = false;
	}
}

function concatBytes(parts) {
	let length = 0;
	for (const part of parts) length += part.length;
	const out = new Uint8Array(length);
	let at = 0;
	for (const part of parts) {
		out.set(part, at);
		at += part.length;
	}
	return out;
}

export default AsyncifyHost;
