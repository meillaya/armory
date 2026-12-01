// The armory artifact: a frozen Linux machine, and optionally the syscalls it
// made, in one file.
//
//   ARMORY2\n
//   {"format":"armory/2", ...header}\n
//   <snapshot payload: gzip bytes when storage is "inline", nothing when "chunks">
//   <trace payload: gzip of newline-delimited JSON events, when the header has a trace>
//
// A chunked snapshot keeps its bytes in the content-addressed store
// (src/store.mjs), or in the artifact named as its base: a delta artifact lists
// only the chunk slots that differ from the base, by position, so two machines
// that booted the same base share everything they did not change.
//
// armory/1 (magic ARMORY1, one gzip snapshot after the header) is still read.
import { readFile, stat, writeFile } from "node:fs/promises";
import { dirname, relative, resolve } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";

import { ChunkStore, defaultStore, sha256 } from "./store.mjs";

export const FORMAT = "armory/2";
const MAGIC = Buffer.from("ARMORY2\n");
const MAGIC1 = Buffer.from("ARMORY1\n");

function splitHeader(file, path, magic) {
	if (file.length < magic.length || !file.subarray(0, magic.length).equals(magic)) {
		throw new Error(`${path}: not an armory artifact`);
	}
	const newline = file.indexOf(0x0a, magic.length);
	if (newline < 0) throw new Error(`${path}: truncated header`);
	let header;
	try {
		header = JSON.parse(file.subarray(magic.length, newline).toString("utf8"));
	} catch {
		throw new Error(`${path}: unreadable header`);
	}
	return { header, offset: newline + 1 };
}

function parseTrace(payload) {
	const text = gunzipSync(payload).toString("utf8");
	return text
		.split("\n")
		.filter(Boolean)
		.map((line) => JSON.parse(line));
}

/**
 * Write a snapshot (the bytes of unkernel's encodeSnapshot), and optionally the
 * syscall records that go with it, as one artifact.
 *
 *   inline  one self-contained file (gzip snapshot); the default is chunks
 *   base    with chunks: a delta artifact against a previous one
 */
export async function writeArtifact(path, { snapshot, trace = null, meta = {}, store, inline = false, base = null }) {
	const bytes = Buffer.from(snapshot);
	const chunkStore = store ?? new ChunkStore();
	const header = {
		format: FORMAT,
		created: new Date().toISOString(),
		...meta,
		snapshot: {
			bytes: bytes.length,
			sha256: sha256(bytes),
			storage: inline ? "inline" : "chunks",
			packedBytes: 0,
		},
		trace: null,
	};

	const payload = [];
	if (inline) {
		if (base) throw new Error("a base needs chunked storage (drop --inline)");
		const packed = gzipSync(bytes, { level: 6 });
		header.snapshot.packedBytes = packed.length;
		payload.push(packed);
	} else {
		const chunks = await chunkStore.putAll(bytes);
		if (base) {
			const baseAbs = resolve(dirname(resolve(path)), base);
			const baseFile = await readFile(baseAbs);
			const baseHeader = splitHeader(baseFile, baseAbs, MAGIC).header;
			const baseList = await chunkList(baseHeader, dirname(baseAbs), chunkStore);
			if (baseList.length !== chunks.length) {
				throw new Error(`${base}: ${baseList.length} chunks, this snapshot has ${chunks.length}`);
			}
			header.snapshot.base = {
				path: relative(dirname(resolve(path)), baseAbs),
				sha256: sha256(baseFile),
				chunks: baseList.length,
			};
			header.snapshot.inherited = chunks.filter((chunk, i) => baseList[i]?.sha256 === chunk.sha256).length;
			header.snapshot.chunks = chunks.map((chunk, i) => (baseList[i]?.sha256 === chunk.sha256 ? null : chunk));
		} else {
			header.snapshot.chunks = chunks;
		}
	}

	if (trace) {
		const jsonl = Buffer.from(trace.map((event) => JSON.stringify(event)).join("\n") + "\n", "utf8");
		const packed = gzipSync(jsonl, { level: 6 });
		header.trace = {
			records: trace.length,
			bytes: jsonl.length,
			packedBytes: packed.length,
			sha256: sha256(jsonl),
		};
		payload.push(packed);
	}

	const head = Buffer.from(JSON.stringify(header) + "\n", "utf8");
	await writeFile(path, Buffer.concat([MAGIC, head, ...payload]));
	return header;
}

/** Read just an artifact's header (no chunks, no trace). */
export async function readHeader(path) {
	const file = await readFile(path);
	if (file.length >= MAGIC.length && file.subarray(0, MAGIC.length).equals(MAGIC)) {
		return splitHeader(file, path, MAGIC).header;
	}
	return splitHeader(file, path, MAGIC1).header;
}

/** Resolve an artifact's snapshot chunk slots through its base chain. */
async function chunkList(header, dir, store) {
	if (header.format === "armory/1") return null;
	const own = header.snapshot.chunks ?? [];
	if (!header.snapshot.base) return own;
	const baseAbs = resolve(dir, header.snapshot.base.path);
	const baseFile = await readFile(baseAbs);
	if (sha256(baseFile) !== header.snapshot.base.sha256) {
		throw new Error(`${baseAbs}: the base artifact changed since this delta was written`);
	}
	const baseHeader = splitHeader(baseFile, baseAbs, MAGIC).header;
	const baseList = await chunkList(baseHeader, dirname(baseAbs), store);
	return own.map((chunk, i) => chunk ?? baseList[i] ?? null);
}

/** Read an artifact: its header, the snapshot bytes, and the trace (if any). */
export async function readArtifact(path, { store = new ChunkStore() } = {}) {
	const file = await readFile(path);
	let header;
	let offset;
	if (file.length >= MAGIC.length && file.subarray(0, MAGIC.length).equals(MAGIC)) {
		({ header, offset } = splitHeader(file, path, MAGIC));
	} else {
		({ header, offset } = splitHeader(file, path, MAGIC1));
	}

	let snapshot;
	if (header.format === "armory/1" || header.snapshot.storage === "inline") {
		const packed = header.format === "armory/1" ? header.packedBytes : header.snapshot.packedBytes;
		try {
			snapshot = gunzipSync(file.subarray(offset, offset + packed));
		} catch (error) {
			throw new Error(`${path}: corrupt snapshot payload (${error?.code ?? error?.message ?? error})`);
		}
		offset += packed;
	} else {
		const list = await chunkList(header, dirname(resolve(path)), store);
		const parts = [];
		for (const chunk of list) {
			if (!chunk) throw new Error(`${path}: a chunk slot is empty and its base has none`);
			parts.push(await store.get(chunk.sha256));
		}
		snapshot = Buffer.concat(parts);
		if (snapshot.length !== header.snapshot.bytes) throw new Error(`${path}: truncated snapshot`);
	}

	const expected = header.format === "armory/1" ? header.sha256 : header.snapshot.sha256;
	if (sha256(snapshot) !== expected) {
		throw new Error(`${path}: snapshot checksum mismatch`);
	}

	let trace = null;
	if (header.trace) {
		trace = parseTrace(file.subarray(offset, offset + header.trace.packedBytes));
	}
	return { header, snapshot, trace };
}

/**
 * The chunks an artifact's snapshot is made of, resolved through its base
 * chain: [{ sha256, size }] in snapshot order. Null when the snapshot bytes
 * are inside the artifact itself (armory/1, or `storage: "inline"`).
 */
export async function snapshotChunks(path, { store = new ChunkStore() } = {}) {
	const file = await readFile(path);
	if (file.length < MAGIC.length || !file.subarray(0, MAGIC.length).equals(MAGIC)) return null;
	const { header } = splitHeader(file, path, MAGIC);
	if (header.snapshot.storage === "inline") return null;
	return await chunkList(header, dirname(resolve(path)), store);
}

/**
 * An artifact's recorded syscall trace, read without resolving the snapshot
 * (so a large machine never has to be reassembled to look at its history).
 * Null when the artifact has no trace.
 */
export async function readTrace(path) {
	const file = await readFile(path);
	const v2 = file.length >= MAGIC.length && file.subarray(0, MAGIC.length).equals(MAGIC);
	const { header, offset } = splitHeader(file, path, v2 ? MAGIC : MAGIC1);
	if (!header.trace) return null;
	let at = offset;
	if (header.format === "armory/1") at += header.packedBytes;
	else if (header.snapshot.storage === "inline") at += header.snapshot.packedBytes;
	return parseTrace(file.subarray(at, at + header.trace.packedBytes));
}

const SNAP_MAGIC = Buffer.from("KWSNAP1\n");

/**
 * Facts from the snapshot's own header (guest memory size, cpus, the kernel
 * fingerprint), without restoring it: the first 256 KiB chunk holds it, so an
 * older artifact that predates a header field still reports the truth.
 */
export async function snapshotFacts(path, { store = new ChunkStore() } = {}) {
	const file = await readFile(path);
	let head;
	if (file.length >= MAGIC.length && file.subarray(0, MAGIC.length).equals(MAGIC)) {
		const { header, offset } = splitHeader(file, path, MAGIC);
		if (header.snapshot.storage === "inline") {
			head = gunzipSync(file.subarray(offset, offset + header.snapshot.packedBytes)).subarray(0, 4096);
		} else {
			const list = await chunkList(header, dirname(resolve(path)), store);
			head = gunzipSync(await store.packed(list[0].sha256)).subarray(0, 4096);
		}
	} else {
		const { header, offset } = splitHeader(file, path, MAGIC1);
		head = gunzipSync(file.subarray(offset, offset + header.packedBytes)).subarray(0, 4096);
	}
	if (head.length < 12 || !head.subarray(0, SNAP_MAGIC.length).equals(SNAP_MAGIC)) throw new Error("not an unkernel snapshot");
	const length = head.readUInt32LE(SNAP_MAGIC.length);
	const parsed = JSON.parse(head.subarray(SNAP_MAGIC.length + 4, SNAP_MAGIC.length + 4 + length).toString("utf8"));
	return { memoryBytes: parsed.memoryBytes, cpus: parsed.cpus ?? 1, fingerprint: parsed.fingerprint, memory64: parsed.memory64 };
}

/** Size of an artifact file on disk. */
export async function artifactSize(path) {
	return (await stat(path)).size;
}

export { defaultStore };
