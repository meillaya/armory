// A content-addressed chunk store, so many snapshots of the same machines share
// their bytes. Chunks are hashed raw (the hash is the identity) and kept
// gzipped (the disk is not infinite), one file per chunk:
//
//   <store>/chunks/<sha256>
//
// The store is a cache, not the artifact: an artifact with `storage: "chunks"`
// is only restorable while every chunk it names is in the store it was written
// with (or the artifact it points at as its base).
import { createHash } from "node:crypto";
import { mkdir, readFile, rename, stat, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";

export const CHUNK = 256 * 1024;

export const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Where chunks live: $ARMORY_STORE, else $XDG_CACHE_HOME/armory, else ~/.cache/armory. */
export function defaultStore() {
	if (process.env.ARMORY_STORE) return process.env.ARMORY_STORE;
	const cache = process.env.XDG_CACHE_HOME || join(homedir(), ".cache");
	return join(cache, "armory");
}

export class ChunkStore {
	constructor(dir = defaultStore()) {
		this.dir = dir;
		this.newBytes = 0;
		this.reused = 0;
		this.written = 0;
	}

	#path(hash) {
		return join(this.dir, "chunks", hash);
	}

	async #write(hash, raw) {
		const path = this.#path(hash);
		try {
			await mkdir(dirname(path), { recursive: true });
		} catch (error) {
			throw new Error(`cannot create the chunk store at ${this.dir} (${error?.code ?? error}); pass --store`); 
		}
		const tmp = `${path}.${process.pid}.tmp`;
		await writeFile(tmp, gzipSync(raw, { level: 6 }));
		await rename(tmp, path);
	}

	/** Split `bytes` into chunks, store the ones that are new, and return their hashes. */
	async putAll(bytes) {
		const buf = Buffer.from(bytes);
		const chunks = [];
		for (let offset = 0; offset < buf.length; offset += CHUNK) {
			const raw = buf.subarray(offset, offset + CHUNK);
			const hash = sha256(raw);
			chunks.push({ sha256: hash, size: raw.length });
			let seen = false;
			try {
				seen = (await stat(this.#path(hash))).isFile();
			} catch {}
			if (seen) {
				this.reused++;
				continue;
			}
			await this.#write(hash, raw);
			this.written++;
			this.newBytes += raw.length;
		}
		return chunks;
	}

	async get(hash) {
		const file = await readFile(this.#path(hash));
		return gunzipSync(file);
	}

	async has(hash) {
		try {
			return (await stat(this.#path(hash))).isFile();
		} catch {
			return false;
		}
	}

	/** The stored bytes of a chunk: gzipped, exactly as on disk. */
	async packed(hash) {
		return await readFile(this.#path(hash));
	}
}
