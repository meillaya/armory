// armory serve: put the rack in a browser tab.
//
// A local HTTP server that hands a page the pieces it needs to restore real
// machines in the browser: the chunk store, the kernel each artifact was
// frozen on, its distro image (served with Range requests, as the SDK reads
// them), and the artifacts' headers. The page does the rest with unkernel's
// wasm build — each fired machine is a Web Worker with its own kernel.
//
// Cross-origin isolation (COOP/COEP) is on for every response, so the page
// gets SharedArrayBuffers and can run SMP machines in workers.
import { createReadStream } from "node:fs";
import { readFile, readdir, stat } from "node:fs/promises";
import { createServer } from "node:http";
import { basename, dirname, extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { fetchDistro } from "unkernel";

import { readArtifact, readHeader, readTrace, snapshotChunks, snapshotFacts } from "./artifact.mjs";
import { readChaosReport } from "./chaos.mjs";
import { JOURNAL_FILE, readJournal } from "./journal.mjs";
import { ChunkStore, defaultStore, sha256 } from "./store.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..");
const SDK_DIR = resolve(ROOT, "node_modules/unkernel/dist");
const WEB_DIR = resolve(ROOT, "web");
const SRC_DIR = resolve(ROOT, "src");

const VERSION = "0.1.0";

const MIME = {
	".html": "text/html; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".wasm": "application/wasm",
	".svg": "image/svg+xml",
	".png": "image/png",
	".ico": "image/x-icon",
	".woff2": "font/woff2",
	".map": "application/json",
};

// Cross-origin isolation: SharedArrayBuffer for the SDK's shared transport,
// and the CPU threads an SMP kernel needs (it runs in a worker).
const ISOLATED = {
	"cross-origin-opener-policy": "same-origin",
	"cross-origin-embedder-policy": "require-corp",
	"cross-origin-resource-policy": "same-origin",
};

const IMMUTABLE = "public, max-age=31536000, immutable";
const REVALIDATE = "no-cache";

const json = (res, status, body) => {
	const text = JSON.stringify(body);
	res.writeHead(status, {
		...ISOLATED,
		"content-type": MIME[".json"],
		"content-length": Buffer.byteLength(text),
	});
	res.end(text);
};

const text = (res, status, body, type = "text/plain; charset=utf-8") => {
	res.writeHead(status, { ...ISOLATED, "content-type": type, "content-length": Buffer.byteLength(body) });
	res.end(body);
};

async function fileAt(base, rel) {
	const path = resolve(base, "." + sep + rel);
	if (path !== base && !path.startsWith(base + sep)) return null;
	try {
		const st = await stat(path);
		return st.isFile() ? { path, size: st.size } : null;
	} catch {
		return null;
	}
}

function serveFile(res, { path, size }, type, cache) {
	res.writeHead(200, { ...ISOLATED, "content-type": type, "content-length": size, "cache-control": cache });
	createReadStream(path).pipe(res);
}

/** A file served with Range support (the SDK's distro disks read lazily). */
function serveRange(req, res, { path, size }, type, cache) {
	const common = { ...ISOLATED, "content-type": type, "accept-ranges": "bytes", "cache-control": cache };
	const range = req.headers.range;
	if (!range) {
		res.writeHead(200, { ...common, "content-length": size });
		if (req.method === "HEAD") res.end();
		else createReadStream(path).pipe(res);
		return;
	}
	const m = /^bytes=(\d*)-(\d*)$/.exec(range.trim());
	if (!m || (m[1] === "" && m[2] === "")) {
		res.writeHead(416, { ...common, "content-range": `bytes */${size}` });
		res.end();
		return;
	}
	let start;
	let end;
	if (m[1] === "") {
		const suffix = Number(m[2]);
		start = Math.max(0, size - suffix);
		end = size - 1;
	} else {
		start = Number(m[1]);
		end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
	}
	if (start >= size || start > end) {
		res.writeHead(416, { ...common, "content-range": `bytes */${size}` });
		res.end();
		return;
	}
	res.writeHead(206, { ...common, "content-length": end - start + 1, "content-range": `bytes ${start}-${end}/${size}` });
	if (req.method === "HEAD") res.end();
	else createReadStream(path, { start, end }).pipe(res);
}

const safeId = (name) =>
	basename(name)
		.replace(/\.armory$/, "")
		.replace(/[^A-Za-z0-9._-]+/g, "-")
		.replace(/^[-.]+/, "") || "artifact";

/**
 * Where artifacts come from: a file, a directory to scan for *.armory, or the
 * working directory. The scan runs on each request, so an artifact written by
 * `armory snap` while the server is up shows up in the page on the next refresh.
 */
async function scan(target) {
	const files = [];
	if (target) {
		const st = await stat(target);
		if (st.isFile()) files.push(target);
		else if (st.isDirectory()) {
			for (const name of (await readdir(target)).sort()) if (name.endsWith(".armory")) files.push(join(target, name));
		} else throw new Error(`${target}: neither an artifact nor a directory`);
	} else {
		for (const name of (await readdir(process.cwd())).sort()) if (name.endsWith(".armory")) files.push(join(process.cwd(), name));
	}

	const ids = new Set();
	const artifacts = [];
	for (const file of files) {
		let header;
		try {
			header = await readHeader(file);
		} catch {
			continue; // being written right now, or not an artifact
		}
		let id = safeId(file);
		for (let n = 2; ids.has(id); n++) id = `${safeId(file)}-${n}`;
		ids.add(id);
		artifacts.push({ id, file, header });
	}
	// Findings are ordinary artifacts inside a journal's chaos/findings
	// directory. They are not in the top-level list above, so add them here,
	// one level down, with an id that names the journal.
	const scanDir = target && (await stat(target)).isDirectory() ? target : target ? null : process.cwd();
	if (scanDir) {
		for (const journal of await journalDirs(scanDir)) {
			let names;
			try {
				names = await readdir(join(journal.dir, "chaos", "findings"));
			} catch {
				continue;
			}
			for (const name of names.sort()) {
				if (!name.endsWith(".armory")) continue;
				const file = join(journal.dir, "chaos", "findings", name);
				let header;
				try {
					header = await readHeader(file);
				} catch {
					continue;
				}
				let id = `${journal.id}-f${safeId(name)}`;
				for (let n = 2; ids.has(id); n++) id = `${journal.id}-f${safeId(name)}-${n}`;
				ids.add(id);
				artifacts.push({ id, file, header });
			}
		}
	}
	return artifacts;
}

const pathExists = async (path) => {
	try {
		return await stat(path);
	} catch {
		return null;
	}
};

/** An id for one directory, made unique among `ids` in scan order. */
function uniqueId(name, ids) {
	let id = name;
	for (let n = 2; ids.has(id); n++) id = `${name}-${n}`;
	ids.add(id);
	return id;
}

/**
 * The journals under the served directory: the directory itself when it is a
 * journal, and the journals one level below it. A journal is a directory with
 * journal.json in it. Ids come from the directory name, sanitized the same way
 * artifact ids are, so no request can name a path.
 */
async function journalDirs(dir) {
	const dirs = [];
	if ((await pathExists(join(dir, JOURNAL_FILE)))?.isFile()) dirs.push(dir);
	try {
		for (const name of (await readdir(dir)).sort()) {
			const candidate = join(dir, name);
			if (!(await pathExists(candidate))?.isDirectory()) continue;
			if ((await pathExists(join(candidate, JOURNAL_FILE)))?.isFile()) dirs.push(candidate);
		}
	} catch {
		// an unreadable target still lists itself, when it is a journal
	}
	const ids = new Set();
	return dirs.map((journalDir) => ({ id: uniqueId(safeId(basename(journalDir)), ids), dir: journalDir }));
}

/**
 * One journal, as the API returns it: the header's own metadata, no snapshot
 * read. Throws when the journal is unreadable or not armory/journal/1.
 */
async function journalEntry({ id, dir }) {
	const { journal } = await readJournal(dir);
	let chaos = null;
	try {
		const { report } = await readChaosReport(dir);
		chaos = {
			summary: report.summary,
			findings: report.branches
				.filter((branch) => branch.finding)
				.map((branch) => ({
					id: branch.id,
					artifactId: `${id}-f${branch.id}`,
					artifact: branch.finding.artifact,
					outcome: branch.outcome,
					fault: branch.fault,
					target: branch.target,
					check: branch.check,
				})),
		};
	} catch {
		// no chaos report beside this journal
	}
	return {
		id,
		name: basename(dir),
		path: dir,
		format: journal.format,
		created: journal.created ?? null,
		command: journal.command ?? null,
		kernel: { release: journal.kernel?.release ?? null, source: journal.kernel?.source ?? null },
		kernelUrl: journal.kernel?.sha256 ? `/kernel/${journal.kernel.sha256}.wasm` : null,
		distro: journal.distro ?? "none",
		cpus: journal.cpus ?? null,
		memory: journal.memory ?? null,
		events: journal.events ?? 0,
		dropped: journal.dropped ?? 0,
		checkpoints: (journal.checkpoints ?? []).map((checkpoint) => ({
			index: checkpoint.index,
			events: checkpoint.events,
			guestMs: checkpoint.guestMs ?? 0,
			artifact: checkpoint.artifact ?? null,
			bytes: checkpoint.bytes ?? 0,
			...(checkpoint.break ? { break: checkpoint.break } : {}),
		})),
		trace: {
			records: journal.trace?.records ?? 0,
			bytes: journal.trace?.bytes ?? 0,
			sha256: journal.trace?.sha256 ?? null,
		},
		result: journal.result ? { exitCode: journal.result.exitCode ?? null } : null,
		chaos,
	};
}

/** Every readable journal under `dir`; a broken or half-written one is skipped. */
async function journals(dir) {
	const list = [];
	for (const found of await journalDirs(dir)) {
		try {
			list.push(await journalEntry(found));
		} catch {
			// not armory's, or being written right now: the page shows the rest
		}
	}
	return list;
}

/**
 * Start the server. `port: 0` picks a free one; the chosen URL is returned.
 * Returns { url, port, server, close }.
 */
export async function serve({ target, port = 8080, host = "127.0.0.1", store, kernel, log } = {}) {
	const root = target ? resolve(target) : process.cwd();
	const rootDir = target ? ((await stat(root)).isDirectory() ? root : dirname(root)) : process.cwd();
	const chunkStore = store instanceof ChunkStore ? store : new ChunkStore(store ?? defaultStore());

	const bundledPath = join(SDK_DIR, "unkernel.wasm");
	const bundledSha = sha256(await readFile(bundledPath));
	const extra = kernel ? { path: resolve(kernel), sha: sha256(await readFile(resolve(kernel))) } : null;

	const distros = new Map();
	// A distro image beside the artifacts is served as it is (offline); a name
	// without one is fetched by the SDK like `snap --distro` does.
	const localDistro = async (name) => {
		for (const suffix of [".erofs", ".ext4", ".img", ".raw"]) {
			const candidate = join(rootDir, `${name}${suffix}`);
			try {
				const st = await stat(candidate);
				if (st.isFile()) return { path: candidate, size: st.size };
			} catch {}
		}
		return null;
	};
	const distroFor = async (name) => {
		if (!distros.has(name)) {
			distros.set(
				name,
				localDistro(name).then((local) => local ?? fetchDistro(name).then((path) => ({ path, size: 0 }), (error) => error)),
			);
		}
		const found = await distros.get(name);
		if (found instanceof Error) {
			distros.delete(name);
			throw found;
		}
		if (!found.size) found.size = (await stat(found.path)).size;
		return found;
	};

	const kernels = async () => {
		const map = new Map([[bundledSha, bundledPath]]);
		if (extra) map.set(extra.sha, extra.path);
		for (const { header } of await scan(root)) {
			if (header.kernel?.sha256 && header.kernel.path) map.set(header.kernel.sha256, header.kernel.path);
		}
		// A journal's checkpoints are artifacts in its directory; their kernel is
		// the one the journal recorded, and the page needs it to fire them.
		for (const found of await journalDirs(rootDir)) {
			try {
				const { journal } = await readJournal(found.dir);
				if (journal.kernel?.sha256 && journal.kernel.path) map.set(journal.kernel.sha256, journal.kernel.path);
			} catch {}
		}
		return map;
	};

	const describe = async ({ id, file, header }) => {
		const size = (await stat(file)).size;
		const issues = [];
		let chunks = null;
		if (header.format === "armory/2" && header.snapshot.storage === "chunks") {
			try {
				const list = await snapshotChunks(file, { store: chunkStore });
				chunks = list.map((chunk) => ({ sha256: chunk.sha256, size: chunk.size }));
			} catch (error) {
				issues.push(error?.message ?? String(error));
			}
		}
		let facts = null;
		try {
			facts = await snapshotFacts(file, { store: chunkStore });
		} catch (error) {
			issues.push(error?.message ?? String(error));
		}
		const kernelSha = header.kernel?.sha256 ?? (header.kernel?.source === "bundled" ? bundledSha : null);
		return {
			id,
			name: basename(file),
			bytes: size,
			header,
			chunks,
			facts,
			issues,
			chaos: header.chaos ?? null,
			kernelUrl: kernelSha ? `/kernel/${kernelSha}.wasm` : null,
			distroUrl: header.distro && header.distro !== "none" ? `/distro/${encodeURIComponent(header.distro)}` : null,
		};
	};

	async function handle(req, res) {
		if (req.method === "HEAD" || req.method === "GET") {
			const url = new URL(req.url, "http://armory");
			let path;
			try {
				path = decodeURIComponent(url.pathname);
			} catch {
				return json(res, 400, { error: "bad path" });
			}

			if (path === "/api/health") return json(res, 200, { ok: true, version: VERSION });

			if (path === "/api/artifacts") {
				const artifacts = await Promise.all((await scan(root)).map(describe));
				return json(res, 200, {
					version: VERSION,
					target: root,
					store: chunkStore.dir,
					artifacts,
				});
			}

			if (path === "/api/journals") {
				return json(res, 200, { journals: await journals(rootDir) });
			}

			const journalTraceRoute = /^\/api\/journals\/([A-Za-z0-9._-]+)\/trace$/.exec(path);
			if (journalTraceRoute) {
				const found = (await journalDirs(rootDir)).find((journal) => journal.id === journalTraceRoute[1]);
				if (!found) return json(res, 404, { error: `no journal ${journalTraceRoute[1]}` });
				let limit = 2000;
				const wanted = url.searchParams.get("limit");
				if (wanted !== null) {
					if (!/^\d+$/.test(wanted)) return json(res, 400, { error: `bad limit ${wanted}` });
					limit = Math.min(Number(wanted), 100_000);
				}
				let records;
				let total;
				try {
					const { journal } = await readJournal(found.dir);
					if (!journal.trace) return json(res, 404, { error: `${found.id} has no trace` });
					// The header names the trace file; it must stay inside the journal.
					const file = resolve(found.dir, journal.trace.file ?? "trace.jsonl");
					if (!file.startsWith(found.dir + sep)) return json(res, 404, { error: `${found.id} has no trace` });
					const lines = (await readFile(file, "utf8")).split("\n").filter(Boolean);
					total = lines.length;
					records = lines.slice(0, limit).map((line) => JSON.parse(line));
				} catch (error) {
					return json(res, 500, { error: error?.message ?? String(error) });
				}
				return json(res, 200, { records, total });
			}

			const journalSnapshotRoute = /^\/api\/journals\/([A-Za-z0-9._-]+)\/checkpoints\/(\d+)\/snapshot$/.exec(path);
			if (journalSnapshotRoute) {
				const [, id, index] = journalSnapshotRoute;
				const found = (await journalDirs(rootDir)).find((journal) => journal.id === id);
				if (!found) return json(res, 404, { error: `no journal ${id}` });
				let header;
				let snapshot;
				try {
					const { journal } = await readJournal(found.dir);
					const checkpoint = (journal.checkpoints ?? []).find((entry) => entry.index === Number(index));
					if (!checkpoint) return json(res, 404, { error: `${id} has no checkpoint ${index}` });
					const artifact = resolve(found.dir, checkpoint.artifact ?? "");
					if (!artifact.startsWith(found.dir + sep)) return json(res, 404, { error: `${id} has no checkpoint ${index}` });
					({ header, snapshot } = await readArtifact(artifact, { store: chunkStore }));
				} catch (error) {
					return json(res, 500, { error: error?.message ?? String(error) });
				}
				res.writeHead(200, {
					...ISOLATED,
					"content-type": "application/octet-stream",
					"content-length": snapshot.length,
					"cache-control": IMMUTABLE,
					"x-armory-sha256": header.snapshot?.sha256 ?? header.sha256 ?? "",
				});
				res.end(snapshot);
				return;
			}

			const journalRoute = /^\/api\/journals\/([A-Za-z0-9._-]+)$/.exec(path);
			if (journalRoute) {
				const found = (await journalDirs(rootDir)).find((journal) => journal.id === journalRoute[1]);
				if (!found) return json(res, 404, { error: `no journal ${journalRoute[1]}` });
				try {
					return json(res, 200, await journalEntry(found));
				} catch (error) {
					return json(res, 500, { error: error?.message ?? String(error) });
				}
			}

			const chaosRoute = /^\/api\/journals\/([A-Za-z0-9._-]+)\/chaos$/.exec(path);
			if (chaosRoute) {
				const found = (await journalDirs(rootDir)).find((journal) => journal.id === chaosRoute[1]);
				if (!found) return json(res, 404, { error: `no journal ${chaosRoute[1]}` });
				try {
					const { report } = await readChaosReport(found.dir);
					return json(res, 200, {
						summary: report.summary,
						findings: report.branches.filter((branch) => branch.finding).map((branch) => ({
							id: branch.id,
							artifactId: `${found.id}-f${branch.id}`,
							artifact: branch.finding.artifact,
							outcome: branch.outcome,
							fault: branch.fault,
							target: branch.target,
							check: branch.check,
						})),
					});
				} catch (error) {
					return json(res, 404, { error: `${found.id} has no chaos report (${error?.message ?? error})` });
				}
			}

			const artifactRoute = /^\/api\/artifacts\/([A-Za-z0-9._-]+)\/(snapshot|trace)$/.exec(path);
			if (artifactRoute) {
				const found = (await scan(root)).find((artifact) => artifact.id === artifactRoute[1]);
				if (!found) return json(res, 404, { error: `no artifact ${artifactRoute[1]}` });
				if (artifactRoute[2] === "trace") {
					let records;
					try {
						records = await readTrace(found.file);
					} catch (error) {
						return json(res, 500, { error: error?.message ?? String(error) });
					}
					if (!records) return json(res, 404, { error: `${found.id} has no trace` });
					return json(res, 200, { records });
				}
				let snapshot;
				try {
					snapshot = (await readArtifact(found.file, { store: chunkStore })).snapshot;
				} catch (error) {
					return json(res, 500, { error: error?.message ?? String(error) });
				}
				res.writeHead(200, {
					...ISOLATED,
					"content-type": "application/octet-stream",
					"content-length": snapshot.length,
					"cache-control": IMMUTABLE,
					"x-armory-sha256": found.header.snapshot?.sha256 ?? found.header.sha256 ?? "",
				});
				res.end(snapshot);
				return;
			}

			const chunkRoute = /^\/api\/chunk\/([0-9a-f]{64})$/.exec(path);
			if (chunkRoute) {
				let packed;
				try {
					packed = await chunkStore.packed(chunkRoute[1]);
				} catch {
					return json(res, 404, { error: `chunk ${chunkRoute[1]}: not in the store at ${chunkStore.dir}` });
				}
				res.writeHead(200, {
					...ISOLATED,
					"content-type": "application/octet-stream",
					"content-encoding": "identity",
					"content-length": packed.length,
					"cache-control": IMMUTABLE,
					"x-armory-encoding": "gzip",
				});
				res.end(packed);
				return;
			}

			const kernelRoute = /^\/kernel\/([0-9a-f]{64})\.wasm$/.exec(path);
			if (kernelRoute) {
				const found = (await kernels()).get(kernelRoute[1]);
				if (!found) return json(res, 404, { error: `kernel ${kernelRoute[1]}: not on this server (start it with --kernel FILE)` });
				const file = await fileAt(dirname(found), basename(found));
				if (!file) return json(res, 404, { error: `kernel ${kernelRoute[1]}: ${found} is gone` });
				return serveFile(res, file, MIME[".wasm"], IMMUTABLE);
			}

			const distroRoute = /^\/distro\/([^/]+)$/.exec(path);
			if (distroRoute) {
				let image;
				try {
					image = await distroFor(distroRoute[1]);
				} catch (error) {
					return json(res, 404, { error: `distro ${distroRoute[1]}: ${error?.message ?? error}` });
				}
				return serveRange(req, res, image, "application/octet-stream", IMMUTABLE);
			}

			if (path === "/" || path === "/index.html") {
				const file = await fileAt(WEB_DIR, "index.html");
				if (!file) return text(res, 500, "web/index.html is missing", MIME[".html"]);
				return serveFile(res, file, MIME[".html"], REVALIDATE);
			}
			if (path.startsWith("/assets/")) {
				const file = await fileAt(WEB_DIR, path.slice("/assets/".length));
				if (!file) return text(res, 404, "not found");
				return serveFile(res, file, MIME[extname(file.path)] ?? "application/octet-stream", REVALIDATE);
			}
			if (path.startsWith("/sdk/")) {
				const file = await fileAt(SDK_DIR, path.slice("/sdk/".length));
				if (!file) return text(res, 404, "not found");
				return serveFile(res, file, MIME[extname(file.path)] ?? "application/octet-stream", REVALIDATE);
			}
			if (path === "/lib/trace.mjs" || path === "/lib/syscalls.mjs") {
				const file = await fileAt(SRC_DIR, basename(path));
				if (!file) return text(res, 404, "not found");
				return serveFile(res, file, MIME[".mjs"], REVALIDATE);
			}
			if (path === "/favicon.ico") {
				res.writeHead(204, ISOLATED);
				res.end();
				return;
			}
		}
		json(res, 404, { error: "not found" });
	}

	const server = createServer((req, res) => {
		handle(req, res).catch((error) => {
			if (res.headersSent) {
				res.destroy();
				return;
			}
			json(res, 500, { error: error?.message ?? String(error) });
		});
	});

	await new Promise((done, fail) => {
		server.once("error", fail);
		server.listen(port, host, () => {
			server.off("error", fail);
			done();
		});
	});

	const actual = server.address().port;
	const url = `http://${host}:${actual}/`;
	log?.(`armory serve: ${url}`);
	return {
		url,
		port: actual,
		server,
		store: chunkStore.dir,
		close: () => new Promise((done) => server.close(() => done())),
	};
}
