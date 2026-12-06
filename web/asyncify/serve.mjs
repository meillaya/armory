// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 the armory authors
//
// A tiny static server for the Asyncify demo. It serves this directory plus
// the three build artifacts the demo needs, from where they actually live:
//
//   /kwtrace-asyncify.wasm     native/artifacts/kwtrace-asyncify.wasm
//   /native-shell.armory       native/artifacts/native-shell.armory
//   /node-checkpoint.armory    /tmp/chaos-loop/snapshots/000.armory (optional)
//   /chunk/<sha256>            <store>/chunks/<sha256>, gunzipped
//
// No COOP/COEP is needed: the Asyncify host uses no SharedArrayBuffer, no
// Worker and no JSPI, only a plain 256 MiB WebAssembly.Memory.
//
//   node web/asyncify/serve.mjs [--port 8765]

import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { homedir } from "node:os";
import { dirname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../..");

const KERNEL = process.env.ARMORY_KERNEL || join(repoRoot, "native/artifacts/kwtrace-asyncify.wasm");
const NATIVE_ARTIFACT = process.env.ARMORY_NATIVE_ARTIFACT || join(repoRoot, "native/artifacts/native-shell.armory");
const NODE_CHECKPOINT = process.env.ARMORY_NODE_CHECKPOINT || "/tmp/chaos-loop/snapshots/000.armory";
const STORE = process.env.ARMORY_STORE || join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "armory");

const MIME = new Map([
	[".html", "text/html; charset=utf-8"],
	[".mjs", "text/javascript; charset=utf-8"],
	[".js", "text/javascript; charset=utf-8"],
	[".css", "text/css; charset=utf-8"],
	[".json", "application/json; charset=utf-8"],
	[".wasm", "application/wasm"],
	[".armory", "application/octet-stream"],
	[".txt", "text/plain; charset=utf-8"],
	[".svg", "image/svg+xml"],
]);

function contentType(path) {
	return MIME.get(path.slice(path.lastIndexOf("."))) ?? "application/octet-stream";
}

function sendText(response, status, text) {
	response.writeHead(status, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
	response.end(`${text}\n`);
}

function sendFile(response, path, extraHeaders = {}) {
	let stat;
	try {
		stat = statSync(path);
	} catch {
		sendText(response, 404, `not found: ${path}`);
		return;
	}
	if (!stat.isFile()) {
		sendText(response, 404, `not a file: ${path}`);
		return;
	}
	response.writeHead(200, {
		"content-type": contentType(path),
		"content-length": stat.size,
		"cache-control": "no-store",
		...extraHeaders,
	});
	if (response.req.method === "HEAD") {
		response.end();
		return;
	}
	const stream = createReadStream(path);
	stream.on("error", (error) => {
		response.destroy(error);
	});
	stream.pipe(response);
}

/** Is `candidate` inside `root` (and not the root itself)? */
function inside(root, candidate) {
	const normalizedRoot = normalize(root);
	const normalizedCandidate = normalize(candidate);
	return normalizedCandidate.startsWith(`${normalizedRoot}${sep}`);
}

/**
 * Serve the demo. With port 0 the OS picks a free port; the returned promise
 * resolves once the server is listening, with `{ url, port, close }`.
 */
export async function startServer({ port = 8765, host = "127.0.0.1", quiet = false } = {}) {
	const server = createServer((request, response) => {
		if (request.method !== "GET" && request.method !== "HEAD") {
			sendText(response, 405, "method not allowed");
			return;
		}
		let pathname;
		try {
			pathname = decodeURIComponent(new URL(request.url, "http://localhost").pathname);
		} catch {
			sendText(response, 400, "bad request");
			return;
		}
		if (pathname === "/" || pathname === "/demo.html") {
			sendFile(response, join(here, "demo.html"));
			return;
		}
		if (pathname === "/kwtrace-asyncify.wasm") {
			sendFile(response, KERNEL);
			return;
		}
		if (pathname === "/native-shell.armory") {
			sendFile(response, NATIVE_ARTIFACT);
			return;
		}
		if (pathname === "/node-checkpoint.armory") {
			if (!existsSync(NODE_CHECKPOINT)) {
				sendText(response, 404, `the Node checkpoint is not here: ${NODE_CHECKPOINT}`);
				return;
			}
			sendFile(response, NODE_CHECKPOINT);
			return;
		}
		if (pathname.startsWith("/chunk/")) {
			const sha256 = pathname.slice("/chunk/".length);
			if (!/^[0-9a-f]{64}$/.test(sha256)) {
				sendText(response, 400, "chunk id must be a sha256 hex string");
				return;
			}
			const file = join(STORE, "chunks", sha256);
			try {
				const raw = gunzipSync(readFileSync(file));
				response.writeHead(200, {
					"content-type": "application/octet-stream",
					"content-length": raw.length,
					"cache-control": "no-store",
				});
				response.end(raw);
			} catch {
				sendText(response, 404, `chunk ${sha256} is not in the armory store at ${STORE}`);
			}
			return;
		}
		// Everything else: a file in web/asyncify/.
		const candidate = resolve(here, `.${pathname}`);
		if (!inside(here, candidate)) {
			sendText(response, 403, "forbidden");
			return;
		}
		sendFile(response, candidate);
	});

	await new Promise((resolvePromise, reject) => {
		server.once("error", reject);
		server.listen(port, host, () => {
			server.off("error", reject);
			resolvePromise();
		});
	});
	const address = server.address();
	const actualPort = typeof address === "object" && address ? address.port : port;
	const url = `http://${host}:${actualPort}/`;
	const close = () =>
		new Promise((resolvePromise) => {
			server.close(() => resolvePromise());
			server.closeAllConnections?.();
		});
	if (!quiet) {
		const mark = (path) => (existsSync(path) ? path : `${path} (missing)`);
		process.stdout.write(
			[
				`armory asyncify demo: ${url}`,
				`  kernel          ${mark(KERNEL)}`,
				`  native snapshot ${mark(NATIVE_ARTIFACT)}`,
				`  node checkpoint ${mark(NODE_CHECKPOINT)}`,
				`  chunk store     ${STORE}`,
				"",
				"  Ctrl-C to stop. No JSPI, no COOP/COEP needed.",
				"",
			].join("\n"),
		);
	}
	return { server, url, port: actualPort, close };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
	let port = Number(process.env.PORT ?? 8765);
	const args = process.argv.slice(2);
	for (let i = 0; i < args.length; i++) {
		if (args[i] === "--port") port = Number(args[++i]);
		else if (args[i].startsWith("--port=")) port = Number(args[i].slice("--port=".length));
		else if (args[i] === "--help" || args[i] === "-h") {
			process.stdout.write("usage: node web/asyncify/serve.mjs [--port 8765]\n");
			process.exit(0);
		}
	}
	startServer({ port }).catch((error) => {
		process.stderr.write(`serve: ${error?.stack ?? error}\n`);
		process.exit(1);
	});
	process.on("SIGINT", () => process.exit(0));
	process.on("SIGTERM", () => process.exit(0));
}
