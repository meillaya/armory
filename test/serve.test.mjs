import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { gunzipSync } from "node:zlib";

import { writeArtifact } from "../src/artifact.mjs";
import { serve } from "../src/serve.mjs";
import { ChunkStore, sha256 } from "../src/store.mjs";

const CHUNK = 256 * 1024;

// A stand-in for a real snapshot: its first bytes are the snapshot header the
// server reads for facts, and the body is deterministic filler so chunks differ.
function fakeSnapshot(memoryBytes = 4 * 65536) {
	const json = Buffer.from(JSON.stringify({ version: 1, fingerprint: "test-kernel", cpus: 2, memoryBytes, memory64: false }));
	const body = Buffer.alloc(3 * CHUNK, 0);
	for (let i = 12 + json.length; i < body.length; i++) body[i] = (i * 131 + (i >> 7)) & 0xff;
	body.write("KWSNAP1\n", 0, "latin1");
	body.writeUInt32LE(json.length, 8);
	json.copy(body, 12);
	return body;
}

async function world() {
	const home = await mkdtemp(join(tmpdir(), "armory-serve-"));
	const artifacts = join(home, "artifacts");
	await mkdir(artifacts);
	const store = new ChunkStore(join(home, "store"));

	const snapshot = fakeSnapshot();
	const kernelBytes = Buffer.from("not really a kernel, but the bytes are what matters\n");
	const kernelFile = join(artifacts, "test-kernel.wasm");
	await writeFile(kernelFile, kernelBytes);

	const artifactFile = join(artifacts, "rack.armory");
	const header = await writeArtifact(artifactFile, {
		snapshot,
		store,
		trace: [
			{ cpu: 0, kind: "enter", pid: 1, tgid: 1, comm: "init", nr: 56, args: [0, 0, 0, 0, 0, 0], ts: 1_000_000 },
			{ cpu: 0, kind: "exit", pid: 1, tgid: 1, comm: "init", nr: 56, args: [], ret: 3, ts: 1_100_000 },
		],
		meta: {
			kernel: { release: "test", source: "file", path: kernelFile, sha256: sha256(kernelBytes) },
			distro: "none",
			cpus: 2,
			memory: 4,
			setup: "echo hi > /etc/motd",
		},
	});
	return { home, artifacts, store, snapshot, kernelBytes, kernelFile, artifactFile, header };
}

const start = async (w, extra = {}) => serve({ target: w.artifacts, store: w.store, port: 0, host: "127.0.0.1", ...extra });

test("serve hands a page artifacts, snapshot chunks, traces and kernels", async () => {
	const w = await world();
	const server = await start(w);
	try {
		const list = await (await fetch(`${server.url}api/artifacts`)).json();
		assert.equal(list.artifacts.length, 1);
		const [artifact] = list.artifacts;
		assert.equal(artifact.id, "rack");
		assert.equal(artifact.header.setup, "echo hi > /etc/motd");
		assert.equal(artifact.chunks.length, 3, "three chunk slots");
		assert.equal(artifact.facts.memoryBytes, 4 * 65536, "memory from the snapshot's own header");
		assert.deepEqual(artifact.issues, []);
		assert.equal(artifact.kernelUrl, `/kernel/${sha256(w.kernelBytes)}.wasm`);

		// Each chunk is the gzipped bytes the Node store keeps, by hash.
		for (let index = 0; index < 3; index++) {
			const chunk = artifact.chunks[index];
			const packed = Buffer.from(await (await fetch(`${server.url}api/chunk/${chunk.sha256}`)).arrayBuffer());
			const expected = w.snapshot.subarray(index * CHUNK, (index + 1) * CHUNK);
			assert.equal(sha256(gunzipSync(packed)), chunk.sha256);
			assert.deepEqual(gunzipSync(packed), expected);
		}

		// The reassembled snapshot, for artifacts the page does not chunk.
		const snapshot = Buffer.from(await (await fetch(`${server.url}api/artifacts/rack/snapshot`)).arrayBuffer());
		assert.equal(sha256(snapshot), w.header.snapshot.sha256);
		assert.deepEqual(snapshot, w.snapshot);

		// The recorded trace, without the snapshot having to be read.
		const trace = await (await fetch(`${server.url}api/artifacts/rack/trace`)).json();
		assert.equal(trace.records.length, 2);
		assert.equal(trace.records[0].nr, 56);

		// The kernel the artifact was frozen on, byte for byte.
		const kernel = Buffer.from(await (await fetch(`${server.url}${artifact.kernelUrl.slice(1)}`)).arrayBuffer());
		assert.deepEqual(kernel, w.kernelBytes);
		assert.equal((await fetch(`${server.url}kernel/${"0".repeat(64)}.wasm`)).status, 404);

		assert.equal((await fetch(`${server.url}api/health`)).status, 200);
		assert.equal((await fetch(`${server.url}api/artifacts/nope/snapshot`)).status, 404);
		assert.equal((await fetch(`${server.url}assets/%2e%2e/src/cli.mjs`)).status, 404, "no path escapes");
	} finally {
		await server.close();
	}
});

test("serve rescans for artifacts and serves a local distro image with ranges", async () => {
	const w = await world();
	const distro = join(w.artifacts, "alpine.erofs");
	const image = Buffer.alloc(1000);
	for (let i = 0; i < image.length; i++) image[i] = i & 0xff;
	await writeFile(distro, image);
	const server = await start(w);
	try {
		const first = await (await fetch(`${server.url}api/artifacts`)).json();
		assert.equal(first.artifacts.length, 1);

		await writeArtifact(join(w.artifacts, "second.armory"), { snapshot: w.snapshot, store: w.store, inline: true });
		const second = await (await fetch(`${server.url}api/artifacts`)).json();
		assert.deepEqual(second.artifacts.map((artifact) => artifact.id), ["rack", "second"]);

		const full = await fetch(`${server.url}distro/alpine`);
		assert.equal(full.status, 200);
		assert.equal((await full.arrayBuffer()).byteLength, image.length);

		const range = await fetch(`${server.url}distro/alpine`, { headers: { range: "bytes=10-19" } });
		assert.equal(range.status, 206);
		assert.equal(range.headers.get("content-range"), `bytes 10-19/${image.length}`);
		const slice = Buffer.from(await range.arrayBuffer());
		assert.deepEqual(slice, image.subarray(10, 20));

		const suffix = await fetch(`${server.url}distro/alpine`, { headers: { range: "bytes=-4" } });
		assert.equal(suffix.status, 206);
		assert.deepEqual(Buffer.from(await suffix.arrayBuffer()), image.subarray(996));

		const refused = await fetch(`${server.url}distro/alpine`, { headers: { range: `bytes=${image.length}-` } });
		assert.equal(refused.status, 416);
	} finally {
		await server.close();
	}
});
