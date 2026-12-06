import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { writeArtifact } from "../src/artifact.mjs";
import { serve } from "../src/serve.mjs";
import { ChunkStore, sha256 } from "../src/store.mjs";

// A journal as `armory record` leaves it: journal.json, trace.jsonl and one
// checkpoint artifact in the store. No kernel is needed to serve it.
async function world() {
	const home = await mkdtemp(join(tmpdir(), "armory-journals-"));
	const target = join(home, "target");
	const run = join(target, "run one"); // "run one" is the id source: not URL-safe
	await mkdir(join(run, "snapshots"), { recursive: true });
	const store = new ChunkStore(join(home, "store"));

	const snapshot = Buffer.alloc(4096);
	for (let i = 0; i < snapshot.length; i++) snapshot[i] = (i * 37 + 11) & 0xff;
	const header = await writeArtifact(join(run, "snapshots", "000.armory"), {
		snapshot,
		store,
		meta: { kernel: { release: "test-kernel", source: "bundled" }, distro: "none", cpus: 1, memory: 256 },
	});

	const records = [
		{ cpu: 0, kind: "enter", pid: 1, tgid: 1, comm: "init", nr: 56, args: [], ts: 1_000_000 },
		{ cpu: 0, kind: "exit", pid: 1, tgid: 1, comm: "init", nr: 56, args: [], ret: 0, ts: 1_100_000 },
	];
	const trace = Buffer.from(records.map((record) => JSON.stringify(record)).join("\n") + "\n", "utf8");
	await writeFile(join(run, "trace.jsonl"), trace);

	const journal = {
		format: "armory/journal/1",
		created: "2026-11-30T12:00:00.000Z",
		command: "echo hi",
		setup: null,
		kernel: { release: "test-kernel", source: "bundled", path: null, sha256: null },
		distro: "none",
		cpus: 1,
		memory: 256,
		every: 1000,
		ring: { size: 256, rings: 1 },
		events: 2,
		dropped: 0,
		checkpoints: [
			{
				index: 0,
				events: 0,
				guestMs: 0,
				artifact: "snapshots/000.armory",
				bytes: snapshot.length,
				chunks: header.snapshot.chunks.length,
				sha256: header.snapshot.sha256,
				artifactBytes: 1234,
			},
		],
		trace: { records: records.length, file: "trace.jsonl", bytes: trace.length, sha256: sha256(trace) },
		result: { exitCode: 0, signal: null, stdout: "hi\n", stderr: "", durationMs: 5 },
		error: null,
		failures: [],
		warnings: [],
	};
	await writeFile(join(run, "journal.json"), JSON.stringify(journal, null, 2) + "\n");

	// Neither of these is a journal: the list skips them instead of failing.
	await mkdir(join(target, "broken"));
	await writeFile(join(target, "broken", "journal.json"), "{ not a journal");
	await mkdir(join(target, "foreign"));
	await writeFile(join(target, "foreign", "journal.json"), JSON.stringify({ format: "someone/else/1" }));

	return { home, target, run, store, snapshot, records, trace };
}

const url = (server, path) => `${server.url}${path}`;

test("serve lists journals, their traces and checkpoint snapshots", async () => {
	const w = await world();
	const server = await serve({ target: w.target, store: w.store, port: 0 });
	try {
		const listed = await (await fetch(url(server, "api/journals"))).json();
		assert.deepEqual(Object.keys(listed), ["journals"]);
		assert.equal(listed.journals.length, 1, "the broken and foreign journals are skipped");
		const [entry] = listed.journals;

		assert.deepEqual(Object.keys(entry).sort(), [
			"chaos",
			"checkpoints",
			"command",
			"cpus",
			"created",
			"distro",
			"dropped",
			"events",
			"format",
			"id",
			"kernel",
			"kernelUrl",
			"memory",
			"name",
			"path",
			"result",
			"trace",
		]);
		assert.equal(entry.id, "run-one", "the id is the sanitized directory name");
		assert.equal(entry.name, "run one");
		assert.equal(entry.path, w.run);
		assert.equal(entry.format, "armory/journal/1");
		assert.equal(entry.created, "2026-11-30T12:00:00.000Z");
		assert.equal(entry.command, "echo hi");
		assert.deepEqual(entry.kernel, { release: "test-kernel", source: "bundled" });
		assert.equal(entry.kernelUrl, null, "a bundled-kernel journal has no kernel URL");
		assert.equal(entry.distro, "none");
		assert.equal(entry.cpus, 1);
		assert.equal(entry.memory, 256);
		assert.equal(entry.events, 2);
		assert.equal(entry.dropped, 0);
		assert.deepEqual(entry.checkpoints, [
			{ index: 0, events: 0, guestMs: 0, artifact: "snapshots/000.armory", bytes: w.snapshot.length },
		]);
		assert.deepEqual(entry.trace, { records: 2, bytes: w.trace.length, sha256: sha256(w.trace) });
		assert.deepEqual(entry.result, { exitCode: 0 });

		// One journal by id is the same entry.
		assert.deepEqual(await (await fetch(url(server, "api/journals/run-one"))).json(), entry);

		// The whole trace by default, capped by ?limit.
		assert.deepEqual(await (await fetch(url(server, "api/journals/run-one/trace"))).json(), { records: w.records, total: 2 });
		assert.deepEqual(await (await fetch(url(server, "api/journals/run-one/trace?limit=1"))).json(), {
			records: [w.records[0]],
			total: 2,
		});
		assert.equal((await fetch(url(server, "api/journals/run-one/trace?limit=nope"))).status, 400);

		// The checkpoint snapshot resolves the artifact through the server's store.
		const snapshot = await fetch(url(server, "api/journals/run-one/checkpoints/0/snapshot"));
		assert.equal(snapshot.status, 200);
		assert.equal(snapshot.headers.get("content-type"), "application/octet-stream");
		assert.deepEqual(Buffer.from(await snapshot.arrayBuffer()), w.snapshot);

		// Unknown ids and indexes, and paths that would escape the target.
		assert.equal((await fetch(url(server, "api/journals/nope"))).status, 404);
		assert.equal((await fetch(url(server, "api/journals/nope/trace"))).status, 404);
		assert.equal((await fetch(url(server, "api/journals/nope/checkpoints/0/snapshot"))).status, 404);
		assert.equal((await fetch(url(server, "api/journals/run-one/checkpoints/9/snapshot"))).status, 404);
		for (const attack of [
			"api/journals/..%2f..%2fetc/trace",
			"api/journals/..%2f..%2f..%2fetc%2fpasswd",
			"api/journals/..%2f..%2fetc/checkpoints/0/snapshot",
			"api/journals/..%2f..%2fetc",
		]) {
			assert.equal((await fetch(url(server, attack))).status, 404, attack);
		}
	} finally {
		await server.close();
	}
});

test("a journal directory can be the target itself", async () => {
	const w = await world();
	const server = await serve({ target: w.run, store: w.store, port: 0 });
	try {
		const listed = await (await fetch(url(server, "api/journals"))).json();
		assert.equal(listed.journals.length, 1);
		assert.equal(listed.journals[0].id, "run-one");
		assert.equal(listed.journals[0].path, w.run);

		const snapshot = await fetch(url(server, "api/journals/run-one/checkpoints/0/snapshot"));
		assert.equal(snapshot.status, 200);
		assert.deepEqual(Buffer.from(await snapshot.arrayBuffer()), w.snapshot);
	} finally {
		await server.close();
	}
});
