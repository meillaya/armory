import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { writeArtifact } from "../src/artifact.mjs";
import { serve } from "../src/serve.mjs";
import { ChunkStore } from "../src/store.mjs";

function snapshot(bytes = 4 * 65536) {
	const header = Buffer.from(JSON.stringify({ version: 1, fingerprint: "test", cpus: 1, memoryBytes: bytes, memory64: false }));
	const body = Buffer.alloc(bytes, 7);
	body.write("KWSNAP1\n", 0, "latin1");
	body.writeUInt32LE(header.length, 8);
	header.copy(body, 12);
	return body;
}

test("serve lists a finding artifact and its journal's chaos report", async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-chaos-api-"));
	const target = join(home, "target");
	const run = join(target, "run");
	await mkdir(join(run, "chaos", "findings"), { recursive: true });
	const store = new ChunkStore(join(home, "store"));
	const bytes = snapshot();
	const finding = await writeArtifact(join(run, "chaos", "findings", "001.armory"), {
		snapshot: bytes,
		store,
		inline: true,
		meta: {
			kernel: { release: "test", source: "bundled" },
			distro: "none",
			cpus: 1,
			memory: 4,
			chaos: {
				format: "armory/chaos/1",
				finding: "001",
				outcome: "crash",
				fault: { text: "write@before=short:2048+crash" },
				target: { name: "write", path: "/work/a.db" },
				check: { command: "/work/bin/mydb check /work", exitCode: 1, stdout: "CORRUPT" },
			},
		},
	});
	await writeFile(join(run, "trace.jsonl"), "");
	await writeFile(
		join(run, "journal.json"),
		JSON.stringify({
			format: "armory/journal/1",
			command: "/work/bin/mydb write /work",
			created: "2026-12-06T00:00:00.000Z",
			kernel: { release: "test", source: "bundled", path: null, sha256: null },
			distro: "none",
			cpus: 1,
			memory: 4,
			events: 10,
			dropped: 0,
			checkpoints: [],
			trace: { records: 0, file: "trace.jsonl", bytes: 0, sha256: null },
			result: { exitCode: 0 },
		}) + "\n",
	);
	const report = {
		format: "armory/chaos/1",
		created: "2026-12-06T00:00:00.000Z",
		journal: { command: "/work/bin/mydb write /work" },
		baseline: { checkpoint: 0, exitCode: 0, check: { command: "/work/bin/mydb check /work", exitCode: 0, stdout: "ok" } },
		plan: { branches: 1 },
		summary: { branches: 1, findings: 1, crash: 1, corrupt: 0, error: 0, hang: 0, missed: 0, survived: 0, uniqueStates: 1 },
		branches: [
			{
				id: "001",
				outcome: "crash",
				target: { name: "write", path: "/work/a.db" },
				fault: { text: "write@before=short:2048+crash" },
				check: { command: "/work/bin/mydb check /work", exitCode: 1, stdout: "CORRUPT" },
				finding: { artifact: "chaos/findings/001.armory", sha256: finding.snapshot.sha256 },
			},
		],
	};
	await writeFile(join(run, "chaos", "report.json"), JSON.stringify(report, null, 2));
	const server = await serve({ target, store, port: 0 });
	try {
		const artifacts = await (await fetch(server.url + "api/artifacts")).json();
		const found = artifacts.artifacts.find((artifact) => artifact.id === "run-f001");
		assert.ok(found, JSON.stringify(artifacts.artifacts.map((artifact) => artifact.id)));
		assert.equal(found.chaos.outcome, "crash");
		assert.equal(found.issues.length, 0);

		const journals = await (await fetch(server.url + "api/journals")).json();
		const entry = journals.journals.find((journal) => journal.id === "run");
		assert.ok(entry);
		assert.equal(entry.chaos.summary.crash, 1);
		assert.equal(entry.chaos.findings[0].artifactId, "run-f001");
		assert.equal(entry.chaos.findings[0].check.command, "/work/bin/mydb check /work");

		const chaos = await fetch(server.url + "api/journals/run/chaos");
		assert.equal(chaos.status, 200);
		assert.equal((await chaos.json()).findings.length, 1);
		assert.equal((await fetch(server.url + "api/journals/nope/chaos")).status, 404);
		assert.equal((await fetch(server.url + "api/artifacts/run-f001/snapshot")).status, 200);
	} finally {
		await server.close();
	}
});
