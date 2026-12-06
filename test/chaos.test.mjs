import assert from "node:assert/strict";
import { mkdtemp, readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { readArtifact } from "../src/artifact.mjs";
import { planChaos, runChaos } from "../src/chaos.mjs";
import { readJournal, record } from "../src/journal.mjs";
import { fire } from "../src/rack.mjs";
import { ChunkStore } from "../src/store.mjs";

const kernel = process.env.ARMORY_KERNEL;
const fixture = process.env.ARMORY_CHAOS_FIXTURE ?? join(process.cwd(), "test/fixtures/chaosdb");
const ready = kernel && existsSync(fixture);
const skip = ready ? false : "set ARMORY_KERNEL and build test/fixtures/chaosdb (npm run build:fixture)";

test("a recorded fixture run can be explored and a finding restores", { timeout: 600_000, skip }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-chaos-"));
	const store = new ChunkStore(join(home, "store"));
	const dir = join(home, "run");
	const command = "/work/bin/chaosdb write /work";
	await record(dir, {
		command,
		setup: "mkdir -p /work",
		every: 100_000,
		memory: 256,
		kernel,
		store,
		puts: [`${fixture}:/work/bin/chaosdb`],
		timeoutMs: 120_000,
	});
	const { journal } = await readJournal(dir);
	assert.ok(journal.events > 100, `only ${journal.events} syscalls`);
	assert.equal(journal.puts?.[0]?.guest, "/work/bin/chaosdb");

	const result = await runChaos(dir, {
		check: "/work/bin/chaosdb check /work",
		paths: ["/work/**"],
		faults: ["errno", "short", "crash"],
		max: 16,
		parallel: 2,
		kernel,
		store,
		timeoutMs: 120_000,
	});
	assert.ok(result.report, result.reason);
	assert.ok(result.report.summary.branches >= 8, `only ${result.report.summary.branches} branches`);
	assert.ok(result.report.summary.crash + result.report.summary.corrupt > 0, JSON.stringify(result.report.summary));
	assert.ok(result.report.summary.missed === 0 || result.report.summary.missed < result.report.summary.branches, "every branch missed");
	const finding = result.report.branches.find((branch) => branch.finding && ["crash", "corrupt"].includes(branch.outcome));
	assert.ok(finding, JSON.stringify(result.report.branches.map((branch) => [branch.id, branch.outcome, branch.fault.text])));
	const { header } = await readArtifact(join(dir, finding.finding.artifact), { store });
	assert.equal(header.chaos?.finding, finding.id);
	assert.equal(header.chaos?.outcome, finding.outcome);

	const replay = await fire(join(dir, finding.finding.artifact), {
		count: 1,
		command: "/work/bin/chaosdb check /work",
		store,
	});
	assert.equal(replay.runs.length, 1);
	assert.equal(replay.runs[0].error, undefined, replay.runs[0].error);
	assert.match(replay.runs[0].stdout + replay.runs[0].stderr, /CORRUPT|ok/, "the finding did not restore");
});

test("the planner skips to the second write", { timeout: 600_000, skip }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-chaos-skip-"));
	const store = new ChunkStore(join(home, "store"));
	const dir = join(home, "run");
	await record(dir, {
		command: "/work/bin/chaosdb write2 /work",
		setup: "mkdir -p /work",
		every: 100_000,
		memory: 256,
		kernel,
		store,
		puts: [`${fixture}:/work/bin/chaosdb`],
		timeoutMs: 120_000,
	});
	const { journal } = await readJournal(dir);
	const events = (await readFile(join(dir, journal.trace.file), "utf8"))
		.split("\n")
		.filter(Boolean)
		.map((line) => JSON.parse(line));
	const plan = planChaos({ journal, events, paths: ["/work/**"], max: 100, faults: ["crash"] });
	const writes = plan.branches.filter((branch) => branch.target.name === "write");
	assert.equal(writes.length, 2, `planned ${writes.length} writes`);
	assert.deepEqual(writes.map((branch) => branch.skip).sort(), [0, 1]);
});

test("a mid-run point resumes the command, and a power loss rolls back to the last fsync", { timeout: 600_000, skip }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-chaos-points-"));
	const store = new ChunkStore(join(home, "store"));
	const dir = join(home, "run");
	await record(dir, {
		command: "/work/bin/chaosdb write /work",
		setup: "mkdir -p /work",
		every: 100_000,
		memory: 256,
		kernel,
		store,
		points: true,
		pointEvery: 8,
		puts: [`${fixture}:/work/bin/chaosdb`],
		timeoutMs: 120_000,
	});
	const { journal } = await readJournal(dir);
	assert.ok(journal.points?.length > 0, "no mid-run points were harvested");
	assert.ok(journal.points.some((point) => point.sync), "no point after an fsync");
	assert.ok(journal.faultAddr > 0, "the journal has no kw_fault address");
	assert.ok(journal.wrap?.done, "the journal has no command done marker");

	const result = await runChaos(dir, {
		check: "/work/bin/chaosdb check /work",
		paths: ["/work/**"],
		faults: ["powerloss", "errno", "crash"],
		max: 40,
		parallel: 2,
		kernel,
		store,
		timeoutMs: 120_000,
	});
	const resumed = result.report.branches.filter((branch) => branch.mode === "resume");
	assert.ok(resumed.length > 0, "no branch used a mid-run point");
	const loss = result.report.branches.find((branch) => branch.kind === "powerloss");
	assert.ok(loss, "no power-loss branch was planned");
	assert.equal(loss.outcome, "corrupt");
	assert.ok(loss.point?.sync, "the power-loss branch did not start after an fsync");
	assert.ok(loss.finding, JSON.stringify(loss));

	const replay = await fire(join(dir, loss.finding.artifact), {
		count: 1,
		command: "/work/bin/chaosdb check /work",
		store,
	});
	assert.equal(replay.runs[0].error, undefined, replay.runs[0].error);
	assert.match(replay.runs[0].stdout + replay.runs[0].stderr, /CORRUPT/, "the power-loss finding did not restore damaged");
});
