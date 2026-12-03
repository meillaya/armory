import assert from "node:assert/strict";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { checkpointAt, cluster, readJournal, record, replay, rewind } from "../src/journal.mjs";
import { ChunkStore } from "../src/store.mjs";

const kernel = process.env.ARMORY_KERNEL;
const skip = kernel ? false : "set ARMORY_KERNEL to a traced kernel (kernel/README.md)";

test("checkpointAt picks the last checkpoint at or before a record count", () => {
	const journal = { checkpoints: [{ index: 0, events: 0 }, { index: 1, events: 100 }, { index: 2, events: 250 }] };
	assert.equal(checkpointAt(journal, 0).index, 0);
	assert.equal(checkpointAt(journal, 120).index, 1);
	assert.equal(checkpointAt(journal, 249).index, 1);
	assert.equal(checkpointAt(journal, 250).index, 2);
	assert.equal(checkpointAt(journal, 9999).index, 2);
	assert.equal(checkpointAt(journal, undefined).index, 2);
	assert.equal(checkpointAt({ checkpoints: [] }, 10), null);
});

test("a recorded run keeps checkpoints inside it, and a rewind sees the machine of that moment", { timeout: 300_000, skip }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-journal-"));
	const store = new ChunkStore(join(home, "store"));
	const dir = join(home, "run");
	const command = "mkdir -p /tmp/w; i=0; while [ $i -lt 40 ]; do echo $i > /tmp/w/f; cat /tmp/w/f > /dev/null; i=$((i+1)); done";
	const recorded = await record(dir, { command, every: 400, memory: 256, kernel, store, timeoutMs: 120_000 });
	const { journal } = await readJournal(dir);
	assert.ok(journal.events > 0, "no syscalls recorded");
	assert.equal(journal.dropped, 0, "the trace lost records (grow the rings or checkpoint more often)");
	assert.ok(journal.checkpoints.length >= 2, `only ${journal.checkpoints.length} checkpoints`);
	assert.ok(journal.checkpoints[0].events <= 50, `the first checkpoint is early (${journal.checkpoints[0].events} records)`);
	const middle = journal.checkpoints.filter((entry) => entry.events > 0 && entry.events < journal.events);
	assert.ok(middle.length > 0, `no checkpoint inside the run (events: ${journal.checkpoints.map((entry) => entry.events).join(", ")})`);

	// The final checkpoint is the finished machine: the loop left 39 behind.
	const finished = await rewind(dir, { at: journal.events, command: "cat /tmp/w/f", store });
	assert.equal(finished.result.exitCode, 0);
	assert.equal(finished.result.stdout.trim(), "39");

	// A checkpoint from the middle has an earlier value — the file as it was.
	const entry = middle[Math.floor(middle.length / 2)];
	const early = await rewind(dir, { at: entry.events, command: "cat /tmp/w/f", store });
	assert.equal(early.result.exitCode, 0);
	const value = Number(early.result.stdout.trim());
	assert.ok(Number.isInteger(value) && value >= 0 && value < 39, `the rewound machine saw ${value}`);
	assert.equal(early.checkpoint.index, entry.index);

	// The replay ran in the traced kernel too, so the rewind can report its syscalls.
	const traced = await rewind(dir, { at: entry.events, command: "cat /tmp/w/f", store, trace: true });
	assert.ok(traced.events.length > 0, "no syscalls in the replay");

	// And a rule can make the replayed run take the other branch.
	const denied = await rewind(dir, { at: entry.events, command: "cat /tmp/w/f", store, fails: ["openat:/tmp/w/f=EACCES"] });
	assert.notEqual(denied.result.exitCode, 0);
	assert.match(denied.result.stderr, /Permission denied/);
	assert.ok(denied.trap[0].matched >= 1);
});

test("a journal replays to the same trace, and a rule makes it diverge", { timeout: 300_000, skip }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-replay-"));
	const store = new ChunkStore(join(home, "store"));
	const dir = join(home, "run");
	const command = "mkdir -p /tmp/w; i=0; while [ $i -lt 20 ]; do echo $i > /tmp/w/f; cat /tmp/w/f > /dev/null; i=$((i+1)); done";
	await record(dir, { command, every: 800, memory: 256, kernel, store, timeoutMs: 120_000 });

	const again = await replay(dir, { at: 0, store });
	assert.equal(again.result.exitCode, 0);
	assert.ok(again.match.compared > 100, `only ${again.match.compared} calls compared`);
	// The ordered comparison can shift on an SMP kernel; the multiset says
	// whether the replay made the same calls.
	assert.ok(
		again.match.shape.ratio >= 0.9,
		`the replay's calls differ: ${again.match.shape.matched}/${again.match.shape.compared} shapes, ` +
			`ordered ${again.match.matched}/${again.match.compared}`,
	);

	const diverged = await replay(dir, { at: 0, store, fails: ["openat:/tmp/w/f=EACCES"] });
	assert.match(diverged.result.stdout + diverged.result.stderr, /Permission denied/);
	assert.ok(diverged.trap[0].matched > 0);
	assert.ok(diverged.match.matched / diverged.match.compared < 0.9, "the faulted replay did not diverge");
});

test("a replay sees the clock the recording saw", { timeout: 300_000, skip: process.env.ARMORY_CLOCK_KERNEL ? false : "set ARMORY_CLOCK_KERNEL to a kernel with the clock tape" }, async () => {
	const clockKernel = process.env.ARMORY_CLOCK_KERNEL;
	const home = await mkdtemp(join(tmpdir(), "armory-clock-replay-"));
	const store = new ChunkStore(join(home, "store"));
	const dir = join(home, "run");
	const command = "date +%s%N > /tmp/t; cat /tmp/t";
	await record(dir, { command, every: 1000, memory: 256, kernel: clockKernel, store, timeoutMs: 120_000 });
	const { journal } = await readJournal(dir);
	const again = await replay(dir, { at: 0, store, exactTime: true });
	assert.ok(again.clock?.served > 0, `the replay did not serve a clock (${JSON.stringify(again.clock)})`);
	assert.equal(again.result.stdout, journal.result.stdout, "the replayed command saw another time");
});

test("a break takes a checkpoint at the matching syscall", { timeout: 300_000, skip }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-break-"));
	const store = new ChunkStore(join(home, "store"));
	const dir = join(home, "run");
	const { journal } = await record(dir, {
		command: "cat /etc/passwd",
		every: 100_000,
		memory: 256,
		kernel,
		store,
		breaks: ["openat:/etc/passwd"],
	});
	const note = journal.checkpoints.find((checkpoint) => checkpoint.break === "openat:/etc/passwd");
	assert.ok(note, JSON.stringify(journal.checkpoints.map((checkpoint) => checkpoint.break ?? null)));
	const trace = (await readFile(join(dir, "trace.jsonl"), "utf8"))
		.split("\n")
		.filter(Boolean)
		.map((line) => JSON.parse(line));
	const at = trace.findIndex((event) => event.kind === "enter" && event.name === "/etc/passwd");
	assert.ok(at >= 0, "the trace does not contain the openat");
	assert.ok(note.events > at, `the break checkpoint is at record ${note.events}, before the match at ${at}`);
	// The gate asks for the park itself, so the snapshot is taken by the park
	// cycle rather than wherever the host last noticed the trace. Other tasks
	// run before the cycle's consistent point, so the distance grows with the
	// load (well under the old timer's reach, and the break is still marked).
	// The distance is how many records the host drained before the park commit;
	// under load that batch is larger, but it is still the park cycle's, not the
	// end of the run.
	assert.ok(note.events - at <= 1024, `the break checkpoint is ${note.events - at} records past the match`);
});

test("a cluster restores one checkpoint into several machines", { timeout: 300_000, skip }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-cluster-"));
	const store = new ChunkStore(join(home, "store"));
	const dir = join(home, "run");
	await record(dir, { command: "cat /etc/passwd", every: 100_000, memory: 256, kernel, store, timeoutMs: 120_000 });
	const { runs, wallMs } = await cluster(dir, { at: 0, count: 3, store });
	assert.equal(runs.length, 3);
	assert.ok(wallMs > 0);
	for (const run of runs) {
		assert.equal(run.error, undefined, `machine ${run.index}: ${run.error}`);
		assert.equal(run.result.exitCode, 0);
		assert.ok(
			run.match.matched / run.match.compared >= 0.9,
			`machine ${run.index} matched ${run.match.matched}/${run.match.compared}`,
		);
	}
});
