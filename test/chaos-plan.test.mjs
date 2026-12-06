import assert from "node:assert/strict";
import test from "node:test";

import { countMatches, pairCalls, planChaos } from "../src/chaos.mjs";

function world() {
	const events = [];
	let ts = 0;
	const enter = (nr, comm, args, name = "", pid = 10, tgid = 10) =>
		events.push({ cpu: 0, kind: "enter", flags: 0, faulted: false, pid, tgid, comm, nr, args, name, ret: 0, ts: ts++ });
	const exit = (nr, comm, ret, pid = 10, tgid = 10) =>
		events.push({ cpu: 0, kind: "exit", flags: 1, faulted: false, pid, tgid, comm, nr, args: [0, 0, 0, 0, 0, 0], name: "", ret, ts: ts++ });
	// openat /work/a.tmp -> fd 3
	enter(56, "chaosdb", [-100, 0, 0, 0, 0, 0], "/work/a.tmp");
	exit(56, "chaosdb", 3);
	// two writes to the same fd
	enter(64, "chaosdb", [3, 0, 4096, 0, 0, 0]);
	exit(64, "chaosdb", 4096);
	enter(64, "chaosdb", [3, 0, 4096, 0, 0, 0]);
	exit(64, "chaosdb", 4096);
	// fsync
	enter(82, "chaosdb", [3, 0, 0, 0, 0, 0]);
	exit(82, "chaosdb", 0);
	// the shell's write to stdout, which must be ignored by comm
	enter(64, "busybox", [1, 0, 10, 0, 0, 0], "", 20, 20);
	exit(64, "busybox", 10, 20, 20);
	const journal = {
		format: "armory/journal/1",
		command: "chaosdb write /work",
		events: events.length,
		dropped: 0,
		checkpoints: [{ index: 0, events: 0, artifact: "snapshots/000.armory" }],
		trace: { file: "trace.jsonl" },
	};
	return { events, journal };
}

test("pairCalls follows the fd each write names", () => {
	const { events } = world();
	const calls = pairCalls(events);
	assert.deepEqual(calls.map((call) => call.name), ["openat", "write", "write", "fsync", "write"]);
	assert.equal(calls[1].fdPath, "/work/a.tmp");
	assert.equal(calls[3].fdPath, "/work/a.tmp");
	assert.equal(calls[4].comm, "busybox");
});

test("the planner targets the nth matching call, not the first", () => {
	const { events, journal } = world();
	const plan = planChaos({ journal, events, paths: ["/work/**"], max: 100, faults: ["crash"] });
	assert.equal(plan.comm, "chaosdb");
	const first = plan.branches.find((branch) => branch.target.traceIndex === 2);
	const second = plan.branches.find((branch) => branch.target.traceIndex === 4);
	assert.ok(first && second, JSON.stringify(plan.branches.map((branch) => branch.target.traceIndex)));
	assert.equal(first.skip, 0);
	assert.equal(second.skip, 1);
	assert.equal(first.rule.comm, "chaosdb");
	assert.equal(first.fault.text, "write@before=short:2048+crash");
	assert.equal(plan.branches.filter((branch) => branch.target.name === "write").length, 2);
});

test("the path filter and --all-io keep system calls out", () => {
	const { events, journal } = world();
	const plan = planChaos({ journal, events, paths: ["/work/**"], max: 100, faults: ["errno"] });
	assert.ok(plan.eligible.every((call) => (call.path || call.fdPath)?.startsWith("/work/")));
	const noPaths = planChaos({ journal, events, paths: [], max: 100, faults: ["errno"] });
	assert.ok(noPaths.eligible.some((call) => call.name === "write"));
});

test("countMatches counts only the same nr, comm and path", () => {
	const { events } = world();
	const rule = { nr: 64, comm: "chaosdb", path: "", match: 0 };
	assert.equal(countMatches(events, 0, 6, rule), 2);
	assert.equal(countMatches(events, 3, 6, rule), 1);
	const pathRule = { nr: 56, comm: "chaosdb", path: "/work/a.tmp", match: 0 };
	assert.equal(countMatches(events, 0, 6, pathRule), 1);
});

test("a branch that is too far from its checkpoint is skipped with a warning", () => {
	const { events, journal } = world();
	const plan = planChaos({ journal, events, paths: ["/work/**"], max: 100, faults: ["errno"], maxReplay: 2 });
	assert.ok(plan.branches.length > 0 || plan.skipped.length > 0);
	for (const branch of plan.branches) assert.ok(branch.replayEvents <= 2);
});

test("a journal point is used as the start, and a power-loss branch targets the last fsync", () => {
	const { events, journal } = world();
	journal.points = [
		{ index: 0, events: 0, sync: false, artifact: "points/000.armory" },
		{ index: 1, events: 2, sync: true, artifact: "points/001.armory" },
	];
	const plan = planChaos({ journal, events, paths: ["/work/**"], max: 100, faults: ["powerloss", "crash"] });
	const loss = plan.branches.find((branch) => branch.kind === "powerloss");
	assert.ok(loss, JSON.stringify(plan.branches.map((branch) => branch.kind)));
	assert.equal(loss.mode, "resume");
	assert.equal(loss.point.sync, true);
	assert.equal(loss.artifact, "points/001.armory");
	assert.equal(loss.rule.nr, -1);
	assert.equal(loss.rule.flags, 2);
	assert.equal(loss.expectedRet, -4);
	const crash = plan.branches.find((branch) => branch.kind === "crash");
	assert.ok(crash);
	assert.equal(crash.mode, "resume");
	assert.equal(crash.artifact, "points/001.armory");
});
