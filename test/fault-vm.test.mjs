import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { dirname } from "node:path";
import test from "node:test";

import { createKernel, nodeFs } from "unkernel";

import { ACTION, ERRNO, MATCH, WHEN, attachFault } from "../src/fault.mjs";
import { SYSCALLS } from "../src/syscalls.mjs";
import { attachTrace } from "../src/trace.mjs";

const kernel = process.env.ARMORY_KERNEL;
const skip = kernel ? false : "set ARMORY_KERNEL to a kernel with the fault gate";
const fixture = process.env.ARMORY_CHAOS_FIXTURE ?? new URL("./fixtures/chaosdb", import.meta.url).pathname;
const skipFixture = skip || (existsSync(fixture) ? false : "build test/fixtures/chaosdb (npm run build:fixture)");
const openat = Number(Object.keys(SYSCALLS).find((nr) => SYSCALLS[nr] === "openat"));
const write = Number(Object.keys(SYSCALLS).find((nr) => SYSCALLS[nr] === "write"));

test("the fault gate denies a call and marks the trace", { timeout: 120_000, skip }, async () => {
	const vm = await createKernel({ kernel, memoryMiB: 256 });
	try {
		const reader = attachTrace(vm);
		const fault = attachFault(vm, [{
			nr: openat,
			comm: "",
			path: "/etc/passwd",
			match: MATCH.exact,
			when: WHEN.enter,
			action: ACTION.err,
			value: ERRNO.EACCES,
			count: 0,
		}]);
		const denied = await vm.exec("sh", ["-c", "cat /etc/passwd"]);
		assert.notEqual(denied.exitCode, 0);
		assert.match(denied.stderr, /Permission denied/);
		assert.ok(fault.read()[0].matched >= 1);
		const events = reader.drain();
		const exit = events.find((event) => event.kind === "exit" && event.nr === openat && event.ret === -ERRNO.EACCES);
		assert.ok(exit, "no faulted openat exit");
		assert.equal(exit.faulted, true);
		assert.equal(exit.flags & 1, 0, "the record says the syscall ran");
		reader.close();
	} finally {
		await vm.stop();
	}
});

test("skip lets the matching calls before the fault run", { timeout: 120_000, skip: skipFixture }, async () => {
	const vm = await createKernel({
		kernel,
		memoryMiB: 256,
		mounts: { "/fixtures": { fs: nodeFs(dirname(fixture)), readOnly: true } },
	});
	try {
		await vm.exec("sh", ["-c", "mkdir -p /work"]);
		const fault = attachFault(vm, [{
			nr: write,
			comm: "chaosdb",
			match: MATCH.exact,
			when: WHEN.enter,
			action: ACTION.err,
			value: ERRNO.ENOSPC,
			skip: 1,
			count: 1,
		}]);
		const run = await vm.exec("sh", ["-c", "/fixtures/chaosdb write2 /work"]);
		assert.notEqual(run.exitCode, 0, "the second write was not faulted");
		assert.equal(fault.read()[0].matched, 1);
		assert.ok(fault.read()[0].seen >= 2);
	} finally {
		await vm.stop();
	}
});

test("a glob path matches the kernels the same way", { timeout: 120_000, skip }, async () => {
	const vm = await createKernel({ kernel, memoryMiB: 256 });
	try {
		attachFault(vm, [{
			nr: openat,
			path: "/etc/pass*",
			match: MATCH.glob,
			when: WHEN.enter,
			action: ACTION.err,
			value: ERRNO.EACCES,
			count: 0,
		}]);
		const denied = await vm.exec("sh", ["-c", "cat /etc/passwd"]);
		assert.notEqual(denied.exitCode, 0);
		assert.match(denied.stderr, /Permission denied/);
	} finally {
		await vm.stop();
	}
});
