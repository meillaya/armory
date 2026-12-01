import assert from "node:assert/strict";
import test from "node:test";

import { createKernel } from "unkernel";

import { SYSCALLS } from "../src/syscalls.mjs";
import { attachTrace } from "../src/trace.mjs";
import { attachTrap, errnoName, parseRule } from "../src/trap.mjs";

const openat = Number(Object.keys(SYSCALLS).find((nr) => SYSCALLS[nr] === "openat"));
const kernel = process.env.ARMORY_KERNEL;
const skip = kernel ? false : "set ARMORY_KERNEL to a traced kernel (kernel/README.md)";

test("parseRule reads a syscall, a path and an errno", () => {
	const rule = parseRule("openat:/etc/passwd=EACCES");
	assert.equal(rule.nr, openat);
	assert.equal(rule.path, "/etc/passwd");
	assert.equal(rule.err, 13);
	assert.equal(rule.count, 0);
	assert.deepEqual(parseRule("openat"), { nr: openat, path: "", err: 13, count: 0 });
	assert.equal(parseRule("openat=2").err, 2);
	assert.equal(parseRule("openat:/x=ENOENT").err, 2);
	assert.equal(parseRule("*=EIO").nr, -1);
	assert.equal(parseRule("openat:/x=30").err, 30);
	assert.throws(() => parseRule("nope"), /unknown syscall/);
	assert.throws(() => parseRule("openat=ENOPE"), /unknown errno/);
	assert.throws(() => parseRule(""), /needs a syscall/);
	assert.equal(errnoName(13), "EACCES");
});

test("a rule makes the syscall answer its error instead of running", { timeout: 120_000, skip }, async () => {
	const vm = await createKernel({ kernel, memoryMiB: 256 });
	try {
		const reader = attachTrace(vm);
		const trap = attachTrap(vm, [{ nr: openat, path: "/etc/passwd", err: 13, count: 0 }]);
		const denied = await vm.exec("sh", ["-c", "cat /etc/passwd"]);
		assert.notEqual(denied.exitCode, 0);
		assert.match(denied.stderr, /Permission denied/);
		assert.ok(trap.read()[0].matched >= 1, "the rule did not fire");

		// A path the rule does not name is untouched.
		const allowed = await vm.exec("sh", ["-c", "cat /etc/group"]);
		assert.equal(allowed.exitCode, 0);

		const events = reader.drain();
		const entry = events.find((event) => event.kind === "enter" && event.nr === openat && event.name === "/etc/passwd");
		assert.ok(entry, "no enter record for the trapped openat");
		const exit = events.find((event) => event.kind === "exit" && event.nr === openat && event.ret === -13);
		assert.ok(exit, "no exit record with the injected error");
		assert.equal(exit.flags & 1, 0, "the record says the syscall ran");
		reader.close();
	} finally {
		await vm.stop();
	}
});

test("a rule with a count only catches that many calls", { timeout: 120_000, skip }, async () => {
	const vm = await createKernel({ kernel, memoryMiB: 256 });
	try {
		await vm.exec("sh", ["-c", "echo hi > /tmp/gate"]);
		const trap = attachTrap(vm, [{ nr: openat, path: "/tmp/gate", err: 13, count: 1 }]);
		const first = await vm.exec("sh", ["-c", "cat /tmp/gate"]);
		assert.notEqual(first.exitCode, 0, "the first call should be caught");
		const second = await vm.exec("sh", ["-c", "cat /tmp/gate"]);
		assert.equal(second.exitCode, 0, "the second call should have run");
		assert.equal(second.stdout.trim(), "hi");
		assert.equal(trap.read()[0].matched, 1);
	} finally {
		await vm.stop();
	}
});
