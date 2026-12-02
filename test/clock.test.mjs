import assert from "node:assert/strict";
import test from "node:test";

import { createKernel } from "unkernel";

import { attachClock, serveClock } from "../src/clock.mjs";

const kernel = process.env.ARMORY_CLOCK_KERNEL;
const skip = kernel ? false : "set ARMORY_CLOCK_KERNEL to a kernel with the clock knob (kernel/README.md)";

test("the host can drive the guest's monotonic clock", { timeout: 120_000, skip }, async () => {
	const vm = await createKernel({ kernel, memoryMiB: 256 });
	try {
		const run = async (cmd) => (await vm.exec("sh", ["-c", cmd])).stdout.trim();
		const before = Number(await run("date +%s"));
		const uptime = Number(await run("cut -d' ' -f1 /proc/uptime"));
		const clock = attachClock(vm);
		assert.equal(clock.read().mode, 0);
		clock.set(BigInt(Math.round(uptime * 1e9)) + 3600n * 1_000_000_000n);
		const after = Number(await run("date +%s"));
		assert.ok(Math.abs(after - before - 3600) <= 2, `the guest moved ${after - before}s, want ~3600s`);
		assert.equal(clock.read().mode, 1);
	} finally {
		await vm.stop();
	}
});

test("the gate serves a recorded clock value to clock_gettime", { timeout: 120_000, skip }, async () => {
	const vm = await createKernel({ kernel, memoryMiB: 256 });
	try {
		const times = Array.from({ length: 64 }, () => ({ sec: 1234567890, nsec: 0 }));
		assert.equal(serveClock(vm, times).count, 64);
		const out = (await vm.exec("sh", ["-c", "date +%s%N"])).stdout.trim();
		assert.equal(out, "1234567890", "the guest did not read the served time");
	} finally {
		await vm.stop();
	}
});
