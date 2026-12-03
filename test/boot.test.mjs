import assert from "node:assert/strict";
import test from "node:test";

import { boot } from "../src/boot.mjs";

test("boot boots a machine and its console answers", { timeout: 120_000 }, async () => {
	const result = await boot({
		distro: "none",
		input: "uname -a\n",
		settleMs: 1000,
		runMs: 2000,
	});
	assert.match(result.output, /unkernel base shell|Linux/, result.output.slice(0, 400));
	assert.ok(result.bootMs > 0);
	assert.ok(result.output.length > 20);
});
