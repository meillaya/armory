import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { boot } from "../src/boot.mjs";

test("boot mounts a host directory and the guest reads it", { timeout: 120_000 }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-boot-mount-"));
	await writeFile(join(home, "hello.txt"), "hello from the host\n");
	const result = await boot({
		distro: "none",
		mounts: [`${home}:/host`],
		input: "cat /host/hello.txt\n",
		settleMs: 1500,
		runMs: 2500,
	});
	assert.match(result.output, /hello from the host/, result.output.slice(0, 500));
});
