import assert from "node:assert/strict";
import { mkdtemp, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { boot } from "../src/boot.mjs";

test("boot keeps a persistent data disk across two boots", { timeout: 180_000 }, async () => {
	const home = await mkdtemp(join(tmpdir(), "armory-boot-data-"));
	const data = join(home, "data.img");
	const first = await boot({
		distro: "none",
		data,
		net: false,
		input: "echo persisted > /data/note.txt; cat /data/note.txt\n",
		settleMs: 1500,
		runMs: 2500,
	});
	assert.match(first.output, /persisted/, first.output.slice(0, 500));
	const info = await stat(data);
	assert.ok(info.size > 0, "the data image was not created");

	const second = await boot({
		distro: "none",
		data,
		net: false,
		input: "cat /data/note.txt\n",
		settleMs: 1500,
		runMs: 2500,
	});
	assert.match(second.output, /persisted/, second.output.slice(0, 500));
});
