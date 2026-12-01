import assert from "node:assert/strict";
import test from "node:test";

import { traceCommand } from "../src/traced.mjs";

const kernel = process.env.ARMORY_KERNEL;

test(
	"trace records the syscalls a command made, with the path it opened",
	{ timeout: 120_000, skip: kernel ? false : "set ARMORY_KERNEL to a traced kernel (kernel/README.md)" },
	async () => {
		const { result, events } = await traceCommand(kernel, "cat /etc/passwd");
		assert.equal(result.exitCode, 0);
		const enters = events.filter((event) => event.kind === "enter");
		assert.ok(enters.length > 0, "no records");
		const open = enters.find((event) => event.name === "/etc/passwd");
		assert.ok(open, `no openat of /etc/passwd; saw: ${enters.map((e) => e.name).filter(Boolean).slice(0, 10)}`);
		assert.ok(enters.some((event) => event.nr === 64), "no write");
	},
);
