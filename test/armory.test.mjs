import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { readArtifact, readHeader, writeArtifact } from "../src/artifact.mjs";
import { fire, snap } from "../src/rack.mjs";
import { ChunkStore } from "../src/store.mjs";

const dir = () => mkdtemp(join(tmpdir(), "armory-test-"));

test("inline artifacts round-trip, and a corrupted one is refused", async () => {
	const home = await dir();
	const file = join(home, "x.armory");
	const payload = Buffer.from("not really a kernel snapshot");
	const header = await writeArtifact(file, { snapshot: payload, inline: true, meta: { kernel: { release: "test" } } });
	assert.equal(header.snapshot.bytes, payload.length);

	const back = await readArtifact(file);
	assert.deepEqual(Buffer.from(back.snapshot), payload);
	assert.equal((await readHeader(file)).kernel.release, "test");

	const bytes = await readFile(file);
	bytes[bytes.length - 1] ^= 0xff;
	await writeFile(file, bytes);
	await assert.rejects(() => readArtifact(file), /corrupt snapshot|checksum mismatch/);
});

test("chunked artifacts share bytes through the store, and a delta keeps only what changed", async () => {
	const home = await dir();
	const store = new ChunkStore(join(home, "store"));
	const base = Buffer.alloc(3 * 256 * 1024);
	for (let i = 0; i < base.length; i++) base[i] = (i * 31 + (i >> 9)) & 0xff;

	const baseFile = join(home, "base.armory");
	const baseHeader = await writeArtifact(baseFile, { snapshot: base, store });
	assert.equal(baseHeader.snapshot.storage, "chunks");
	assert.equal(baseHeader.snapshot.chunks.length, 3);
	assert.deepEqual(Buffer.from((await readArtifact(baseFile, { store })).snapshot), base);

	// One byte different in the middle chunk: the other two are inherited.
	const changed = Buffer.from(base);
	changed[256 * 1024 + 7] ^= 0xff;
	const deltaFile = join(home, "delta.armory");
	const deltaHeader = await writeArtifact(deltaFile, { snapshot: changed, store, base: "base.armory" });
	assert.equal(deltaHeader.snapshot.inherited, 2);
	assert.equal(deltaHeader.snapshot.chunks.filter(Boolean).length, 1);
	assert.ok((await readFile(deltaFile)).length < 4096, "the delta artifact is a header, not a machine");

	const back = await readArtifact(deltaFile, { store });
	assert.deepEqual(Buffer.from(back.snapshot), changed);
});

test("snapshot, then fire independent machines from it", { timeout: 600_000 }, async () => {
	const home = await dir();
	const store = new ChunkStore(join(home, "store"));
	const file = join(home, "base.armory");

	const built = await snap({
		out: file,
		store,
		setup: "mkdir -p /work && echo from-setup > /work/marker",
	});
	assert.ok(built.header.snapshot.bytes > 0);
	assert.match(built.header.kernel.release, /^\d+\./);
	assert.equal(built.header.snapshot.storage, "chunks");

	const result = await fire(file, {
		store,
		count: 3,
		command: [
			"cat /work/marker",
			"echo machine=$ARMORY_MACHINE",
			"echo 6*7=$((6*7))",
			"echo only-$ARMORY_MACHINE > /tmp/only-$ARMORY_MACHINE",
			"echo copies=$(ls /tmp/only-* | wc -l)",
		].join("; "),
	});

	assert.equal(result.runs.length, 3);
	for (const run of result.runs) {
		assert.equal(run.error, undefined, run.error);
		assert.equal(run.exitCode, 0, `machine ${run.index}: ${run.stderr || run.stdout}`);
		assert.match(run.stdout, /from-setup/);
		assert.match(run.stdout, new RegExp(`machine=${run.index}`));
		assert.match(run.stdout, /6\*7=42/);
		assert.match(run.stdout, /copies=1/);
	}
});

const traced = process.env.ARMORY_KERNEL;

test(
	"a traced snapshot keeps its syscalls in the artifact",
	{ timeout: 120_000, skip: traced ? false : "set ARMORY_KERNEL to a traced kernel (kernel/README.md)" },
	async () => {
		const home = await dir();
		const store = new ChunkStore(join(home, "store"));
		const file = join(home, "traced.armory");
		const built = await snap({
			out: file,
			store,
			kernel: traced,
			trace: true,
			setup: "cat /etc/passwd > /dev/null",
		});
		assert.ok(built.traceRecords > 0);

		const { header, trace } = await readArtifact(file, { store });
		assert.equal(header.trace.records, built.traceRecords);
		assert.ok(Array.isArray(trace) && trace.length > 0);
		const enters = trace.filter((event) => event.kind === "enter");
		assert.ok(enters.some((event) => event.name === "/etc/passwd"), "no openat of /etc/passwd in the trace");
		assert.equal(header.kernel.sha256, built.header.kernel.sha256);
	},
);

test("fire spreads machines across worker threads", { timeout: 600_000 }, async () => {
	const home = await dir();
	const store = new ChunkStore(join(home, "store"));
	const file = join(home, "base.armory");
	await snap({ out: file, store, memory: 512 });

	const result = await fire(file, {
		store,
		count: 4,
		workers: 2,
		command: "echo worker=$ARMORY_MACHINE; echo self=$$",
	});
	assert.equal(result.workers, 2);
	assert.equal(result.workerMode, true);
	assert.equal(result.runs.length, 4);
	for (const run of result.runs) {
		assert.equal(run.error, undefined, run.error);
		assert.equal(run.exitCode, 0, `machine ${run.index}: ${run.stderr || run.stdout}`);
		assert.match(run.stdout, new RegExp(`worker=${run.index}`));
	}
});
