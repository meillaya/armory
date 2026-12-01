import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { readArtifact, writeArtifact } from "../src/artifact.mjs";
import { fire, show, snap } from "../src/rack.mjs";

test("artifact round-trips and refuses a corrupted snapshot", async () => {
  const dir = await mkdtemp(join(tmpdir(), "armory-artifact-"));
  const file = join(dir, "x.armory");
  const payload = Buffer.from("not really a kernel snapshot");
  const header = await writeArtifact(file, payload, { kernel: "test", distro: "none" });
  assert.equal(header.snapshotBytes, payload.length);

  const back = await readArtifact(file);
  assert.deepEqual(Buffer.from(back.snapshot), payload);
  assert.equal((await show(file)).kernel, "test");

  const bytes = await readFile(file);
  bytes[bytes.length - 1] ^= 0xff;
  await writeFile(file, bytes);
  await assert.rejects(() => readArtifact(file), /checksum mismatch|truncated|corrupt snapshot/);
});

test("snapshot, then fire independent machines from it", { timeout: 600_000 }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "armory-test-"));
  const file = join(dir, "base.armory");

  const built = await snap({
    out: file,
    setup: "mkdir -p /work && echo from-setup > /work/marker",
  });
  assert.ok(built.header.snapshotBytes > 0);
  assert.match(built.header.kernel, /^\d+\./);

  const result = await fire(file, {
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
    // Each machine has its own memory: the file it wrote exists only there.
    assert.match(run.stdout, /copies=1/);
  }
});
