// The rack: freeze one Linux, fire many copies of it.
//
// unkernel boots a real Linux 7.x kernel compiled to WebAssembly. It can park
// every task and write the guest memory out as one snapshot; restoring that
// snapshot gives a machine that continues exactly where the frozen one stopped.
// armory turns that into a working tool: build once (snap), run a command on N
// independent machines (fire).
import { createKernel, decodeSnapshot, encodeSnapshot, fetchDistro } from "unkernel";

import { readArtifact, writeArtifact } from "./artifact.mjs";

const now = () => performance.now();
const ms = (start) => Math.round(now() - start);

async function distroPath(name) {
  if (!name || name === "none") return undefined;
  return await fetchDistro(name);
}

/**
 * Boot one machine, optionally run a setup command, and freeze it into an
 * artifact. The machine is discarded; the artifact is the only output.
 */
export async function snap({ out, distro = "none", setup, cpus = 1, note }) {
  const bootStart = now();
  const distroImage = await distroPath(distro);
  const vm = await createKernel({ cpus, ...(distroImage ? { distro: distroImage } : {}) });
  const bootMs = ms(bootStart);

  const kernel = (await vm.exec("uname", ["-r"])).stdout.trim();
  if (setup) {
    const result = await vm.exec("sh", ["-c", setup]);
    if (result.exitCode !== 0) {
      throw new Error(`setup failed with exit ${result.exitCode}: ${(result.stderr || result.stdout).trim()}`);
    }
  }

  const snapStart = now();
  const snapshot = await vm.snapshot({ stop: true });
  const snapshotMs = ms(snapStart);

  const header = await writeArtifact(out, encodeSnapshot(snapshot), {
    kernel,
    distro,
    cpus,
    setup: setup ?? null,
    note: note ?? null,
  });
  return { out, bootMs, snapshotMs, header };
}

/**
 * Restore `count` independent machines from one artifact and run `command` in
 * each. Every machine gets `ARMORY_MACHINE` (its index) in the environment.
 */
export async function fire(file, { count = 1, command, timeoutMs = 300_000 }) {
  if (!command) throw new Error("fire needs a command");
  const { header, snapshot } = await readArtifact(file);
  const distroImage = await distroPath(header.distro);

  const wallStart = now();
  const runs = await Promise.all(
    Array.from({ length: count }, async (_, index) => {
      const start = now();
      try {
        const vm = await createKernel({
          restore: decodeSnapshot(snapshot),
          ...(distroImage ? { distro: distroImage } : {}),
        });
        const restoreMs = ms(start);
        try {
          const result = await vm.exec("sh", ["-c", command], {
            env: { ARMORY_MACHINE: String(index) },
            timeout: timeoutMs,
          });
          return { index, restoreMs, runMs: ms(start), ...result };
        } finally {
          await vm.stop();
        }
      } catch (error) {
        return { index, restoreMs: null, runMs: ms(start), error: String(error?.message ?? error) };
      }
    }),
  );
  return { header, runs, wallMs: ms(wallStart) };
}

/** Read an artifact's header without restoring anything. */
export async function show(file) {
  const { header } = await readArtifact(file);
  return header;
}
