#!/usr/bin/env node
// armory: a rack of ready-to-fire Linux machines.
import { parseArgs } from "node:util";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { fire, show, snap } from "./rack.mjs";

const HELP = `armory — a rack of ready-to-fire Linux machines

Usage:
  armory snap [--out FILE] [--distro none|alpine|debian] [--setup CMD]
              [--cpus N] [--note TEXT]
  armory fire FILE [-n COUNT] [--json] -- COMMAND
  armory show FILE [--json]
  armory demo [-n COUNT]
  armory --help | --version

snap freezes one real Linux kernel into a single .armory file. fire restores
COUNT independent machines from it and runs COMMAND in each; every machine sees
its index as $ARMORY_MACHINE. The default distro is "none" (the base busybox
system, no download); "alpine" and "debian" fetch a distro image once.`;

const kb = (bytes) => `${(bytes / 1024).toFixed(1)} KiB`;
const mib = (bytes) => `${(bytes / 1024 / 1024).toFixed(1)} MiB`;

function printRun(run) {
  if (run.error) {
    console.log(`  #${run.index}  restore ${run.restoreMs ?? "-"} ms  run ${run.runMs} ms  ERROR`);
    console.log(`      ${run.error}`);
    return;
  }
  const code = run.exitCode ?? `signal ${run.signal}`;
  console.log(`  #${run.index}  restore ${run.restoreMs} ms  run ${run.runMs} ms  exit ${code}`);
  const text = (run.stdout + run.stderr).replace(/\n+$/, "");
  if (text) console.log(text.split("\n").map((line) => `      ${line}`).join("\n"));
}

async function cmdSnap(values) {
  const result = await snap({
    out: values.out,
    distro: values.distro,
    setup: values.setup,
    cpus: Number(values.cpus),
    note: values.note,
  });
  const size = (await stat(result.out)).size;
  console.log(`snap ${result.out}`);
  console.log(`  kernel    ${result.header.kernel} (${result.header.distro})`);
  console.log(`  boot      ${result.bootMs} ms`);
  console.log(`  snapshot  ${result.snapshotMs} ms, ${mib(result.header.snapshotBytes)} raw, ${mib(size)} on disk`);
  if (result.header.setup) console.log(`  setup     ${result.header.setup}`);
}

async function cmdFire(values, positionals) {
  const [file, ...rest] = positionals;
  if (!file) throw new Error("fire needs an artifact: armory fire FILE -- COMMAND");
  const command = rest.join(" ");
  const result = await fire(file, { count: Number(values.count), command });
  if (values.json) {
    console.log(JSON.stringify({ file, ...result }, null, 2));
  } else {
    console.log(
      `fire ${file}: ${result.runs.length} machines in ${result.wallMs} ms ` +
        `(kernel ${result.header.kernel}, ${mib(result.header.snapshotBytes)} snapshot)`,
    );
    for (const run of result.runs) printRun(run);
  }
  const failed = result.runs.filter((run) => run.error || run.exitCode !== 0);
  return failed.length === 0 ? 0 : 1;
}

async function cmdShow(values, positionals) {
  const [file] = positionals;
  if (!file) throw new Error("show needs an artifact: armory show FILE");
  const header = await show(file);
  if (values.json) {
    console.log(JSON.stringify(header, null, 2));
    return 0;
  }
  const size = (await stat(file)).size;
  console.log(`${file}`);
  console.log(`  format    ${header.format}`);
  console.log(`  created   ${header.created}`);
  console.log(`  kernel    ${header.kernel} (${header.distro}, ${header.cpus} cpu)`);
  console.log(`  snapshot  ${mib(header.snapshotBytes)}, packed to ${mib(size)}`);
  console.log(`  sha256    ${header.sha256}`);
  if (header.setup) console.log(`  setup     ${header.setup}`);
  if (header.note) console.log(`  note      ${header.note}`);
  return 0;
}

async function cmdDemo(values) {
  const dir = await mkdtemp(join(tmpdir(), "armory-demo-"));
  const out = join(dir, "base.armory");
  try {
    await cmdSnap({ out, distro: "none", setup: 'mkdir -p /work && echo ready > /work/marker', cpus: "1", note: "armory demo" });
    const code = await cmdFire({ count: values.count, json: false }, [
      out,
      "uname -r; cat /work/marker; echo machine=$ARMORY_MACHINE; echo 6*7=$((6*7))",
    ]);
    return code;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      out: { type: "string", short: "o", default: "base.armory" },
      distro: { type: "string", default: "none" },
      setup: { type: "string" },
      cpus: { type: "string", default: "1" },
      note: { type: "string" },
      count: { type: "string", short: "n", default: "4" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
      version: { type: "boolean", default: false },
    },
  });

  if (values.help || positionals.length === 0) {
    console.log(HELP);
    return 0;
  }
  if (values.version) {
    console.log("armory 0.1.0");
    return 0;
  }

  const [command, ...rest] = positionals;
  switch (command) {
    case "snap":
      await cmdSnap(values);
      return 0;
    case "fire":
      return await cmdFire(values, rest);
    case "show":
      return await cmdShow(values, rest);
    case "demo":
      return await cmdDemo(values);
    default:
      throw new Error(`unknown command ${command}; armory --help`);
  }
}

try {
  const code = await main();
  process.exitCode = code;
  // unkernel's wasm keeps some host handles alive after the last machine stops;
  // a batch tool should not make the shell wait for them.
  setTimeout(() => process.exit(code), 2000).unref();
} catch (error) {
  console.error(`armory: ${error?.message ?? error}`);
  process.exit(1);
}
