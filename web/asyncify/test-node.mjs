// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 the armory authors
//
// Node smoke test for the browser Asyncify host.
//
//   node web/asyncify/test-node.mjs
//
// It compiles the Asyncify kernel once and then, in the same process:
//
//   1. boots it from scratch to the base shell and runs `echo host-test; uname -r`;
//   2. restores `native/artifacts/native-shell.armory` and runs `echo native-restore; uname -r`;
//   3. restores the Node/JSPI checkpoint `/tmp/chaos-loop/snapshots/000.armory`
//      (chunked storage, read from the armory chunk store) when it is present.
//
// Exit 0 means every expected line appeared. The test never needs a browser,
// JSPI or a server: it passes the file bytes straight to the host.

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

import { AsyncifyHost, compileKernel } from "./host.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../..");
const kernelPath = join(root, "native/artifacts/kwtrace-asyncify.wasm");
const nativeArtifactPath = join(root, "native/artifacts/native-shell.armory");
const nodeArtifactPath = "/tmp/chaos-loop/snapshots/000.armory";
const storeDir = process.env.ARMORY_STORE || join(process.env.XDG_CACHE_HOME || join(homedir(), ".cache"), "armory");

/** The armory chunk store keeps each 256 KiB chunk gzipped; the host wants raw. */
async function readChunk(sha256) {
	return new Uint8Array(gunzipSync(readFileSync(join(storeDir, "chunks", sha256))));
}

function collect(host) {
	const stdout = [];
	const stderr = [];
	host.onStdout = (bytes) => stdout.push(bytes);
	host.onStderr = (bytes) => stderr.push(bytes);
	return { stdout, stderr };
}

function text(parts) {
	return Buffer.concat(parts.map((part) => Buffer.from(part))).toString("utf8");
}

function line(message) {
	process.stdout.write(`${message}\n`);
}

/** True when `needle` is a whole line of `output` (not just an echo of the command). */
function hasLine(output, needle) {
	return output.split("\n").some((line) => line.trim() === needle);
}

/**
 * Run the guest in bounded chunks until `done(output)` is true.
 * A chunk stops on a switch or wall-time budget: the synchronous host cannot
 * park on the console, so the idle shell would otherwise spin through millions
 * of poll_oneoff calls. The guest is fully unwound between chunks, so pausing
 * is safe and the next chunk resumes the pending switch.
 */
async function drive(host, sink, done, { chunkSwitches = 150, chunkWallMs = 1200, maxChunks = 24 } = {}) {
	for (let chunk = 0; chunk < maxChunks; chunk++) {
		await host.run({ maxSwitches: chunkSwitches, maxWallMs: chunkWallMs });
		const output = text(sink.stdout);
		if (done(output)) return output;
		if (host.phase === "exited" || host.phase === "returned") break;
	}
	return text(sink.stdout);
}

/**
 * The Node checkpoint is chunked: it is only restorable while every chunk it
 * names is still in the chunk store. Report why it can be skipped, rather than
 * failing a test for a snapshot whose store was pruned.
 */
function nodeCheckpointStatus() {
	if (!existsSync(nodeArtifactPath)) return { ok: false, reason: `${nodeArtifactPath} is absent` };
	try {
		const file = readFileSync(nodeArtifactPath);
		const magic = file.subarray(0, 8).toString("utf8");
		if (magic !== "ARMORY2\n") return { ok: false, reason: "not an armory/2 artifact" };
		const newline = file.indexOf(0x0a, 8);
		const header = JSON.parse(file.subarray(8, newline).toString("utf8"));
		if (header.snapshot?.storage === "inline") return { ok: true };
		const chunks = header.snapshot?.chunks ?? [];
		const missing = chunks.filter((chunk) => !chunk || !existsSync(join(storeDir, "chunks", chunk.sha256)));
		if (missing.length) {
			return { ok: false, reason: `${missing.length} of ${chunks.length} chunks are missing from ${storeDir}` };
		}
		return { ok: true };
	} catch (error) {
		return { ok: false, reason: `unreadable header (${error.message})` };
	}
}

function check(label, output, expected) {
	const missing = expected.filter((needle) => !hasLine(output, needle));
	if (missing.length) {
		throw new Error(`${label}: output is missing the lines ${JSON.stringify(missing)}\n--- output ---\n${output}\n--------------`);
	}
}

async function main() {
	// The Asyncify kernel and the native checkpoint are built locally
	// (`native/artifacts/` is gitignored). CI checks out the sources without
	// them, so the gate skips instead of failing; a local tree with the
	// artifacts runs every step.
	if (!existsSync(kernelPath) || !existsSync(nativeArtifactPath)) {
		process.stdout.write(
			`test: SKIP (native/artifacts is built, not committed; ${existsSync(kernelPath) ? "checkpoint" : "kernel"} missing)\n`,
		);
		return;
	}
	const started = Date.now();
	line(`test: kernel ${kernelPath} (${(readFileSync(kernelPath).length / (1024 * 1024)).toFixed(1)} MiB)`);
	const kernel = await compileKernel(new Uint8Array(readFileSync(kernelPath)));
	line(
		`test: compiled Asyncify kernel in ${kernel.compileMs.toFixed(0)} ms ` +
			`(${kernel.imports.length} imports, initrd ${kernel.initrd.length} bytes, cmdline ${JSON.stringify(kernel.cmdline)})`,
	);

	// 1. Boot to the base shell, from scratch, and run a console command.
	{
		const host = new AsyncifyHost(kernel);
		const sink = collect(host);
		host.onLog = (message) => process.stderr.write(`host: ${message}\n`);
		await host.boot({ command: "echo host-test; uname -r", run: false });
		const output = await drive(host, sink, (out) => hasLine(out, "host-test") && hasLine(out, "7.3.4+"));
		const report = host.report();
		check("boot", output, ["host-test", "7.3.4+"]);
		line(
			`boot: ${report.switches} switches, ${report.tasks} tasks, arena ${report.arena ? `0x${report.arena.base.toString(16)}/${report.arena.slots} slices` : "?"}, ` +
				`${report.memoryMiB} MiB, phase ${report.phase}, exit ${report.exit ?? "none"}`,
		);
		line(`boot stdout (${report.stdoutBytes} bytes):`);
		line(indent(tail(output, 1600)));
		host.close();
	}

	// 2. Restore the native Asyncify stop snapshot.
	if (!existsSync(nativeArtifactPath)) {
		throw new Error(`missing ${nativeArtifactPath}`);
	}
	{
		const host = new AsyncifyHost(kernel);
		const sink = collect(host);
		host.onLog = (message) => process.stderr.write(`host: ${message}\n`);
		await host.restore(new Uint8Array(readFileSync(nativeArtifactPath)), {
			command: "echo native-restore; uname -r",
			run: false,
		});
		const output = await drive(host, sink, (out) => hasLine(out, "native-restore") && hasLine(out, "7.3.4+"));
		const report = host.report();
		check("native restore", output, ["native-restore", "7.3.4+"]);
		line(
			`restore native: ${report.switches} switches, ${report.tasks} tasks, ` +
				`${report.memoryMiB} MiB, snapshot ${(report.snapshot?.memoryBytes ?? 0) / (1024 * 1024)} MiB, ` +
				`phase ${report.phase}, exit ${report.exit ?? "none"}`,
		);
		line(`restore native stdout (${report.stdoutBytes} bytes):`);
		line(indent(tail(output, 1200)));
		host.close();
	}

	// 3. Restore the Node/JSPI checkpoint if it (and its chunk store) is here.
	const nodeStatus = nodeCheckpointStatus();
	if (nodeStatus.ok) {
		const host = new AsyncifyHost(kernel);
		const sink = collect(host);
		host.onLog = (message) => process.stderr.write(`host: ${message}\n`);
		await host.restore(new Uint8Array(readFileSync(nodeArtifactPath)), {
			command: "echo node-artifact-restored; uname -r",
			run: false,
			readChunk,
		});
		const output = await drive(host, sink, (out) => hasLine(out, "node-artifact-restored") && hasLine(out, "7.3.4+"));
		const report = host.report();
		check("node restore", output, ["node-artifact-restored", "7.3.4+"]);
		line(
			`restore node: ${report.switches} switches, ${report.tasks} tasks, ` +
				`${report.memoryMiB} MiB, snapshot ${(report.snapshot?.memoryBytes ?? 0) / (1024 * 1024)} MiB, ` +
				`phase ${report.phase}, exit ${report.exit ?? "none"}`,
		);
		line(`restore node stdout (${report.stdoutBytes} bytes):`);
		line(indent(tail(output, 1200)));
		host.close();
	} else {
		line(`restore node: skipped, ${nodeStatus.reason}`);
	}

	line(`test: PASS in ${((Date.now() - started) / 1000).toFixed(1)} s`);
}

function tail(textValue, limit) {
	return textValue.length <= limit ? textValue : `…${textValue.slice(-limit)}`;
}

function indent(textValue) {
	return textValue
		.split("\n")
		.map((row) => `  | ${row}`)
		.join("\n");
}

main().catch((error) => {
	process.stderr.write(`test: FAIL\n${error?.stack ?? error}\n`);
	process.exit(1);
});
