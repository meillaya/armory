// Boot a machine and sit in front of it: the unkernel experience, with
// armory's own commands around it. A distro (Alpine by default) or the base
// shell, on the traced kernel, with the guest console on this terminal.
//
// The interactive path uses the same primitives the unkernel CLI does: the
// kernel's console is the terminal (vm.write for input, onOutput for output),
// raw mode, and Ctrl-] to leave. The scripted path writes input after a delay,
// collects the output and stops, for tests and demos.
import { stat } from "node:fs/promises";
import { resolve } from "node:path";

import { createKernel, directBackend, fetchDistro, NetStack, nodeFs } from "unkernel";

const CTRL_BRACKET = 29;
const encoder = new TextEncoder();

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/**
 * Boot a machine and return it with the boot time.
 * `input` makes the run scripted: the text is written once the guest has had
 * `settleMs` to start, the output is collected, and the machine is stopped.
 */
export async function boot({
	distro = "alpine",
	memory = 1024,
	cpus = 1,
	kernel = null,
	mounts = [],
	net = true,
	input = null,
	settleMs = 1200,
	runMs = 1500,
	timeoutMs = 60_000,
	onOutput = null,
} = {}) {
	const image = distro && distro !== "none" ? await fetchDistro(distro) : undefined;
	const served = {};
	for (const spec of mounts) {
		const match = /^(.+?):(\/[^:]*)(?::(ro|rw))?$/.exec(spec);
		if (!match) throw new Error(`--mount HOSTDIR:GUESTPATH[:ro], not ${JSON.stringify(spec)}`);
		const dir = resolve(match[1]);
		const info = await stat(dir).catch(() => null);
		if (!info?.isDirectory()) throw new Error(`--mount: ${dir} is not a directory`);
		served[match[2]] = { fs: nodeFs(dir), readOnly: match[3] === "ro" };
	}
	const netStack = net ? new NetStack({ backend: directBackend(), hostLoopback: true }) : undefined;
	const started = performance.now();
	const chunks = [];
	const vm = await createKernel({
		cpus,
		memoryMiB: memory,
		consoleSize: { cols: 80, rows: 24 },
		...(image ? { distro: image } : {}),
		...(kernel ? { kernel } : {}),
		...(Object.keys(served).length ? { mounts: served } : {}),
		...(netStack ? { net: netStack } : {}),
		onOutput: (bytes) => {
			chunks.push(Buffer.from(bytes));
			if (onOutput) onOutput(bytes);
			else if (input === null) process.stdout.write(bytes);
		},
	});
	const bootMs = performance.now() - started;

	if (input !== null) {
		await sleep(settleMs);
		vm.write(encoder.encode(input));
		const until = performance.now() + runMs;
		while (performance.now() < until) await sleep(100);
		await vm.stop().catch(() => {});
		return { vm, bootMs, output: Buffer.concat(chunks).toString("utf8") };
	}

	// Interactive: raw terminal in, Ctrl-] out.
	const quit = async () => {
		if (process.stdin.isTTY) process.stdin.setRawMode(false);
		process.stdin.pause();
		await vm.stop().catch(() => {});
	};
	const stdin = process.stdin;
	if (stdin.isTTY) stdin.setRawMode(true);
	const onData = (data) => {
		const buffer = new Uint8Array(data);
		if (buffer.includes(CTRL_BRACKET)) {
			process.stderr.write("\n[armory] Ctrl-] pressed, leaving the machine\n");
			stdin.off("data", onData);
			void quit();
			return;
		}
		vm.write(buffer);
	};
	stdin.on("data", onData);
	if (stdin.isTTY) {
		stdin.on("close", () => void quit());
	}
	if (stdout.columns) {
		// The kernel console is 80x24 unless the terminal says otherwise.
		try {
			vm.resize?.(stdout.columns, stdout.rows ?? 24);
			stdout.on("resize", () => vm.resize?.(stdout.columns, stdout.rows ?? 24));
		} catch {}
	}
	const hintTimer = setTimeout(() => {
		process.stderr.write("[armory] Ctrl-] leaves the machine\n");
	}, 5000);
	// Wait until the process is asked to stop (Ctrl-], SIGINT, or the kernel
	// powering off leaves the promise to the timeout).
	await new Promise((done) => {
		const stop = () => {
			clearTimeout(hintTimer);
			stdin.off("data", onData);
			void quit().finally(done);
		};
		process.once("SIGINT", stop);
		process.once("SIGTERM", stop);
		const deadline = setTimeout(stop, timeoutMs);
		deadline.unref?.();
	});
	return { vm, bootMs, output: Buffer.concat(chunks).toString("utf8") };
}
