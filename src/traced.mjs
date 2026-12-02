// Run a command on the traced kernel and collect its syscall rings.
//
// The kernel is a normal unkernel build plus arch/wasm/kwtrace.c: booting it is
// the same, and the only difference is the `kw_trace` export the host reads.
import { resolve } from "node:path";

import { createKernel } from "unkernel";

import { attachTrace, syscallName } from "./trace.mjs";
import { attachTrap } from "./trap.mjs";

export { syscallName };

/**
 * Boot `kernelPath`, run `command` in it, and return its output plus the
 * syscall records the kernel published while it ran. The machine is stopped
 * before this resolves.
 */
export async function traceCommand(kernelPath, command, { memoryMiB = 1024, cpus = 1, onlyNr = -1, filterTgid = 0, fails = [], redirects = [], policy = null } = {}) {
	// kernelPath is a path (or a file: URL): the SDK takes both on Node.
	const vm = await createKernel({ kernel: resolve(kernelPath), memoryMiB, cpus });
	const rules = [...fails, ...redirects, ...(policy ?? [])];
	const trap = rules.length ? attachTrap(vm, rules, { denyUnlisted: !!policy }) : null;
	const reader = attachTrace(vm, { onlyNr, filterTgid });
	const events = [];
	const timer = setInterval(() => events.push(...reader.drain()), 5);
	try {
		const started = performance.now();
		const result = await vm.exec("sh", ["-c", command]);
		events.push(...reader.drain());
		return { result, events, elapsedMs: Math.round(performance.now() - started), dropped: reader.dropped, trap: trap?.read() ?? null };
	} finally {
		clearInterval(timer);
		reader.close();
		await vm.stop();
	}
}
