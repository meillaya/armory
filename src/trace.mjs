// Read the syscall rings the armory kernel writes (arch/wasm/kwtrace.c).
//
// The kernel keeps `struct kw_trace` at an exported wasm global; the host reads
// it in the guest's memory by offset, owns each ring's `tail`, and the guest
// publishes `head` with release. Nothing is RPC'd: a syscall costs the guest a
// copy into its own ring.

import { SYSCALLS } from "./syscalls.mjs";

export const TRACE_VERSION = 1;

const HDR = {
	version: 0,
	flags: 4,
	onlyNr: 8,
	filterTgid: 12,
	nrRings: 16,
	ringSize: 20,
	recSize: 24,
	ringStride: 28,
	ringsOff: 32,
};

const RING = { head: 0, dropped: 4, tail: 32, rec: 64 };

const REC = {
	ts: 0,
	nr: 8,
	ret: 16,
	args: 24,
	pid: 72,
	tgid: 76,
	cpu: 80,
	kind: 82,
	flags: 83,
	comm: 84,
	name: 100,
};

const FLAG_ON = 1;
const FLAG_EXITS = 2;
const KIND = { 1: "enter", 2: "exit" };
const FLAG_FAULT = 8;
const FLAG_TIMESPEC = 4;

const decoder = new TextDecoder();
const cstr = (dv, at, max) => {
	const bytes = new Uint8Array(dv.buffer, at, max);
	const end = bytes.indexOf(0);
	return decoder.decode(end < 0 ? bytes : bytes.subarray(0, end));
};

export const syscallName = (nr) => SYSCALLS[nr] ?? `syscall${nr}`;

/**
 * Attach to a booted kernel (a KernelInstance or its inner Kernel) and start
 * reading its syscall rings. Returns a reader; call drain() as the guest runs.
 */
export function attachTrace(vm, { onlyNr = -1, filterTgid = 0, exits = true, keepTail = false } = {}) {
	const kernel = vm?.kernel ?? vm;
	const memory = kernel?.memory;
	const exports = kernel?.exports;
	if (!(memory instanceof WebAssembly.Memory)) throw new Error("trace: no kernel memory");
	const g = exports?.kw_trace;
	if (!(g instanceof WebAssembly.Global)) {
		throw new Error("trace: this kernel has no kw_trace (build the traced kernel)");
	}
	return new TraceReader(memory, Number(g.value), { onlyNr, filterTgid, exits, keepTail });
}

export class TraceReader {
	constructor(memory, addr, { onlyNr, filterTgid, exits, keepTail = false }) {
		this.memory = memory;
		this.addr = addr;
		this.ringSize = 0;
		this.recSize = 0;
		this.ringStride = 0;
		this.ringsOff = 0;
		this.nrRings = 0;
		this.dropped = 0;
		this.view = new DataView(memory.buffer);
		const version = this.view.getUint32(addr + HDR.version, true);
		if (version !== TRACE_VERSION) throw new Error(`trace: kernel ABI ${version}, want ${TRACE_VERSION}`);
		this.nrRings = this.view.getUint32(addr + HDR.nrRings, true);
		this.ringSize = this.view.getUint32(addr + HDR.ringSize, true);
		this.recSize = this.view.getUint32(addr + HDR.recSize, true);
		this.ringStride = this.view.getUint32(addr + HDR.ringStride, true);
		this.ringsOff = this.view.getUint32(addr + HDR.ringsOff, true);
		if (this.recSize < 232) throw new Error(`trace: record ${this.recSize} bytes, want 232`);
		// Start from what the rings hold now: the boot's own syscalls are not
		// ours. A resumed snapshot instead keeps its recorded tail, which is
		// the point's count, so the records the restored machine writes right
		// after the restore are not dropped.
		if (!keepTail) {
			for (let cpu = 0; cpu < this.nrRings; cpu++) {
				const ring = this.#ring(cpu);
				this.view.setUint32(ring + RING.tail, this.view.getUint32(ring + RING.head, true), true);
			}
		}
		this.view.setInt32(addr + HDR.onlyNr, onlyNr, true);
		this.view.setUint32(addr + HDR.filterTgid, filterTgid, true);
		this.view.setUint32(addr + HDR.flags, FLAG_ON | (exits ? FLAG_EXITS : 0), true);
	}

	#ring(cpu) {
		// rings_off is relative to the struct, which lives at this.addr.
		return this.addr + this.ringsOff + cpu * this.ringStride;
	}

	/** Turn recording off. */
	close() {
		new DataView(this.memory.buffer).setUint32(this.addr + HDR.flags, 0, true);
	}

	/** Read every record published since the last drain, oldest first per CPU. */
	drain() {
		// The memory may have been replaced by a restore; re-read its buffer.
		const dv = (this.view = new DataView(this.memory.buffer));
		const events = [];
		for (let cpu = 0; cpu < this.nrRings; cpu++) {
			const ring = this.#ring(cpu);
			const head = dv.getUint32(ring + RING.head, true);
			let tail = dv.getUint32(ring + RING.tail, true);
			const dropped = dv.getUint32(ring + RING.dropped, true);
			if (dropped > this.dropped) this.dropped += dropped - this.dropped;
			// Unsigned difference handles the u32 wrap the kernel relies on.
			while (tail !== head) {
				const at = ring + RING.rec + (tail % this.ringSize) * this.recSize;
				events.push(this.#record(dv, at, cpu));
				tail = (tail + 1) >>> 0;
			}
			dv.setUint32(ring + RING.tail, head, true);
		}
		return events;
	}

	#record(dv, at, cpu) {
		const flags = dv.getUint8(at + REC.flags);
		const timespec =
			flags & FLAG_TIMESPEC
				? { sec: Number(dv.getBigInt64(at + REC.name, true)), nsec: Number(dv.getBigInt64(at + REC.name + 8, true)) }
				: null;
		return {
			cpu,
			kind: KIND[dv.getUint8(at + REC.kind)] ?? "?",
			flags,
			faulted: (flags & FLAG_FAULT) !== 0,
			pid: dv.getUint32(at + REC.pid, true),
			tgid: dv.getUint32(at + REC.tgid, true),
			comm: cstr(dv, at + REC.comm, 16),
			nr: Number(dv.getBigInt64(at + REC.nr, true)),
			ret: Number(dv.getBigInt64(at + REC.ret, true)),
			name: timespec ? "" : cstr(dv, at + REC.name, 128),
			timespec,
			args: Array.from({ length: 6 }, (_, i) => Number(dv.getBigInt64(at + REC.args + i * 8, true))),
			ts: Number(dv.getBigUint64(at + REC.ts, true)),
		};
	}
}
