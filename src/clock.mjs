// The host's clock knob: when it is on, the guest's monotonic clock reads the
// value written here instead of the wasi clock, so a replay can drive the
// guest's time from the recording's trace. The realtime clock keeps its boot
// offset (it is read once at boot; the offset is in the snapshot).
//
// Kernel side: arch/wasm/kernel/wasi.c reads kw_clock when kw_clock.mode is
// set (kernel/kwtrace.h); the struct is the exported global `kw_clock`.
export const CLOCK_VERSION = 2;
export const CLOCK_TAPE = 16384;

const HDR = { version: 0, mode: 4, index: 8, count: 12, monoNs: 16, tape: 24 };
const TS = 16;

function kernelOf(vm) {
	const kernel = vm?.kernel ?? vm;
	if (!(kernel?.memory instanceof WebAssembly.Memory)) throw new Error("clock: no kernel memory");
	if (!(kernel?.exports?.kw_clock instanceof WebAssembly.Global)) {
		throw new Error("clock: this kernel has no kw_clock (build the traced kernel with the clock knob)");
	}
	return kernel;
}

function check(kernel, address) {
	const view = new DataView(kernel.memory.buffer);
	const version = view.getUint32(address + HDR.version, true);
	if (version !== CLOCK_VERSION) throw new Error(`clock: kernel ABI ${version}, want ${CLOCK_VERSION}`);
}

/**
 * Drive the guest's monotonic clock. `set(ns)` makes every monotonic read
 * return `ns`; `host()` gives the wasi clock back. The value is 64-bit and
 * passed as a BigInt or a number of nanoseconds.
 */
export function attachClock(vm) {
	const kernel = kernelOf(vm);
	const address = Number(kernel.exports.kw_clock.value);
	check(kernel, address);

	const write = (ns, mode) => {
		const view = new DataView(kernel.memory.buffer);
		view.setUint32(address + HDR.mode, 0, true);
		view.setBigUint64(address + HDR.monoNs, BigInt(ns), true);
		view.setUint32(address + HDR.mode, mode, true);
	};

	return {
		/** The guest's monotonic clock now returns `ns` (monotonic nanoseconds). */
		set(ns) {
			write(ns, 1);
		},
		/** The guest's clock is the host's again. */
		host() {
			write(0, 0);
		},
		read() {
			const view = new DataView(kernel.memory.buffer);
			return {
				mode: view.getUint32(address + HDR.mode, true),
				monoNs: view.getBigUint64(address + HDR.monoNs, true),
			};
		},
	};
}

/**
 * Serve the recorded clock: clock_gettime/gettimeofday calls take their
 * timespecs from `timespecs` in order and are not run, so a replayed command
 * sees the time it saw when it was recorded. The tape is finite (CLOCK_TAPE);
 * when it is spent the kernel lets the call run on the host clock.
 */
export function serveClock(vm, timespecs) {
	const kernel = kernelOf(vm);
	const address = Number(kernel.exports.kw_clock.value);
	check(kernel, address);
	if (timespecs.length > CLOCK_TAPE) throw new Error(`clock: ${timespecs.length} timespecs, the tape holds ${CLOCK_TAPE}`);
	const view = new DataView(kernel.memory.buffer);
	view.setUint32(address + HDR.mode, 0, true);
	view.setUint32(address + HDR.index, 0, true);
	view.setUint32(address + HDR.count, timespecs.length, true);
	timespecs.forEach((ts, index) => {
		const at = address + HDR.tape + index * TS;
		view.setBigInt64(at, BigInt(ts.sec), true);
		view.setBigInt64(at + 8, BigInt(ts.nsec), true);
	});
	view.setUint32(address + HDR.mode, 2, true);
	return { count: timespecs.length };
}
