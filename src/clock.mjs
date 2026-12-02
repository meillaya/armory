// The host's clock knob: when it is on, the guest's monotonic clock reads the
// value written here instead of the wasi clock, so a replay can drive the
// guest's time from the recording's trace. The realtime clock keeps its boot
// offset (it is read once at boot; the offset is in the snapshot).
//
// Kernel side: arch/wasm/kernel/wasi.c reads kw_clock when kw_clock.mode is
// set (kernel/kwtrace.h); the struct is the exported global `kw_clock`.
export const CLOCK_VERSION = 1;

const HDR = { version: 0, mode: 4, monoNs: 8 };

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
