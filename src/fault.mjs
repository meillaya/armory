// The host's fault gate: write deterministic fault rules into the guest's
// struct kw_fault (arch/wasm/include/asm/kwtrace.h), and read back how many
// calls each rule saw.
//
// The gate is the kernel half of `armory chaos`. It is separate from the
// policy gate (struct kw_trap) so a policy, a redirect or a breakpoint keeps
// working exactly as before. A rule can fail a call before it runs, shrink one
// of its arguments (a true short read/write: the kernel copies less, it does
// not report a shorter count for work it did), or change the result after the
// call. `park` asks for a park cycle and `kill` sends SIGKILL, which is how a
// torn write becomes a crash before fsync.
import { SYSCALLS } from "./syscalls.mjs";

export const FAULT_VERSION = 2;
export const FAULT_RULES = 16;
export const FAULT_PATH = 128;
export const FAULT_COMM = 16;
export const FAULT_PENDING = 8;

/* The struct offsets the kernel built with kwtrace.h. The header is checked
 * against the exported rule_size/rules_off, and the rule layout is fixed by
 * the ABI version. */
const HDR = {
	version: 0,
	on: 4,
	nrRules: 8,
	flags: 12,
	ruleSize: 16,
	rulesOff: 20,
	pendingOff: 24,
	pendingCount: 28,
	dropped: 32,
};
const RULE = {
	nr: 0,
	skip: 4,
	count: 8,
	when: 12,
	action: 16,
	value: 20,
	argIndex: 24,
	shrink: 28,
	match: 32,
	flags: 36,
	class: 40,
	seen: 44,
	matched: 48,
	overflow: 52,
	argValue: 56,
	comm: 64,
	path: 80,
};
const RULE_SIZE = RULE.path + FAULT_PATH;

export const WHEN = { enter: 0, exit: 1 };
export const ACTION = { none: 0, err: 1, setArg: 2, ret: 3, zero: 4, eintr: 5, shortRet: 6 };
export const MATCH = { exact: 0, prefix: 1, glob: 2 };
export const FLAGS = { park: 1, kill: 2 };
export const CLASS = {
	open: 1 << 0,
	read: 1 << 1,
	write: 1 << 2,
	sync: 1 << 3,
	meta: 1 << 4,
	dir: 1 << 5,
	net: 1 << 6,
	mmap: 1 << 7,
	io: (1 << 8) - 1,
};

export const ERRNO = {
	EPERM: 1,
	ENOENT: 2,
	ESRCH: 3,
	EINTR: 4,
	EIO: 5,
	ENXIO: 6,
	E2BIG: 7,
	ENOEXEC: 8,
	EBADF: 9,
	ECHILD: 10,
	EAGAIN: 11,
	ENOMEM: 12,
	EACCES: 13,
	EFAULT: 14,
	EBUSY: 16,
	EEXIST: 17,
	EXDEV: 18,
	ENODEV: 19,
	ENOTDIR: 20,
	EISDIR: 21,
	EINVAL: 22,
	ENFILE: 23,
	EMFILE: 24,
	ENOTTY: 25,
	EFBIG: 27,
	ENOSPC: 28,
	ESPIPE: 29,
	EROFS: 30,
	EMLINK: 31,
	EPIPE: 32,
	EDOM: 33,
	ERANGE: 34,
	ENAMETOOLONG: 36,
	ENOSYS: 38,
	ENOTEMPTY: 39,
	ELOOP: 40,
	ENOMSG: 42,
	EIDRM: 43,
	ECONNRESET: 104,
	ETIMEDOUT: 110,
	ECONNREFUSED: 111,
	EALREADY: 114,
	EINPROGRESS: 115,
	ESTALE: 116,
};

export const errnoName = (value) =>
	Object.entries(ERRNO).find(([, number]) => number === Math.abs(Number(value)))?.[0] ??
	String(value);

const NUMBER = new Map(Object.entries(SYSCALLS).map(([number, name]) => [name, Number(number)]));
const encoder = new TextEncoder();

function parseErrno(value) {
	if (typeof value === "number") return Math.abs(value);
	const text = String(value).trim().toUpperCase();
	if (/^\d+$/.test(text)) return Number(text);
	if (text in ERRNO) return ERRNO[text];
	throw new Error(`unknown errno ${value} (try ${Object.keys(ERRNO).join(", ")} or a number)`);
}

function parseCall(text) {
	const call = String(text ?? "").trim();
	if (!call) throw new Error("a fault rule needs a syscall");
	if (call === "*") return -1;
	if (/^-?\d+$/.test(call)) return Number(call);
	if (NUMBER.has(call)) return NUMBER.get(call);
	throw new Error(`unknown syscall ${call} (see src/syscalls.mjs)`);
}

function parsePath(text) {
	if (!text) return { path: "", match: MATCH.exact };
	let value = text;
	let match = MATCH.exact;
	if (value.startsWith("prefix:")) {
		match = MATCH.prefix;
		value = value.slice("prefix:".length);
	} else if (/[*?]/.test(value)) {
		match = MATCH.glob;
	}
	if (encoder.encode(value).length > FAULT_PATH - 1) throw new Error(`the path in ${text} is longer than ${FAULT_PATH - 1} bytes`);
	if (match !== MATCH.exact && !value.startsWith("/")) throw new Error(`a ${match === MATCH.prefix ? "prefix" : "glob"} path must be absolute: ${text}`);
	return { path: value, match };
}

const errnoFlags = (text) => {
	let flags = 0;
	let value = text;
	if (value.endsWith("+crash")) {
		flags |= FLAGS.park | FLAGS.kill;
		value = value.slice(0, -"+crash".length);
	}
	return { value, flags };
};

/**
 * A rule: `SYSCALL[:PATH][=ERRNO]` (an enter error), or
 * `SYSCALL@before=short:N[+crash]`, `SYSCALL@after=EIO|eintr|zero|ret:N|short:N[+crash]`.
 * `PATH` is exact, `prefix:/dir/` or a glob with * and ?.
 *
 * The planner normally builds rule objects directly; this parser is for the
 * CLI, the finding text and tests.
 */
export function parseFault(text, { comm = "", skip = 0, count = 1, flags: extraFlags = 0 } = {}) {
	if (typeof text !== "string" || !text.trim()) throw new Error("a fault rule needs a syscall: write@before=short:2048+crash, openat:/work/*=EACCES");
	let body = text.trim();
	let when = WHEN.enter;
	const at = body.indexOf("@");
	if (at >= 0) {
		const atPart = body.slice(at + 1);
		const eq = atPart.indexOf("=");
		const whenText = (eq < 0 ? atPart : atPart.slice(0, eq)).trim().toLowerCase();
		if (whenText !== "before" && whenText !== "after") throw new Error(`a fault rule's @ says before or after, not ${whenText || "(nothing)"}: ${text}`);
		when = whenText === "after" ? WHEN.exit : WHEN.enter;
		body = body.slice(0, at) + (eq < 0 ? "" : atPart.slice(eq));
	}
	const eq = body.lastIndexOf("=");
	const head = eq < 0 ? body : body.slice(0, eq);
	const rhs = eq < 0 ? "" : body.slice(eq + 1).trim();
	const colon = head.indexOf(":");
	const nr = parseCall(colon < 0 ? head : head.slice(0, colon));
	const { path, match } = parsePath(colon < 0 ? "" : head.slice(colon + 1));
	const base = { nr, path, match, comm, skip, count, class: 0, seen: 0, matched: 0, flags: extraFlags };

	if (at < 0) {
		return {
			...base,
			when: WHEN.enter,
			action: ACTION.err,
			value: rhs ? parseErrno(rhs) : ERRNO.EACCES,
			argIndex: -1,
			argValue: 0n,
			shrink: 0,
		};
	}
	const { value: actionText, flags } = errnoFlags(rhs);
	if (!actionText) throw new Error(`a fault rule with @ needs an action after =: ${text}`);
	const lower = actionText.toLowerCase();
	if (when === WHEN.exit) {
		if (lower === "eintr") return { ...base, flags: base.flags | flags, when, action: ACTION.eintr, value: 0, argIndex: -1, argValue: 0n, shrink: 0 };
		if (lower === "zero") return { ...base, flags: base.flags | flags, when, action: ACTION.zero, value: 0, argIndex: -1, argValue: 0n, shrink: 0 };
		if (lower.startsWith("short:")) {
			const shrink = Number(actionText.slice("short:".length));
			if (!Number.isSafeInteger(shrink) || shrink < 1) throw new Error(`the short amount in ${text} must be a positive integer`);
			return { ...base, flags: base.flags | flags, when, action: ACTION.shortRet, value: 0, argIndex: -1, argValue: 0n, shrink };
		}
		if (lower.startsWith("ret:")) {
			const value = Number(actionText.slice("ret:".length));
			if (!Number.isSafeInteger(value)) throw new Error(`the return value in ${text} must be an integer`);
			return { ...base, flags: base.flags | flags, when, action: ACTION.ret, value, argIndex: -1, argValue: 0n, shrink: 0 };
		}
		return { ...base, flags: base.flags | flags, when, action: ACTION.ret, value: -parseErrno(actionText), argIndex: -1, argValue: 0n, shrink: 0 };
	}
	// before: only an error or a shrunk argument
	if (lower.startsWith("short:")) {
		const arg = Number(actionText.slice("short:".length));
		if (!Number.isSafeInteger(arg) || arg < 0) throw new Error(`the short amount in ${text} must be a non-negative integer`);
		return { ...base, flags: base.flags | flags, when, action: ACTION.setArg, value: 0, argIndex: 2, argValue: BigInt(arg), shrink: 0 };
	}
	if (lower.startsWith("arg:")) {
		const m = /^arg:(\d+)=(\d+)$/.exec(actionText);
		if (!m) throw new Error(`the argument fault in ${text} is arg:INDEX=VALUE`);
		const argIndex = Number(m[1]);
		if (argIndex < 0 || argIndex > 5) throw new Error(`the argument index in ${text} must be 0..5`);
		return { ...base, flags: base.flags | flags, when, action: ACTION.setArg, value: 0, argIndex, argValue: BigInt(m[2]), shrink: 0 };
	}
	return { ...base, flags: base.flags | flags, when, action: ACTION.err, value: parseErrno(actionText), argIndex: -1, argValue: 0n, shrink: 0 };
}

/** The inverse of parseFault, for reports and finding notes. */
export function formatFault(rule) {
	const call = rule.nr === -1 ? "*" : SYSCALLS[rule.nr] ?? String(rule.nr);
	const path = rule.path ? `:${rule.match === MATCH.prefix ? "prefix:" : ""}${rule.path}` : "";
	const crash = rule.flags & (FLAGS.park | FLAGS.kill) ? "+crash" : "";
	if (rule.when === WHEN.enter && rule.action === ACTION.err) return `${call}${path}=${errnoName(rule.value)}`;
	if (rule.when === WHEN.enter && rule.action === ACTION.setArg) {
		return `${call}${path}@before=${rule.argIndex === 2 ? `short:${rule.argValue}` : `arg:${rule.argIndex}=${rule.argValue}`}${crash}`;
	}
	if (rule.when === WHEN.exit) {
		let action;
		if (rule.action === ACTION.eintr) action = "eintr";
		else if (rule.action === ACTION.zero) action = "zero";
		else if (rule.action === ACTION.shortRet) action = `short:${rule.shrink}`;
		else if (rule.action === ACTION.ret) action = rule.value < 0 ? errnoName(rule.value) : `ret:${rule.value}`;
		else action = String(rule.action);
		return `${call}${path}@after=${action}${crash}`;
	}
	return `${call}${path}`;
}

/** The same matcher the kernel uses (kwtrace.c kw_fault_glob). */
export function matchPath(pattern, path, match = MATCH.exact) {
	if (!pattern) return true;
	if (!path) return false;
	if (match === MATCH.prefix) return path.startsWith(pattern);
	if (match === MATCH.glob) {
		let p = 0;
		let s = 0;
		let star = -1;
		let mark = 0;
		while (s < path.length) {
			if (p < pattern.length && (pattern[p] === "?" || pattern[p] === path[s])) {
				p++;
				s++;
			} else if (p < pattern.length && pattern[p] === "*") {
				star = p++;
				mark = s;
			} else if (star >= 0) {
				p = star + 1;
				s = ++mark;
			} else {
				return false;
			}
		}
		while (p < pattern.length && pattern[p] === "*") p++;
		return p === pattern.length;
	}
	return path === pattern;
}

function kernelOf(vm) {
	const kernel = vm?.kernel ?? vm;
	if (!(kernel?.memory instanceof WebAssembly.Memory)) throw new Error("fault: no kernel memory");
	if (!(kernel?.exports?.kw_fault instanceof WebAssembly.Global)) {
		throw new Error("fault: this kernel has no kw_fault (build the traced kernel with the fault gate; kernel/README.md)");
	}
	return kernel;
}

function viewOf(memory) {
	if (memory instanceof WebAssembly.Memory) return new DataView(memory.buffer);
	if (ArrayBuffer.isView(memory)) return new DataView(memory.buffer, memory.byteOffset, memory.byteLength);
	throw new Error("fault: no guest memory");
}

function bytesOf(memory, at, length) {
	if (memory instanceof WebAssembly.Memory) return new Uint8Array(memory.buffer, at, length);
	return new Uint8Array(memory.buffer, memory.byteOffset + at, length);
}

/**
 * Write rules into a kernel's struct kw_fault. `memory` is either a booted
 * kernel's WebAssembly.Memory or a snapshot's Uint8Array; `address` is the
 * value of the kernel's exported kw_fault global. The same writer serves a
 * live gate and a snapshot that is patched before it is restored, so a resumed
 * mid-run checkpoint starts with its fault already installed.
 */
export function writeFault(memory, address, rules, { on = true } = {}) {
	const list = rules.map((rule) => (typeof rule === "string" ? parseFault(rule) : rule));
	if (list.length > FAULT_RULES) throw new Error(`fault: ${list.length} rules, the kernel takes ${FAULT_RULES}`);
	const view = viewOf(memory);
	const version = view.getUint32(address + HDR.version, true);
	if (version !== FAULT_VERSION) throw new Error(`fault: kernel ABI ${version}, want ${FAULT_VERSION}`);
	const ruleSize = view.getUint32(address + HDR.ruleSize, true);
	const rulesOff = view.getUint32(address + HDR.rulesOff, true);
	if (ruleSize < RULE_SIZE) throw new Error(`fault: kernel rule ${ruleSize} bytes, want at least ${RULE_SIZE}`);
	if (rulesOff < HDR.dropped + 4) throw new Error(`fault: kernel rules offset ${rulesOff} is inside the header`);

	// Write with the gate off, then turn it on, so a running guest never sees a
	// half-written rule.
	view.setUint32(address + HDR.on, 0, true);
	view.setUint32(address + HDR.nrRules, list.length, true);
	list.forEach((rule, index) => {
		const at = address + rulesOff + index * ruleSize;
		view.setInt32(at + RULE.nr, rule.nr, true);
		view.setUint32(at + RULE.skip, rule.skip ?? 0, true);
		view.setUint32(at + RULE.count, rule.count ?? 0, true);
		view.setUint32(at + RULE.when, rule.when ?? WHEN.enter, true);
		view.setUint32(at + RULE.action, rule.action ?? ACTION.err, true);
		view.setInt32(at + RULE.value, rule.value ?? 0, true);
		view.setInt32(at + RULE.argIndex, rule.argIndex ?? -1, true);
		view.setUint32(at + RULE.shrink, rule.shrink ?? 0, true);
		view.setUint32(at + RULE.match, rule.match ?? MATCH.exact, true);
		view.setUint32(at + RULE.flags, rule.flags ?? 0, true);
		view.setUint32(at + RULE.class, rule.class ?? 0, true);
		view.setUint32(at + RULE.seen, 0, true);
		view.setUint32(at + RULE.matched, 0, true);
		view.setUint32(at + RULE.overflow, 0, true);
		view.setBigUint64(at + RULE.argValue, BigInt(rule.argValue ?? 0), true);
		const comm = encoder.encode(rule.comm ?? "");
		if (comm.length > FAULT_COMM - 1) throw new Error(`fault: the comm of rule ${index} is longer than ${FAULT_COMM - 1} bytes`);
		bytesOf(memory, at + RULE.comm, FAULT_COMM).fill(0);
		bytesOf(memory, at + RULE.comm, comm.length).set(comm);
		const path = encoder.encode(rule.path ?? "");
		if (path.length > FAULT_PATH - 1) throw new Error(`fault: the path of rule ${index} is longer than ${FAULT_PATH - 1} bytes`);
		bytesOf(memory, at + RULE.path, FAULT_PATH).fill(0);
		bytesOf(memory, at + RULE.path, path.length).set(path);
	});
	view.setUint32(address + HDR.on, on ? 1 : 0, true);
	return { rules: list, address, ruleSize, rulesOff };
}

/**
 * Write rules into a booted kernel. Returns a reader and an `off()` that turns
 * the gate off (the worker calls it before the checker and before a finding
 * snapshot, so the artifact does not re-inject the fault).
 */
export function attachFault(vm, rules, { on = true } = {}) {
	const kernel = kernelOf(vm);
	const memory = kernel.memory;
	const address = Number(kernel.exports.kw_fault.value);
	const written = writeFault(memory, address, rules, { on });
	const { rules: list, ruleSize, rulesOff } = written;
	return {
		rules: list,
		address,
		read() {
			const current = new DataView(memory.buffer);
			return list.map((rule, index) => {
				const at = address + rulesOff + index * ruleSize;
				return {
					nr: rule.nr,
					path: rule.path ?? "",
					comm: rule.comm ?? "",
					seen: current.getUint32(at + RULE.seen, true),
					matched: current.getUint32(at + RULE.matched, true),
					overflow: current.getUint32(at + RULE.overflow, true),
				};
			});
		},
		setSkip(index, skip) {
			const view = new DataView(memory.buffer);
			view.setUint32(address + rulesOff + index * ruleSize + RULE.skip, skip >>> 0, true);
		},
		off() {
			new DataView(memory.buffer).setUint32(address + HDR.on, 0, true);
		},
	};
}

/**
 * Read a fault gate that was patched into a snapshot and is now live in a
 * restored kernel, without rewriting it. Used by the resume worker: the rule
 * must be live before the first instruction, so it is patched into the
 * snapshot rather than attached after the restore.
 */
export function inspectFault(vm, count = 1, address = null) {
	const kernel = kernelOf(vm);
	const memory = kernel.memory;
	const addr = address ?? Number(kernel.exports.kw_fault.value);
	const view = new DataView(memory.buffer);
	const version = view.getUint32(addr + HDR.version, true);
	if (version !== FAULT_VERSION) throw new Error(`fault: kernel ABI ${version}, want ${FAULT_VERSION}`);
	const ruleSize = view.getUint32(addr + HDR.ruleSize, true);
	const rulesOff = view.getUint32(addr + HDR.rulesOff, true);
	return {
		address: addr,
		read() {
			const current = new DataView(memory.buffer);
			return Array.from({ length: count }, (_, index) => {
				const at = addr + rulesOff + index * ruleSize;
				return {
					seen: current.getUint32(at + RULE.seen, true),
					matched: current.getUint32(at + RULE.matched, true),
					overflow: current.getUint32(at + RULE.overflow, true),
				};
			});
		},
		off() {
			new DataView(memory.buffer).setUint32(addr + HDR.on, 0, true);
		},
	};
}

/**
 * Install a fault rule into a decoded snapshot before it is restored. The
 * snapshot's guest memory is the kernel's linear memory, so the rule is live
 * before the resumed process runs its first instruction.
 */
export function patchFault(snapshot, address, rules, { on = true } = {}) {
	if (!snapshot?.memory) throw new Error("fault: the snapshot has no memory");
	return writeFault(snapshot.memory, address, rules, { on });
}

/** Turn the gate off without writing rules (safe on a kernel that has it). */
export function detachFault(vm) {
	const kernel = kernelOf(vm);
	new DataView(kernel.memory.buffer).setUint32(Number(kernel.exports.kw_fault.value) + HDR.on, 0, true);
}
