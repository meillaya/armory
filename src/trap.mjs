// The host's syscall gate: write rules into the guest's struct kw_trap, and a
// replayed run can be made to diverge on purpose — an open that answers
// EACCES, an execve that answers ENOENT — without ptrace, seccomp or eBPF.
//
// The kernel checks the rules on the syscall path itself (kwtrace.c), before
// the call runs; a match sets the return value and the call is skipped, which
// the trace shows as a record with KW_TRACE_REC_RAN clear.
import { SYSCALLS } from "./syscalls.mjs";

export const TRAP_VERSION = 4;
export const TRAP_RULES = 16;

const HDR = { version: 0, on: 4, nrRules: 8, flags: 12, rules: 16 };
const FLAG_DENY_UNLISTED = 1;
const FLAG_PARK = 2;
const RULE = { nr: 0, count: 4, err: 8, matched: 12, path: 16, to: 144 };
const RULE_SIZE = RULE.to + 128;

export const ERRNO = {
	EPERM: 1,
	ENOENT: 2,
	EIO: 5,
	ENOEXEC: 8,
	EBADF: 9,
	EACCES: 13,
	EEXIST: 17,
	ENOTDIR: 20,
	EISDIR: 21,
	EINVAL: 22,
	ENOSPC: 28,
	EROFS: 30,
	ENOSYS: 38,
};

export const errnoName = (value) => Object.entries(ERRNO).find(([, number]) => number === value)?.[0] ?? String(value);

const NUMBER = new Map(Object.entries(SYSCALLS).map(([number, name]) => [name, Number(number)]));
const encoder = new TextEncoder();

function parseErrno(value) {
	if (typeof value === "number") return value;
	const text = String(value).trim().toUpperCase();
	if (/^\d+$/.test(text)) return Number(text);
	if (text in ERRNO) return ERRNO[text];
	throw new Error(`unknown errno ${value} (try ${Object.keys(ERRNO).join(", ")} or a number)`);
}

/**
 * A rule: `SYSCALL[:PATH][=ERRNO]` or `SYSCALL:PATH=TO`, where SYSCALL is a
 * name, a number, or `*` for every syscall. `=ERRNO` denies the call (the
 * default when there is no target); `=TO` redirects it to another absolute path.
 * `count` limits how many calls it catches (0: every one).
 */
export function parseRule(text, { err = ERRNO.EACCES, count = 0 } = {}) {
	if (typeof text !== "string" || !text.trim()) throw new Error("a trap rule needs a syscall: openat:/path=EACCES, openat=ENOENT, or *=EIO");
	const eq = text.lastIndexOf("=");
	const body = eq < 0 ? text : text.slice(0, eq);
	const target = eq < 0 ? "" : text.slice(eq + 1).trim();
	const colon = body.indexOf(":");
	const call = (colon < 0 ? body : body.slice(0, colon)).trim();
	const path = colon < 0 ? "" : body.slice(colon + 1);
	if (!call) throw new Error(`a trap rule needs a syscall: ${text}`);
	let nr;
	if (call === "*") nr = -1;
	else if (/^\d+$/.test(call)) nr = Number(call);
	else if (NUMBER.has(call)) nr = NUMBER.get(call);
	else throw new Error(`unknown syscall ${call} (see src/syscalls.mjs)`);
	if (path.length > 127) throw new Error(`the path in ${text} is longer than 127 bytes`);
	let to = "";
	let errno = err;
	if (target) {
		if (/^\d+$/.test(target) || target.toUpperCase() in ERRNO) {
			errno = parseErrno(target);
		} else if (/^[A-Z][A-Z0-9_]*$/.test(target)) {
			throw new Error(`unknown errno ${target} (try ${Object.keys(ERRNO).join(", ")} or a number)`);
		} else {
			if (!target.startsWith("/")) throw new Error(`a redirect target must be an absolute path: ${target}`);
			if (target.length > 127) throw new Error(`the redirect target in ${text} is longer than 127 bytes`);
			to = target;
			errno = 0;
		}
	}
	return { nr, path, err: errno, to, count };
}

/**
 * Write the rules into a booted kernel's struct kw_trap (the kw_trap global the
 * linker exports). Returns a reader for how many calls each rule caught.
 */
export function attachTrap(vm, rules, { denyUnlisted = false, park = false } = {}) {
	const kernel = vm?.kernel ?? vm;
	const memory = kernel?.memory;
	const exported = kernel?.exports?.kw_trap;
	if (!(memory instanceof WebAssembly.Memory)) throw new Error("trap: no kernel memory");
	if (!(exported instanceof WebAssembly.Global)) throw new Error("trap: this kernel has no kw_trap (build the traced kernel with the gate)");
	const list = rules.map((rule) => (typeof rule === "string" ? parseRule(rule) : rule));
	if (list.length > TRAP_RULES) throw new Error(`trap: ${list.length} rules, the kernel takes ${TRAP_RULES}`);
	const address = Number(exported.value);
	const view = new DataView(memory.buffer);
	if (view.getUint32(address + HDR.version, true) !== TRAP_VERSION) {
		throw new Error(`trap: kernel ABI ${view.getUint32(address + HDR.version, true)}, want ${TRAP_VERSION}`);
	}

	// Write with the gate off, then turn it on, so the guest never sees a
	// half-written rule.
	view.setUint32(address + HDR.on, 0, true);
	view.setUint32(address + HDR.nrRules, list.length, true);
	view.setUint32(address + HDR.flags, (denyUnlisted ? FLAG_DENY_UNLISTED : 0) | (park ? FLAG_PARK : 0), true);
	list.forEach((rule, index) => {
		const at = address + HDR.rules + index * RULE_SIZE;
		view.setInt32(at + RULE.nr, rule.nr, true);
		view.setUint32(at + RULE.count, rule.count ?? 0, true);
		view.setInt32(at + RULE.err, rule.err, true);
		view.setUint32(at + RULE.matched, 0, true);
		const bytes = encoder.encode(rule.path ?? "");
		if (bytes.length > 127) throw new Error(`trap: the path of rule ${index} is longer than 127 bytes`);
		new Uint8Array(memory.buffer, at + RULE.path, 128).fill(0);
		new Uint8Array(memory.buffer, at + RULE.path, bytes.length).set(bytes);
		const to = encoder.encode(rule.to ?? "");
		if (to.length > 127) throw new Error(`trap: the redirect of rule ${index} is longer than 127 bytes`);
		new Uint8Array(memory.buffer, at + RULE.to, 128).fill(0);
		new Uint8Array(memory.buffer, at + RULE.to, to.length).set(to);
	});
	view.setUint32(address + HDR.on, 1, true);

	return {
		rules: list,
		read() {
			// The guest may have grown its memory since; read the current buffer.
			const current = new DataView(memory.buffer);
			return list.map((rule, index) => ({
				nr: rule.nr,
				path: rule.path ?? "",
				to: rule.to ?? "",
				err: rule.err,
				matched: current.getUint32(address + HDR.rules + index * RULE_SIZE + RULE.matched, true),
			}));
		},
		off() {
			new DataView(memory.buffer).setUint32(address + HDR.on, 0, true);
		},
	};
}
