// A policy: the syscalls a machine may make, derived from what a recorded run
// actually did, and the allow rules the kernel gate enforces (deny_unlisted:
// a call no rule allows is denied). One allow rule per (syscall, path) pair.
import { SYSCALLS } from "./syscalls.mjs";

const NUMBER = new Map(Object.entries(SYSCALLS).map(([number, name]) => [name, Number(number)]));

/**
 * What `events` (a journal trace) used: the syscalls, the paths each named,
 * and the syscalls seen without a path. Enter records only.
 */
export function derivePolicy(events) {
	const syscalls = new Map();
	const paths = new Map();
	const bare = new Set();
	for (const event of events) {
		if (event.kind !== "enter") continue;
		const nr = Number(event.nr);
		syscalls.set(nr, (syscalls.get(nr) ?? 0) + 1);
		if (event.name) paths.set(`${nr}:${event.name}`, { nr, path: event.name, count: (paths.get(`${nr}:${event.name}`)?.count ?? 0) + 1 });
		else bare.add(nr);
	}
	const calls = [...syscalls.values()].reduce((sum, count) => sum + count, 0);
	return {
		calls,
		syscalls: [...syscalls.entries()]
			.map(([nr, count]) => ({ nr, name: SYSCALLS[nr] ?? `syscall${nr}`, count }))
			.sort((a, b) => a.nr - b.nr),
		paths: [...paths.values()].sort((a, b) => a.nr - b.nr || a.path.localeCompare(b.path)),
		bare: [...bare].sort((a, b) => a - b),
	};
}

/** The gate's allow rules for a policy: one per path pair, and a bare rule for
 * each syscall seen without one. */
export function policyRules(policy) {
	const rules = [];
	for (const { nr, path } of policy.paths) rules.push({ nr, path, err: 0, count: 0 });
	for (const nr of policy.bare) rules.push({ nr, path: "", err: 0, count: 0 });
	return rules;
}

export function formatRule(rule) {
	const call = rule.nr === -1 ? "*" : SYSCALLS[rule.nr] ?? String(rule.nr);
	return `${call}${rule.path ? ":" + rule.path : ""}`;
}

/**
 * A policy file: one allow rule per line, `SYSCALL[:PATH]`, `#` comments.
 * A line with `=` (a deny or redirect rule) is refused: a policy is what a
 * machine may do, not a list of exceptions.
 */
export function parsePolicy(text) {
	const rules = [];
	text.split("\n").forEach((line, index) => {
		const rule = line.replace(/#.*/, "").trim();
		if (!rule) return;
		if (rule.includes("=")) throw new Error(`policy line ${index + 1}: a policy is allow rules only (no "="): ${rule}`);
		const colon = rule.indexOf(":");
		const call = (colon < 0 ? rule : rule.slice(0, colon)).trim();
		const path = colon < 0 ? "" : rule.slice(colon + 1);
		let nr;
		if (call === "*") nr = -1;
		else if (/^\d+$/.test(call)) nr = Number(call);
		else if (NUMBER.has(call)) nr = NUMBER.get(call);
		else throw new Error(`policy line ${index + 1}: unknown syscall ${call}`);
		if (path.length > 127) throw new Error(`policy line ${index + 1}: the path is longer than 127 bytes`);
		rules.push({ nr, path, err: 0, count: 0 });
	});
	return rules;
}

/** What `b` allows that `a` does not, and the other way around (rule strings). */
export function diffPolicies(a, b) {
	const left = new Set(a.map(formatRule));
	const right = new Set(b.map(formatRule));
	return {
		added: [...right].filter((rule) => !left.has(rule)).sort(),
		removed: [...left].filter((rule) => !right.has(rule)).sort(),
	};
}
