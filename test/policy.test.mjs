import assert from "node:assert/strict";
import test from "node:test";

import { derivePolicy, diffPolicies, formatRule, parsePolicy, policyRules } from "../src/policy.mjs";
import { SYSCALLS } from "../src/syscalls.mjs";

const nr = (name) => Number(Object.keys(SYSCALLS).find((number) => SYSCALLS[number] === name));

test("a policy is derived from the syscalls and paths a run used", () => {
	const events = [
		{ kind: "enter", nr: nr("execve"), name: "/bin/sh", pid: 1 },
		{ kind: "exit", nr: nr("execve"), name: "", pid: 1 },
		{ kind: "enter", nr: nr("openat"), name: "/etc/passwd", pid: 1 },
		{ kind: "enter", nr: nr("openat"), name: "/etc/passwd", pid: 2 },
		{ kind: "enter", nr: nr("openat"), name: "/etc/group", pid: 2 },
		{ kind: "enter", nr: nr("write"), name: "", pid: 2 },
	];
	const policy = derivePolicy(events);
	assert.equal(policy.calls, 5);
	assert.deepEqual(
		policy.syscalls.map((call) => [call.name, call.count]),
		[
			["openat", 3],
			["write", 1],
			["execve", 1],
		],
	);
	assert.deepEqual(policy.paths, [
		{ nr: nr("openat"), path: "/etc/group", count: 1 },
		{ nr: nr("openat"), path: "/etc/passwd", count: 2 },
		{ nr: nr("execve"), path: "/bin/sh", count: 1 },
	]);
	assert.deepEqual(policy.bare, [nr("write")]);
	assert.deepEqual(policyRules(policy).map(formatRule), ["openat:/etc/group", "openat:/etc/passwd", "execve:/bin/sh", "write"]);
});

test("a policy file is allow rules only", () => {
	const rules = parsePolicy("# boot\nopenat:/bin/sh\nwrite\n\n");
	assert.deepEqual(rules.map(formatRule), ["openat:/bin/sh", "write"]);
	assert.throws(() => parsePolicy("execve=ENOENT"), /allow rules only/);
	assert.throws(() => parsePolicy("nope"), /unknown syscall/);
	assert.deepEqual(diffPolicies(rules, parsePolicy("openat:/bin/sh\nread\n")), { added: ["read"], removed: ["write"] });
});
