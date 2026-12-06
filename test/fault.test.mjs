import assert from "node:assert/strict";
import test from "node:test";

import {
	ACTION,
	ERRNO,
	FLAGS,
	MATCH,
	WHEN,
	formatFault,
	matchPath,
	parseFault,
} from "../src/fault.mjs";

test("a fault rule parses an enter error, a short argument and an exit action", () => {
	const denied = parseFault("openat:/work/*=EACCES");
	assert.equal(denied.when, WHEN.enter);
	assert.equal(denied.action, ACTION.err);
	assert.equal(denied.value, ERRNO.EACCES);
	assert.equal(denied.path, "/work/*");
	assert.equal(denied.match, MATCH.glob);
	assert.equal(formatFault(denied), "openat:/work/*=EACCES");

	const short = parseFault("write@before=short:2048+crash");
	assert.equal(short.when, WHEN.enter);
	assert.equal(short.action, ACTION.setArg);
	assert.equal(short.argIndex, 2);
	assert.equal(short.argValue, 2048n);
	assert.equal(short.flags, FLAGS.park | FLAGS.kill);
	assert.equal(formatFault(short), "write@before=short:2048+crash");

	const eio = parseFault("fsync@after=EIO");
	assert.equal(eio.when, WHEN.exit);
	assert.equal(eio.action, ACTION.ret);
	assert.equal(eio.value, -ERRNO.EIO);

	const interrupted = parseFault("read@after=eintr");
	assert.equal(interrupted.action, ACTION.eintr);

	const prefix = parseFault("openat:prefix:/work/=ENOENT");
	assert.equal(prefix.match, MATCH.prefix);
	assert.equal(prefix.path, "/work/");
});

test("the path matcher matches the kernel's exact, prefix and glob forms", () => {
	assert.equal(matchPath("/work/a", "/work/a", MATCH.exact), true);
	assert.equal(matchPath("/work/a", "/work/ab", MATCH.exact), false);
	assert.equal(matchPath("/work/", "/work/a/b", MATCH.prefix), true);
	assert.equal(matchPath("/work/", "/other/a", MATCH.prefix), false);
	assert.equal(matchPath("/work/*", "/work/a", MATCH.glob), true);
	assert.equal(matchPath("/work/*", "/work/a/b", MATCH.glob), true);
	assert.equal(matchPath("/work/*.db", "/work/a.db", MATCH.glob), true);
	assert.equal(matchPath("/work/*.db", "/work/a.tmp", MATCH.glob), false);
	assert.equal(matchPath("/work/?.tmp", "/work/a.tmp", MATCH.glob), true);
	assert.equal(matchPath("/work/?.tmp", "/work/ab.tmp", MATCH.glob), false);
});

test("a known errno can be written by name, and unknown ones fail loudly", () => {
	assert.equal(parseFault("write=ENOSPC").value, ERRNO.ENOSPC);
	assert.equal(parseFault("write=28").value, 28);
	assert.throws(() => parseFault("write=ENOPE"), /unknown errno/);
	assert.throws(() => parseFault("nope"), /unknown syscall/);
	assert.throws(() => parseFault("openat:prefix:relative=EACCES"), /absolute/);
});
