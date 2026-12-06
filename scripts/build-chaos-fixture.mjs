// Build the aarch64 fixture with Zig's musl target. The regular CI has no
// Zig, so a missing compiler is not an error: the VM tests that need the
// fixture skip themselves.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = dirname(here);
const source = join(root, "test", "fixtures", "chaosdb.c");
const output = join(root, "test", "fixtures", "chaosdb");
const zig = process.env.ZIG || "zig";

mkdirSync(here, { recursive: true });
try {
	execFileSync(zig, ["cc", "-target", "aarch64-linux-musl", "-static", "-O2", "-o", output, source], { stdio: "inherit" });
	console.log(`built ${output}`);
} catch (error) {
	if (existsSync(output)) {
		console.log(`${output} already exists; skipping the Zig build`);
		process.exit(0);
	}
	console.log(`not building the chaos fixture (${error?.code === "ENOENT" ? "zig is not on PATH" : error?.message ?? error})`);
	process.exit(0);
}
