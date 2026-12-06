// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 the armory authors
//
// Optional browser gate: launch a headless Chromium (a Playwright cache copy
// is enough), serve the demo with serve.mjs, restore the native artifact,
// and run a console command. No JSPI, no COOP/COEP, no test framework.
//
//   node web/asyncify/browser-test.mjs
//
// It uses the Chrome DevTools Protocol over the WebSocket built into Node 22+.
// If no Chromium is found it prints "SKIP" and exits 0: test-node.mjs is the
// required gate and this is the extra evidence.

import { execFileSync, spawn } from "node:child_process";
import { existsSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { startServer } from "./serve.mjs";

const sleep = (ms) => delay(ms);

function findChrome() {
	const candidates = [];
	if (process.env.CHROME_BIN) candidates.push(process.env.CHROME_BIN);
	const root = join(homedir(), ".cache/ms-playwright");
	if (existsSync(root)) {
		const versions = readdirSync(root)
			.filter((name) => name.startsWith("chromium_headless_shell-") || name.startsWith("chromium-"))
			.sort()
			.reverse();
		for (const version of versions) {
			candidates.push(
				join(root, version, "chrome-headless-shell-linux64", "chrome-headless-shell"),
				join(root, version, "chrome-linux64", "chrome"),
				join(root, version, "chrome-linux", "chrome"),
			);
		}
	}
	candidates.push("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable");
	return candidates.find((path) => path && existsSync(path)) ?? null;
}

class CdpConnection {
	constructor(websocket) {
		this.websocket = websocket;
		this.nextId = 0;
		this.pending = new Map();
		websocket.addEventListener("message", (event) => {
			let message;
			try {
				message = JSON.parse(event.data);
			} catch {
				return;
			}
			if (message.id) {
				const entry = this.pending.get(message.id);
				if (!entry) return;
				this.pending.delete(message.id);
				if (message.error) entry.reject(new Error(`${entry.method}: ${message.error.message}`));
				else entry.resolve(message.result);
			}
		});
		websocket.addEventListener("close", () => {
			for (const entry of this.pending.values()) entry.reject(new Error("CDP connection closed"));
			this.pending.clear();
		});
	}

	static async connect(url) {
		const websocket = new WebSocket(url);
		await new Promise((resolve, reject) => {
			websocket.addEventListener("open", resolve, { once: true });
			websocket.addEventListener("error", () => reject(new Error(`cannot open ${url}`)), { once: true });
		});
		return new CdpConnection(websocket);
	}

	call(method, params = {}) {
		const id = ++this.nextId;
		return new Promise((resolve, reject) => {
			this.pending.set(id, { resolve, reject, method });
			this.websocket.send(JSON.stringify({ id, method, params }));
		});
	}

	async evaluate(expression) {
		const result = await this.call("Runtime.evaluate", {
			expression,
			returnByValue: true,
			awaitPromise: true,
		});
		if (result.exceptionDetails) {
			throw new Error(`page exception: ${result.exceptionDetails.exception?.description ?? result.exceptionDetails.text}`);
		}
		return result.result?.value;
	}

	close() {
		this.websocket.close();
	}
}

async function waitForDevTools(profileDir, child) {
	const file = join(profileDir, "DevToolsActivePort");
	for (let i = 0; i < 200; i++) {
		if (existsSync(file)) {
			const [port] = readFileSync(file, "utf8").trim().split("\n");
			if (port) return Number(port);
		}
		if (child.exitCode !== null) throw new Error(`Chromium exited early with code ${child.exitCode}`);
		await sleep(100);
	}
	throw new Error("Chromium did not write DevToolsActivePort");
}

async function waitForPage(cdp, expression, label, { timeoutMs = 180000, intervalMs = 250 } = {}) {
	const started = Date.now();
	let last;
	for (;;) {
		last = await cdp.evaluate(expression);
		if (last?.ok) return last;
		if (last?.error) throw new Error(`${label}: ${last.error}`);
		if (Date.now() - started > timeoutMs) {
			throw new Error(`${label}: timed out after ${timeoutMs} ms (last ${JSON.stringify(last)})`);
		}
		await sleep(intervalMs);
	}
}

async function main() {
	// The Asyncify kernel and the native checkpoint are built locally
	// (`native/artifacts/` is gitignored). CI has Chrome but not those
	// artifacts, so this optional gate skips instead of failing.
	const here = dirname(fileURLToPath(import.meta.url));
	const kernel = process.env.ARMORY_KERNEL || join(here, "../../native/artifacts/kwtrace-asyncify.wasm");
	const artifact =
		process.env.ARMORY_NATIVE_ARTIFACT || join(here, "../../native/artifacts/native-shell.armory");
	if (!existsSync(kernel) || !existsSync(artifact)) {
		process.stdout.write("browser-test: SKIP (native/artifacts is built, not committed)\n");
		return;
	}
	const chrome = findChrome();
	if (!chrome) {
		process.stdout.write("browser-test: SKIP (no Chromium found; set CHROME_BIN to run it)\n");
		return;
	}
	process.stdout.write(`browser-test: chrome ${chrome} (${execFileSync(chrome, ["--version"]).toString().trim()})\n`);

	const server = await startServer({ port: 0, quiet: true });
	const profileDir = join(tmpdir(), `armory-asyncify-${process.pid}`);
	const child = spawn(
		chrome,
		[
			"--headless",
			"--no-sandbox",
			"--disable-gpu",
			"--disable-dev-shm-usage",
			"--no-first-run",
			"--no-default-browser-check",
			"--remote-debugging-port=0",
			`--user-data-dir=${profileDir}`,
			"about:blank",
		],
		{ stdio: ["ignore", "ignore", "pipe"] },
	);
	let chromeLog = "";
	child.stderr.on("data", (chunk) => {
		chromeLog += chunk.toString();
	});

	let cdp;
	try {
		const port = await waitForDevTools(profileDir, child);
		let list = null;
		for (let attempt = 0; attempt < 50 && !list; attempt++) {
			try {
				const response = await fetch(`http://127.0.0.1:${port}/json/list`);
				if (response.ok) list = await response.json();
			} catch {
				// Chromium is still starting its HTTP endpoint.
			}
			if (!list) await sleep(100);
		}
		if (!list) throw new Error("Chromium did not answer /json/list");
		const page = list.find((target) => target.type === "page");
		if (!page) throw new Error("Chromium has no page target");
		cdp = await CdpConnection.connect(page.webSocketDebuggerUrl);
		await cdp.call("Page.enable");
		await cdp.call("Runtime.enable");
		await cdp.call("Page.navigate", { url: server.url });
		await waitForPage(
			cdp,
			`(() => {
				if (document.readyState !== "complete") return { ok: false };
				const state = window.__asyncify;
				if (!state) return { ok: false, text: document.body?.textContent?.slice(0, 120) ?? "no body" };
				return { ok: true, state: { busy: state.busy, hasHost: Boolean(state.host) } };
			})()`,
			"demo page",
		);
		process.stdout.write(`browser-test: demo loaded at ${server.url}\n`);

		const readyExpression = (mode) => `(() => {
			const state = window.__asyncify;
			if (!state) return { ok: false, error: "the demo module did not run" };
			if (state.busy) return { ok: false, text: "busy" };
			if (state.lastError) return { ok: false, error: String(state.lastError.message ?? state.lastError) };
			const ready = document.body.dataset.ready || "";
			if (ready !== ${JSON.stringify(mode)}) return { ok: false, text: "ready=" + ready };
			return { ok: true, ready };
		})()`;

		// 1. Restore the native Asyncify artifact.
		await cdp.evaluate(`document.getElementById("btn-restore-native").click(); true`);
		const restored = await waitForPage(cdp, readyExpression("native"), "restore native");
		process.stdout.write(`browser-test: native artifact restored (${restored.ready})\n`);

		const consoleHas = (needles) => `(() => {
			const text = document.getElementById("console")?.textContent ?? "";
			const lines = text.split("\\n").map((line) => line.trim());
			const missing = ${JSON.stringify(needles)}.filter((needle) => !lines.includes(needle));
			const state = window.__asyncify;
			if (state?.lastError) return { ok: false, error: String(state.lastError.message ?? state.lastError), text };
			if (state?.busy) return { ok: false, text };
			return { ok: missing.length === 0, missing, busy: false, text };
		})()`;

		// 2. Run a command on the restored machine.
		await cdp.evaluate(`(() => {
			const input = document.getElementById("command");
			input.value = "echo browser-native; uname -r";
			document.getElementById("btn-run").click();
			return true;
		})()`);
		const nativeOutput = await waitForPage(cdp, consoleHas(["browser-native", "7.3.4+"]), "native command");
		process.stdout.write("browser-test: restored machine ran echo + uname -r\n");
		process.stdout.write(indent(lastLines(nativeOutput.text, 8)) + "\n");

		// 3. Restore the Node/JSPI checkpoint through the chunk store.
		await cdp.evaluate(`document.getElementById("btn-restore-node").click(); true`);
		const nodeRestored = await waitForPage(cdp, readyExpression("node"), "restore node");
		process.stdout.write(`browser-test: Node checkpoint restored (${nodeRestored.ready})\n`);
		await cdp.evaluate(`(() => {
			const input = document.getElementById("command");
			input.value = "echo browser-node; uname -r";
			document.getElementById("btn-run").click();
			return true;
		})()`);
		const nodeOutput = await waitForPage(cdp, consoleHas(["browser-node", "7.3.4+"]), "node command");
		process.stdout.write("browser-test: Node checkpoint ran echo + uname -r\n");
		process.stdout.write(indent(lastLines(nodeOutput.text, 6)) + "\n");

		// 4. Boot a machine from scratch in the same tab.
		await cdp.evaluate(`document.getElementById("btn-boot").click(); true`);
		const booted = await waitForPage(cdp, readyExpression("boot"), "boot");
		process.stdout.write(`browser-test: booted from scratch (${booted.ready})\n`);
		await cdp.evaluate(`(() => {
			const input = document.getElementById("command");
			input.value = "echo browser-boot; uname -r";
			document.getElementById("btn-run").click();
			return true;
		})()`);
		const bootOutput = await waitForPage(cdp, consoleHas(["browser-boot", "7.3.4+"]), "boot command");
		process.stdout.write("browser-test: booted machine ran echo + uname -r\n");
		process.stdout.write(indent(lastLines(bootOutput.text, 6)) + "\n");

		process.stdout.write("browser-test: PASS\n");
	} catch (error) {
		process.stderr.write(`browser-test: FAIL\n${error?.stack ?? error}\n`);
		if (chromeLog) process.stderr.write(`--- chromium stderr (tail) ---\n${tail(chromeLog, 4000)}\n`);
		process.exitCode = 1;
	} finally {
		cdp?.close();
		child.kill("SIGKILL");
		await server.close();
		await sleep(200);
		rmSync(profileDir, { recursive: true, force: true });
	}
}

function lastLines(text, count) {
	const lines = text.split("\n").filter((line) => line.trim().length);
	return lines.slice(-count).join("\n");
}

function tail(text, max) {
	return text.length <= max ? text : text.slice(-max);
}

function indent(text) {
	return text
		.split("\n")
		.map((line) => `  | ${line}`)
		.join("\n");
}

main().catch((error) => {
	process.stderr.write(`browser-test: FAIL\n${error?.stack ?? error}\n`);
	process.exit(1);
});
