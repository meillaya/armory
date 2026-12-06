// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 the armory authors
//
// The prototype page: load the Asyncify kernel, boot or restore a machine, and
// drive the console in chunks so the browser keeps painting while the guest
// spins in its idle loop.
//
// The page is deliberately framework-free and is not wired into web/app.mjs:
// it is the standalone demo for web/asyncify/host.mjs.

import { AsyncifyHost, compileKernel, fetchBytes } from "./host.mjs";

const $ = (id) => document.getElementById(id);

/**
 * A tiny terminal screen: strip ANSI/OSC sequences, honour \r (overwrite the
 * line) and \b, and keep a bounded scrollback. No styles, no cursor emulation;
 * enough to read the kernel log and the base shell.
 */
class Screen {
	constructor() {
		this.lines = [""];
		this.column = 0;
		this.pending = "";
		this.decoder = new TextDecoder();
	}

	reset() {
		this.lines = [""];
		this.column = 0;
		this.pending = "";
		this.decoder = new TextDecoder();
		this.render();
	}

	feed(bytes) {
		this.push(this.decoder.decode(bytes, { stream: true }));
	}

	push(text) {
		const input = this.pending + text;
		this.pending = "";
		let at = 0;
		while (at < input.length) {
			const escape = input.indexOf("\x1b", at);
			const plain = escape < 0 ? input.slice(at) : input.slice(at, escape);
			if (plain) this.writePlain(plain);
			if (escape < 0) break;
			const consumed = this.consumeEscape(input, escape);
			if (consumed < 0) {
				// An incomplete sequence at the end of this chunk: keep it.
				this.pending = input.slice(escape);
				break;
			}
			at = consumed;
		}
		this.render();
	}

	/** Returns the index after the sequence, or -1 when it is incomplete. */
	consumeEscape(input, at) {
		const next = input[at + 1];
		if (next === undefined) return -1;
		if (next === "[") {
			let i = at + 2;
			while (i < input.length) {
				const code = input.charCodeAt(i);
				i++;
				if (code >= 0x40 && code <= 0x7e) return i;
			}
			return -1;
		}
		if (next === "]") {
			let i = at + 2;
			while (i < input.length) {
				if (input[i] === "\x07") return i + 1;
				if (input[i] === "\x1b" && input[i + 1] === "\\") return i + 2;
				i++;
			}
			return -1;
		}
		return at + 2;
	}

	writePlain(text) {
		let line = this.lines[this.lines.length - 1];
		for (const char of text) {
			if (char === "\n") {
				this.lines.push("");
				line = this.lines[this.lines.length - 1];
				this.column = 0;
			} else if (char === "\r") {
				this.column = 0;
			} else if (char === "\b") {
				this.column = Math.max(0, this.column - 1);
			} else if (char === "\t") {
				const spaces = 8 - (this.column % 8);
				for (let i = 0; i < spaces; i++) this.put(" ", line);
				line = this.lines[this.lines.length - 1];
			} else if (char >= " ") {
				this.put(char, line);
				line = this.lines[this.lines.length - 1];
			}
		}
		if (this.lines.length > 4000) this.lines.splice(0, this.lines.length - 4000);
	}

	put(char, line) {
		if (this.column < line.length) {
			this.lines[this.lines.length - 1] = line.slice(0, this.column) + char + line.slice(this.column + 1);
		} else {
			const padded = line + " ".repeat(this.column - line.length);
			this.lines[this.lines.length - 1] = padded + char;
		}
		this.column++;
	}

	render() {
		const consoleEl = $("console");
		consoleEl.textContent = this.lines.join("\n");
		consoleEl.scrollTop = consoleEl.scrollHeight;
	}
}

const terminal = new Screen();

const state = {
	busy: false,
	kernel: null,
	host: null,
	lastError: null,
};
window.__asyncify = state;

function log(message) {
	const el = $("log");
	el.textContent += `${message}\n`;
	if (el.textContent.length > 40000) el.textContent = el.textContent.slice(-30000);
	el.scrollTop = el.scrollHeight;
}

function setStatus(html) {
	$("status").innerHTML = html;
}

function setProgress(fraction) {
	$("progress").style.width = `${Math.max(0, Math.min(1, fraction)) * 100}%`;
}

function setButtons() {
	const busy = state.busy;
	const hasHost = Boolean(state.host && state.host.phase !== "empty");
	$("btn-boot").disabled = busy;
	$("btn-restore-native").disabled = busy;
	$("btn-restore-node").disabled = busy;
	$("btn-run").disabled = busy || !hasHost;
	$("command").disabled = busy || !hasHost;
	document.body.dataset.busy = busy ? "1" : "0";
	if (state.host) document.body.dataset.mode = state.host.mode ?? "";
}

function updateFacts() {
	const host = state.host;
	if (!host) {
		for (const id of ["mode", "phase", "exit", "switches", "tasks", "memory", "arena", "snapshot", "release"]) {
			$(`fact-${id}`).textContent = "—";
		}
		return;
	}
	const report = host.report();
	$("fact-mode").textContent = report.mode ?? "—";
	$("fact-phase").textContent = report.phase;
	$("fact-exit").textContent = report.exit === null || report.exit === undefined ? "—" : String(report.exit);
	$("fact-switches").textContent = String(report.switches);
	$("fact-tasks").textContent = String(report.tasks);
	$("fact-memory").textContent = `${report.memoryMiB} MiB`;
	$("fact-arena").textContent = report.arena ? `${report.arena.slots} slices @ 0x${report.arena.base.toString(16)}` : "—";
	$("fact-snapshot").textContent = report.snapshot
		? `${(report.snapshot.memoryBytes / (1024 * 1024)).toFixed(0)} MiB · ${report.snapshot.cpus} cpu · ${report.snapshot.chunks} chunks`
		: "—";
	const banner = report.banner ?? "";
	$("fact-release").textContent = banner.replace(/^Linux version\s+/, "").split(" ")[0] || "—";
}

async function ensureKernel() {
	if (state.kernel) return state.kernel;
	setStatus("loading the Asyncify kernel (31.5 MiB)…");
	const kernel = await compileKernel("./kwtrace-asyncify.wasm", {
		onProgress: (progress) => {
			if (progress.phase === "download") {
				const total = progress.total ? ` / ${(progress.total / (1024 * 1024)).toFixed(1)} MiB` : "";
				setStatus(`loading the Asyncify kernel: ${(progress.loaded / (1024 * 1024)).toFixed(1)}${total}`);
				setProgress(progress.total ? progress.loaded / progress.total : 0.4);
			} else if (progress.phase === "compile") {
				setStatus("compiling the Asyncify kernel…");
				setProgress(0.7);
			} else {
				log(`kernel compiled in ${progress.compileMs.toFixed(0)} ms (${progress.bytes} bytes)`);
				setProgress(1);
			}
		},
	});
	state.kernel = kernel;
	log(
		`kernel: ${kernel.imports.length} imports, initrd ${kernel.initrd.length} bytes, cmdline ${JSON.stringify(kernel.cmdline)}`,
	);
	return kernel;
}

function newHost() {
	const host = new AsyncifyHost(state.kernel, {
		onStdout: (bytes) => terminal.feed(bytes),
		onStderr: (bytes) => terminal.feed(bytes),
		onLog: (message) => log(message),
		onYield: () => updateFacts(),
	});
	state.host = host;
	setButtons();
	return host;
}

function closeHost() {
	if (state.host) {
		state.host.close();
		state.host = null;
	}
}

/**
 * Run bounded chunks until the console has been quiet for two chunks.
 *
 * The synchronous host cannot block in poll_oneoff, so the idle shell burns
 * CPU polling the clock. Every chunk ends between task switches, where the
 * guest is fully unwound, so pausing and resuming is safe.
 */
async function drive(host, { quietChunks = 2, maxChunks = 30, chunkSwitches = 120, chunkWallMs = 600 } = {}) {
	let lastBytes = -1;
	let quiet = 0;
	for (let chunk = 0; chunk < maxChunks; chunk++) {
		const before = host.switches;
		await host.run({ maxSwitches: chunkSwitches, maxWallMs: chunkWallMs });
		updateFacts();
		setStatus(
			`${host.mode} · ${host.phase} · ${host.switches} switches` +
				(host.outputBytes.stdout + host.outputBytes.stderr > 0
					? ` · ${(host.outputBytes.stdout + host.outputBytes.stderr).toLocaleString()} bytes`
					: ""),
		);
		if (host.phase === "exited" || host.phase === "returned" || host.phase === "trapped") return;
		const bytes = host.outputBytes.stdout + host.outputBytes.stderr;
		if (bytes === lastBytes) {
			quiet++;
			if (quiet >= quietChunks) return;
		} else {
			quiet = 0;
			lastBytes = bytes;
		}
		if (before === host.switches && host.phase !== "paused") return;
		await new Promise((resolve) => setTimeout(resolve, 0));
	}
}

async function withBusy(what, work) {
	if (state.busy) return;
	state.busy = true;
	state.lastError = null;
	delete document.body.dataset.ready;
	setButtons();
	try {
		await work();
	} catch (error) {
		state.lastError = error;
		log(`ERROR: ${error?.stack ?? error}`);
		setStatus(`<span class="bad">${what} failed:</span> ${escapeHtml(error?.message ?? String(error))}`);
	} finally {
		state.busy = false;
		setButtons();
		updateFacts();
	}
}

function escapeHtml(text) {
	return text.replace(/[&<>"]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[char]);
}

async function bootMachine() {
	await ensureKernel();
	closeHost();
	terminal.reset();
	log("--- boot ---");
	const host = newHost();
	await host.boot({ run: false });
	await drive(host);
	const report = host.report();
	setStatus(
		`<span class="good">booted</span> · base shell · ${report.switches} switches · ${report.tasks} tasks · ${report.memoryMiB} MiB`,
	);
	document.body.dataset.ready = "boot";
}

async function restoreMachine(kind) {
	await ensureKernel();
	closeHost();
	terminal.reset();
	log(`--- restore ${kind} ---`);
	const host = newHost();
	if (kind === "native") {
		const artifact = await fetchBytes("./native-shell.armory", {
			onProgress: (progress) => {
				if (progress.total) setStatus(`restoring native: ${(progress.loaded / (1024 * 1024)).toFixed(1)} / ${(progress.total / (1024 * 1024)).toFixed(1)} MiB`);
			},
		});
		await host.restore(artifact, { run: false });
	} else {
		const artifact = await fetchBytes("./node-checkpoint.armory", {
			onProgress: (progress) => {
				if (progress.total) setStatus(`restoring node: ${(progress.loaded / 1024).toFixed(0)} / ${(progress.total / 1024).toFixed(0)} KiB`);
			},
		});
		await host.restore(artifact, {
			run: false,
			readChunk: async (sha256) => {
				const response = await fetch(`./chunk/${sha256}`);
				if (!response.ok) throw new Error(`chunk ${sha256}: HTTP ${response.status}`);
				return new Uint8Array(await response.arrayBuffer());
			},
		});
	}
	await drive(host);
	const report = host.report();
	setStatus(
		`<span class="good">restored</span> · ${kind} artifact · ${report.switches} switches · ` +
			`${report.tasks} tasks · snapshot ${(report.snapshot?.memoryBytes ?? 0) / (1024 * 1024)} MiB`,
	);
	document.body.dataset.ready = kind;
}

async function runCommand() {
	const input = $("command");
	const command = input.value.trim();
	if (!command || !state.host) return;
	log(`--- command: ${command} ---`);
	state.host.sendCommand(command);
	input.value = "";
	setStatus(`running ${JSON.stringify(command)}…`);
	await drive(state.host, { quietChunks: 2, maxChunks: 24, chunkSwitches: 100, chunkWallMs: 500 });
	const report = state.host.report();
	const exit = report.exit === null || report.exit === undefined ? "" : ` · exit ${report.exit}`;
	setStatus(`<span class="good">${escapeHtml(command)}</span> · ${report.switches} switches · ${report.phase}${exit}`);
}

$("btn-boot").addEventListener("click", () =>
	withBusy("boot", async () => {
		await bootMachine();
	}),
);
$("btn-restore-native").addEventListener("click", () =>
	withBusy("restore native", async () => {
		await restoreMachine("native");
	}),
);
$("btn-restore-node").addEventListener("click", () =>
	withBusy("restore node", async () => {
		await restoreMachine("node");
	}),
);
$("btn-run").addEventListener("click", () =>
	withBusy("command", async () => {
		await runCommand();
	}),
);
$("command").addEventListener("keydown", (event) => {
	if (event.key === "Enter") {
		event.preventDefault();
		$("btn-run").click();
	}
});

terminal.reset();
updateFacts();
setButtons();
setStatus(
	'idle — <b>boot</b> the kernel, or restore the native / Node snapshot. Serve with <code>node web/asyncify/serve.mjs</code>.',
);
