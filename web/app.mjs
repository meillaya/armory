// The rack, in a browser tab.
//
// The page is a client of `armory serve`: it lists the artifacts on the
// server, caches their snapshot chunks in OPFS (content-addressed, gzipped,
// the same bytes the Node store keeps), and fires machines with unkernel's
// wasm build — one Web Worker per machine, so the restores and the guest CPU
// time overlap instead of sharing this thread.
import { checkSupport, createKernel, decodeSnapshot } from "/sdk/web.mjs";
import { SYSCALLS } from "/lib/syscalls.mjs";

const $ = (id) => document.getElementById(id);
const syscallName = (nr) => SYSCALLS[nr] ?? `syscall${nr}`;

const state = {
	artifacts: [],
	info: null,
	snapshots: new Map(), // id -> Uint8Array
	traces: new Map(), // id -> records
	cache: null,
	live: new Set(),
	firing: false,
	busy: false,
	timeline: { start: 0, wall: 0, axis: 100, totals: [] },
};

const memoryMiB = (info) =>
	info.header.memory ?? (info.facts?.memoryBytes ? Math.round(info.facts.memoryBytes / (1024 * 1024)) : null);

const fmt = {
	bytes(bytes) {
		if (bytes < 1024) return `${bytes} B`;
		if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
		if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
		return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
	},
	ms(value) {
		if (value === undefined || value === null) return "—";
		return value < 10 ? `${value.toFixed(1)} ms` : `${Math.round(value)} ms`;
	},
};

function node(tag, props = {}, ...children) {
	const element = document.createElement(tag);
	for (const [key, value] of Object.entries(props)) {
		if (key === "class") element.className = value;
		else if (key === "text") element.textContent = value;
		else if (key.startsWith("on")) element.addEventListener(key.slice(2), value);
		else if (key.startsWith("data-")) element.setAttribute(key, value);
		else element.setAttribute(key, value);
	}
	for (const child of children) if (child !== undefined && child !== null) element.append(child);
	return element;
}

function setStatus(message, tone = "") {
	const status = $("status");
	status.textContent = message;
	status.dataset.tone = tone;
}

function showBanner(message, tone = "bad") {
	const banner = $("banner");
	banner.textContent = message;
	banner.dataset.tone = tone;
	banner.hidden = !message;
}

/* ── the chunk cache ─────────────────────────────────────────────────────── */

/**
 * Snapshot chunks in OPFS, keyed by their sha256 and kept raw (the bytes the
 * kernel's memory needs), so a reload never has to inflate a chunk again. A
 * chunk seen by any artifact is never fetched again. Falls back to a Map where
 * OPFS is unavailable (private mode).
 */
class ChunkCache {
	constructor() {
		this.dir = null;
		this.memory = new Map();
		this.hits = 0;
		this.misses = 0;
		this.fetchedBytes = 0;
		this.mode = "memory";
	}

	async open() {
		try {
			const root = await navigator.storage.getDirectory();
			const armory = await root.getDirectoryHandle("armory", { create: true });
			this.dir = await armory.getDirectoryHandle("chunks", { create: true });
			this.mode = "opfs";
		} catch {
			this.mode = "memory";
		}
		return this.mode;
	}

	async get(hash) {
		if (!this.dir) return this.memory.get(hash) ?? null;
		try {
			const handle = await this.dir.getFileHandle(hash);
			return new Uint8Array(await (await handle.getFile()).arrayBuffer());
		} catch {
			return null;
		}
	}

	async put(hash, bytes) {
		if (!this.dir) {
			this.memory.set(hash, bytes);
			return;
		}
		const handle = await this.dir.getFileHandle(hash, { create: true });
		const writable = await handle.createWritable();
		try {
			await writable.write(bytes);
		} finally {
			await writable.close();
		}
	}

	async stats() {
		if (!this.dir) return { chunks: this.memory.size, bytes: 0 };
		let chunks = 0;
		let bytes = 0;
		for await (const [, handle] of this.dir.entries()) {
			chunks++;
			bytes += (await handle.getFile()).size;
		}
		return { chunks, bytes };
	}
}

async function gunzip(bytes) {
	if (typeof DecompressionStream !== "function") throw new Error("this browser has no DecompressionStream");
	const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
	return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function digestHex(bytes) {
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
	return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/* ── artifacts ───────────────────────────────────────────────────────────── */

async function refresh() {
	if (state.busy) return;
	state.busy = true;
	try {
		const response = await fetch("/api/artifacts");
		const data = await response.json();
		if (!response.ok) throw new Error(data.error ?? `HTTP ${response.status}`);
		state.artifacts = data.artifacts;
		state.server = data;
		renderArtifacts();
		const keep = state.info && data.artifacts.find((artifact) => artifact.id === state.info.id);
		if (keep) await select(keep.id, { silent: true });
		else if (data.artifacts.length) await select(data.artifacts[0].id, { silent: true });
		else clearSelection();
		const chunks = await state.cache.stats();
		setStatus(
			`${data.artifacts.length} artifact${data.artifacts.length === 1 ? "" : "s"} in ${data.target}` +
				` · store ${data.store}` +
				` · ${chunks.chunks} chunks in ${state.cache.mode.toUpperCase()}`,
		);
	} catch (error) {
		showBanner(`the server did not answer: ${error?.message ?? error}`);
		setStatus("server unreachable", "bad");
	} finally {
		state.busy = false;
	}
}

function renderArtifacts() {
	const list = $("artifacts");
	list.replaceChildren();
	$("hint").hidden = state.artifacts.length > 0;
	for (const info of state.artifacts) {
		const header = info.header;
		const card = node(
			"button",
			{
				class: "card",
				"data-id": info.id,
				onclick: () => select(info.id),
			},
			node("span", { class: "card-name", text: info.id }),
			node("span", { class: "card-meta", text: `${header.kernel?.release ?? "?"} · ${info.facts?.cpus ?? header.cpus ?? 1} cpu · ${memoryMiB(info) ? `${memoryMiB(info)} MiB` : "memory in snapshot"}` }),
			node(
				"span",
				{ class: "card-tags" },
				node("span", { text: `${info.chunks?.length ?? 0} chunks` }),
				header.trace ? node("span", { class: "tag trace", text: `${header.trace.records} syscalls` }) : null,
				info.issues?.length ? node("span", { class: "tag bad", text: "incomplete" }) : null,
			),
		);
		list.append(card);
	}
	markSelected();
}

function markSelected() {
	for (const card of $("artifacts").children) card.classList.toggle("selected", card.dataset.id === state.info?.id);
}

function clearSelection() {
	state.info = null;
	$("empty").hidden = false;
	$("detail").hidden = true;
	$("controls").hidden = true;
	$("budget").hidden = true;
	$("trace").hidden = true;
	$("machines").replaceChildren();
	resetTimeline();
	markSelected();
}

async function select(id, { silent = false } = {}) {
	const info = state.artifacts.find((artifact) => artifact.id === id);
	if (!info) return;
	state.info = info;
	markSelected();
	$("empty").hidden = true;
	$("detail").hidden = false;
	$("controls").hidden = false;
	$("machines").replaceChildren();
	resetTimeline();
	$("budget").hidden = false;
	$("detail-name").textContent = info.id;

	const header = info.header;
	const chips = $("detail-chips");
	chips.replaceChildren(
		...[node("span", { class: "chip", text: header.kernel?.release ?? "?" })]
			.concat(header.trace ? [node("span", { class: "chip accent", text: "traced" })] : [])
			.concat(header.distro && header.distro !== "none" ? [node("span", { class: "chip", text: header.distro })] : [])
			.concat(info.issues?.length ? [node("span", { class: "chip bad", text: "incomplete" })] : []),
	);

	const facts = [
		["kernel", header.kernel?.source === "bundled" ? `${header.kernel.release} (bundled)` : `${header.kernel?.release} (${header.kernel?.source})`],
		["memory", memoryMiB(info) ? `${memoryMiB(info)} MiB · ${info.facts?.cpus ?? header.cpus ?? 1} cpu` : `recorded in the snapshot · ${info.facts?.cpus ?? header.cpus ?? 1} cpu`],
		["snapshot", `${fmt.bytes(header.snapshot?.bytes ?? 0)} ${header.snapshot?.storage === "inline" ? "inline" : `in ${info.chunks?.length ?? 0} chunks`}`],
		["artifact", `${fmt.bytes(info.bytes)} on disk`],
		["created", header.created ? new Date(header.created).toLocaleString() : "?"],
	];
	if (header.setup) facts.push(["setup", header.setup]);
	if (header.note) facts.push(["note", header.note]);
	if (header.trace) facts.push(["trace", `${header.trace.records} records${header.traceDropped ? `, ${header.traceDropped} dropped` : ""}`]);
	const dl = $("detail-facts");
	dl.replaceChildren(...facts.flatMap(([key, value]) => [node("dt", { text: key }), node("dd", { text: value })]));

	updateBudget();
	updateControls();
	if (info.issues?.length) showBanner(`this artifact cannot be restored from here: ${info.issues[0]}`);
	else showBanner("");

	if (header.trace) {
		$("trace").hidden = false;
		loadTrace(info).catch((error) => setStatus(`trace: ${error?.message ?? error}`, "bad"));
	} else {
		$("trace").hidden = true;
	}
	if (!silent) setStatus(`${info.id}: ${fmt.bytes(header.snapshot?.bytes ?? 0)} snapshot, ${info.chunks?.length ?? 0} chunks on the server`);
}

function updateBudget() {
	const info = state.info;
	if (!info) return;
	const count = Number($("count").value);
	const memory = memoryMiB(info);
	const cpus = info.facts?.cpus ?? info.header.cpus ?? 1;
	$("budget").textContent = memory
		? `${count} machine${count === 1 ? "" : "s"} × ${memory} MiB guest memory ≈ ${fmt.bytes(count * memory * 1024 * 1024)} in this tab${cpus > 1 ? ` · ${cpus} cpus each (SMP)` : ""}`
		: `${count} machine${count === 1 ? "" : "s"} · guest memory is fixed by the snapshot`;
}

/* ── loading a snapshot into the page ────────────────────────────────────── */

function progress(done, total, fromCache) {
	const bar = $("loadbar");
	bar.hidden = false;
	bar.querySelector(".loadbar-track i").style.width = `${(done / total) * 100}%`;
	bar.querySelector(".loadbar-count").textContent = `${done}/${total} chunks${fromCache ? " · opfs" : ""}`;
}

async function ensureSnapshot(info) {
	if (state.snapshots.has(info.id)) return state.snapshots.get(info.id);
	const started = performance.now();
	let bytes;
	if (info.chunks) {
		bytes = await assemble(info);
	} else {
		const response = await fetch(`/api/artifacts/${info.id}/snapshot`);
		if (!response.ok) {
			const data = await response.json().catch(() => ({}));
			throw new Error(data.error ?? `snapshot: HTTP ${response.status}`);
		}
		bytes = new Uint8Array(await response.arrayBuffer());
	}

	const expected = info.header.snapshot?.sha256 ?? info.header.sha256;
	if (expected && (await digestHex(bytes)) !== expected) throw new Error("the snapshot's checksum does not match its header");
	state.snapshots.set(info.id, bytes);

	const cache = await state.cache.stats();
	setStatus(
		`${info.id} ready in ${fmt.ms(performance.now() - started)}` +
			` · ${info.chunks?.length ?? 0} chunks (${state.cache.hits} from OPFS, ${state.cache.misses} fetched, ${fmt.bytes(state.cache.fetchedBytes)})` +
			` · cache ${cache.chunks} chunks / ${fmt.bytes(cache.bytes)}`,
	);
	return bytes;
}

async function assemble(info) {
	const chunks = info.chunks;
	const out = new Uint8Array(info.header.snapshot.bytes);
	const offsets = new Array(chunks.length);
	let offset = 0;
	for (let i = 0; i < chunks.length; i++) {
		offsets[i] = offset;
		offset += chunks[i].size;
	}

	let done = 0;
	let cursor = 0;
	const worker = async () => {
		for (let index = cursor++; index < chunks.length; index = cursor++) {
			const chunk = chunks[index];
			let raw = await state.cache.get(chunk.sha256);
			if (raw && raw.length === chunk.size) {
				state.cache.hits++;
			} else {
				// An older cache kept the gzipped bytes; replace it with raw.
				const response = await fetch(`/api/chunk/${chunk.sha256}`);
				if (!response.ok) {
					const data = await response.json().catch(() => ({}));
					throw new Error(data.error ?? `chunk ${chunk.sha256.slice(0, 12)}: HTTP ${response.status}`);
				}
				const packed = new Uint8Array(await response.arrayBuffer());
				raw = await gunzip(packed);
				if (raw.length !== chunk.size) throw new Error(`chunk ${chunk.sha256.slice(0, 12)}: ${raw.length} bytes, want ${chunk.size}`);
				await state.cache.put(chunk.sha256, raw);
				state.cache.misses++;
				state.cache.fetchedBytes += packed.length;
			}
			out.set(raw, offsets[index]);
			progress(++done, chunks.length, state.cache.hits > 0);
		}
	};
	await Promise.all(Array.from({ length: Math.min(8, chunks.length) }, worker));
	return out;
}

/* ── firing ──────────────────────────────────────────────────────────────── */

function machineCard(index) {
	const card = node("article", { class: "machine", "data-state": "queued" });
	const status = node("span", { class: "state", text: "queued" });
	const time = node("span", { class: "time", text: "" });
	const detail = node("span", { class: "detail", text: "" });
	const term = node("pre", { class: "term", text: "" });
	card.append(
		node(
			"header",
			{ class: "track-head" },
			node("span", { class: "idx", text: `#${index}` }),
			status,
			time,
			detail,
		),
		node(
			"div",
			{ class: "lane" },
			node("div", { class: "segs" }, node("i", { class: "seg restore" }), node("i", { class: "seg run" })),
			term,
		),
	);
	return {
		node: card,
		state(value, label, tone = "") {
			card.dataset.state = value;
			card.dataset.tone = tone;
			status.textContent = label;
		},
		time(value) {
			time.textContent = value === undefined ? "" : fmt.ms(value);
		},
		write(value) {
			term.textContent = value;
		},
		start() {
			card.style.setProperty("--s", String(Math.round(state.timeline.start)));
		},
		timing(restoreMs, runMs) {
			card.style.setProperty("--r", String(Math.round(restoreMs)));
			card.style.setProperty("--m", String(Math.round(runMs)));
			detail.textContent = `restore ${fmt.ms(restoreMs)} · run ${fmt.ms(runMs)}`;
			state.timeline.totals[index] = restoreMs + runMs;
			layoutTimeline();
		},
	};
}

/** Put the shared time axis on the timeline, and label the ruler with it. */
function layoutTimeline() {
	const t = state.timeline;
	const slowest = t.totals.reduce((max, total) => Math.max(max, total ?? 0), 0);
	const axis = Math.max(t.start + slowest, t.wall, 100);
	t.axis = axis;
	const timeline = document.querySelector(".timeline");
	if (timeline) timeline.style.setProperty("--axis", String(Math.round(axis)));
	const spans = document.querySelectorAll("#ruler span");
	spans.forEach((span, at) => {
		const ms = Math.round((axis * at) / (spans.length - 1));
		span.textContent = at === spans.length - 1 ? `${ms} ms` : String(ms);
	});
}

/** The load is over: keep the pre-roll band on the axis instead of a spinner. */
function finishLoad(loadMs, chunks, decodeMs) {
	const bar = $("loadbar");
	bar.hidden = false;
	bar.classList.add("done");
	bar.style.setProperty("--load", String(Math.round(loadMs)));
	bar.querySelector(".loadbar-track i").style.width = "";
	bar.querySelector(".loadbar-count").textContent =
		`${fmt.ms(loadMs)} · ${chunks} chunks · decode ${fmt.ms(decodeMs)}`;
}

function resetTimeline() {
	state.timeline = { start: 0, wall: 0, axis: 100, totals: [] };
	const bar = $("loadbar");
	bar.classList.remove("done");
	bar.hidden = true;
	layoutTimeline();
}

async function fire() {
	if (state.firing || !state.info) return;
	const info = state.info;
	const count = Number($("count").value);
	const command = $("command").value.trim();
	if (!command) {
		showBanner("fire needs a command");
		return;
	}
	showBanner("");
	state.firing = true;
	updateControls();
	const cacheBefore = { hits: state.cache.hits, misses: state.cache.misses };

	const wallStart = performance.now();
	resetTimeline();
	$("machines").replaceChildren();
	const cards = Array.from({ length: count }, (_, index) => {
		const card = machineCard(index);
		$("machines").append(card.node);
		return card;
	});

	try {
		const loadStart = performance.now();
		const bytes = await ensureSnapshot(info);
		const loadMs = performance.now() - loadStart;
		const decodeStart = performance.now();
		const snapshot = decodeSnapshot(bytes);
		const decodeMs = performance.now() - decodeStart;

		state.timeline.totals = new Array(cards.length).fill(0);
		state.timeline.start = loadMs > 5 ? loadMs + decodeMs : 0;
		layoutTimeline();
		if (loadMs > 5) finishLoad(loadMs, info.chunks?.length ?? 0, decodeMs);
		else $("loadbar").hidden = true;
		for (const card of cards) card.start();

		const runs = await Promise.all(cards.map((card, index) => runMachine({ card, index, snapshot, info, command })));
		const wall = performance.now() - wallStart;
		state.timeline.wall = wall;
		layoutTimeline();
		const failed = runs.filter((run) => run.error || run.exitCode !== 0);
		const restores = runs.filter((run) => run.restoreMs).map((run) => run.restoreMs);
		const range = restores.length
			? `${fmt.ms(Math.min(...restores))}–${fmt.ms(Math.max(...restores))} restore`
			: "";
		const hits = state.cache.hits - cacheBefore.hits;
		const misses = state.cache.misses - cacheBefore.misses;
		setStatus(
			`${count} machine${count === 1 ? "" : "s"} in ${fmt.ms(wall)}` +
				` · load ${fmt.ms(loadMs)} (${hits} chunks from OPFS, ${misses} fetched), decode ${fmt.ms(decodeMs)}${range ? `, ${range}` : ""}` +
				` · ${failed.length ? `${failed.length} failed` : "all green"}`,
			failed.length ? "bad" : "good",
		);
	} catch (error) {
		showBanner(`${error?.message ?? error}`);
		setStatus("fire failed", "bad");
	} finally {
		state.firing = false;
		updateControls();
	}
}

async function runMachine({ card, index, snapshot, info, command }) {
	const started = performance.now();
	let consoleText = "";
	let vm;
	try {
		card.state("restore", "restoring");
		vm = await createKernel({
			restore: snapshot,
			worker: true,
			...(info.kernelUrl ? { kernel: info.kernelUrl } : {}),
			...(info.distroUrl ? { distro: info.distroUrl } : {}),
		});
		const restoreMs = performance.now() - started;
		card.time(restoreMs);
		state.live.add(vm);
		vm.onOutput?.((bytes) => {
			consoleText += new TextDecoder().decode(bytes);
		});
		card.state("run", "running");
		const runStart = performance.now();
		const result = await vm.exec("sh", ["-c", command], {
			env: { ARMORY_MACHINE: String(index) },
			timeout: 300000,
		});
		const runMs = performance.now() - runStart;
		card.time(restoreMs + runMs);
		card.timing(restoreMs, runMs);
		const output = (result.stdout ?? "") + (result.stderr ?? "");
		card.write(output.replace(/\n+$/, "") || "(no output)");
		const code = result.exitCode ?? `signal ${result.signal}`;
		card.state(result.exitCode === 0 ? "done" : "exit", `exit ${code}`, result.exitCode === 0 ? "good" : "bad");
		return { restoreMs, runMs, exitCode: result.exitCode };
	} catch (error) {
		card.time(performance.now() - started);
		card.write(`${error?.message ?? error}${consoleText ? `\n\nconsole:\n${consoleText}` : ""}`);
		card.state("error", "failed", "bad");
		return { error: error?.message ?? String(error) };
	} finally {
		if (vm) {
			state.live.delete(vm);
			await vm.stop().catch(() => {});
		}
	}
}

function updateControls() {
	$("fire").disabled = state.firing || !state.info;
	$("stop").disabled = state.live.size === 0;
	$("command").disabled = state.firing;
	$("count").disabled = state.firing;
}

async function stopAll() {
	const vms = [...state.live];
	await Promise.all(vms.map((vm) => vm.stop().catch(() => {})));
	state.live.clear();
	updateControls();
}

/* ── the recorded trace ──────────────────────────────────────────────────── */

async function loadTrace(info) {
	if (state.traces.has(info.id)) return renderTrace(state.traces.get(info.id));
	const response = await fetch(`/api/artifacts/${info.id}/trace`);
	const data = await response.json();
	if (!response.ok) throw new Error(data.error ?? `HTTP ${response.status}`);
	state.traces.set(info.id, data.records);
	renderTrace(data.records);
}

function pairCalls(records) {
	const pending = new Map();
	const rows = [];
	for (const event of records) {
		const key = `${event.pid}:${event.nr}`;
		if (event.kind === "enter") {
			const stack = pending.get(key) ?? [];
			stack.push(event);
			pending.set(key, stack);
		} else if (event.kind === "exit") {
			const entry = pending.get(key)?.pop();
			if (entry) rows.push({ ...entry, ret: event.ret, duration: event.ts - entry.ts });
		}
	}
	rows.sort((a, b) => a.ts - b.ts);
	return rows;
}

function renderTrace(records) {
	const rows = pairCalls(records);
	const t0 = rows[0]?.ts ?? records[0]?.ts ?? 0;

	const counts = new Map();
	for (const row of rows) counts.set(syscallName(row.nr), (counts.get(syscallName(row.nr)) ?? 0) + 1);
	const ranked = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12);
	const top = ranked[0]?.[1] ?? 1;
	$("trace-bars").replaceChildren(
		...ranked.map(([name, count]) =>
			node(
				"div",
				{ class: "bar" },
				node("span", { class: "bar-name", text: name }),
				node("span", { class: "bar-track" }, node("span", { style: `width:${(count / top) * 100}%` })),
				node("span", { class: "bar-count", text: String(count) }),
			),
		),
	);

	const filter = $("trace-filter");
	const draw = () => {
		const needle = filter.value.trim().toLowerCase();
		const shown = needle
			? rows.filter((row) =>
					`${syscallName(row.nr)} ${row.comm} ${row.name} ${row.args.join(" ")}`.toLowerCase().includes(needle),
				)
			: rows;
		const list = document.createDocumentFragment();
		for (const row of shown.slice(0, 400)) {
			list.append(
				node(
					"li",
					{},
					node("span", { class: "t", text: `${((row.ts - t0) / 1e6).toFixed(2)}ms` }),
					node("span", { class: "cpu", text: `[${row.cpu}]` }),
					node("span", { class: "proc", text: `${row.comm}:${row.pid}`, title: `${row.comm}:${row.pid}` }),
					node("span", { class: "call", text: syscallName(row.nr) }),
					node("span", { class: "path", text: row.name ?? "", title: row.name ?? "" }),
					node("span", { class: "ret", text: row.ret === undefined ? "" : `= ${row.ret}` }),
				),
			);
		}
		$("trace-count").textContent = needle
			? `${shown.length} of ${rows.length} calls · filter “${needle}”`
			: `${rows.length} syscalls · ${records.filter((event) => event.kind === "exit").length} returns`;
		$("events").replaceChildren(list);
		if (shown.length > 400) {
			$("events").append(node("li", { class: "more", text: `… ${shown.length - 400} more` }));
		}
	};
	filter.oninput = draw;
	draw();
}

/* ── boot ────────────────────────────────────────────────────────────────── */

function chips() {
	const box = $("chips");
	box.replaceChildren();
	return {
		add(label, tone = "", title = "") {
			box.append(node("span", { class: `chip ${tone}`.trim(), text: label, title }));
		},
	};
}

async function boot() {
	state.cache = new ChunkCache();
	await state.cache.open();

	const report = await checkSupport();
	const chipsUi = chips();
	chipsUi.add(report.ok ? "JSPI" : "no JSPI", report.ok ? "good" : "bad", report.problems.join("; "));
	chipsUi.add(crossOriginIsolated ? "shared memory" : "messages", crossOriginIsolated ? "good" : "");
	chipsUi.add(state.cache.mode === "opfs" ? "OPFS" : "memory cache", state.cache.mode === "opfs" ? "good" : "warn");
	if (!report.ok) showBanner(`This browser cannot boot the kernel: ${report.problems.join("; ")}`);

	$("refresh").onclick = () => refresh();
	$("fire").onclick = () => fire();
	$("stop").onclick = () => stopAll();
	$("count").oninput = () => {
		$("count-out").textContent = $("count").value;
		updateBudget();
	};
	$("command").onkeydown = (event) => {
		if (event.key === "Enter") fire();
	};

	updateControls();
	await refresh();
	if (!report.ok) $("fire").disabled = true;

	// A deep link for a demo or a script: ?artifact=rack&count=2&fire=1&command=...
	const params = new URLSearchParams(location.search);
	const wanted = params.get("artifact");
	if (wanted) {
		const found = state.artifacts.find((artifact) => artifact.id === wanted);
		if (found) await select(found.id, { silent: true });
	}
	const count = Number(params.get("count"));
	if (count >= 1 && count <= 8) {
		$("count").value = String(count);
		$("count-out").textContent = String(count);
		updateBudget();
	}
	const command = params.get("command");
	if (command) $("command").value = command;
	if (params.get("fire") === "1") void fire();
}

boot().catch((error) => {
	showBanner(`the page failed to boot: ${error?.message ?? error}`);
	setStatus("failed", "bad");
});
