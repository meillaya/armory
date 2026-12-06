// The rack, in a browser tab.
//
// The page is a client of `armory serve`: it lists the artifacts on the
// server, caches their snapshot chunks in OPFS (content-addressed, gzipped,
// the same bytes the Node store keeps), and fires machines with unkernel's
// wasm build — one Web Worker per machine, so the restores and the guest CPU
// time overlap instead of sharing this thread.
import { bundledKernelUrl, checkSupport, createKernel, decodeSnapshot } from "/sdk/web.mjs";
import { SYSCALLS } from "/lib/syscalls.mjs";
import { attachTrace } from "/lib/trace.mjs";
import { Terminal } from "./terminal.mjs";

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
	// journals
	journals: [],
	journal: null,
	checkpoint: null,
	journalTraces: new Map(), // id -> { records, total }
	checkpointSnapshots: new Map(), // `${id}:${index}` -> Uint8Array
	replays: new Map(), // `${id}:${index}` -> { match, result, ms }
	replay: null, // { running, token, vm }
	run: false, // the journal's run view (machine tracks) is showing
	gated: false,
	// the live machine
	machineView: false,
	machine: {
		phase: "off", // off | booting | live | stopped | failed
		vm: null,
		term: null,
		reader: null,
		events: [],
		total: 0,
		bootMs: 0,
		bootedAt: 0,
		cols: 0,
		rows: 0,
		options: { distro: "alpine", memory: 1024 },
		hasTrace: false,
		error: null,
		traceTimer: 0,
		renderTimer: 0,
		upTimer: 0,
	},
};

const NUM = (n) => Number(n ?? 0).toLocaleString("en-US");
const traceTime = (ms) =>
	ms < 1000 ? `${ms.toFixed(2)}ms` : ms < 10_000 ? `${(ms / 1000).toFixed(2)}s` : `${(ms / 1000).toFixed(1)}s`;
const guestLabel = (ms) => `${(ms / 1000).toFixed(2)} s`;

// The errno names the kernel policy rules carry (mirrors src/trap.mjs).
const ERRNO = {
	1: "EPERM", 2: "ENOENT", 5: "EIO", 8: "ENOEXEC", 9: "EBADF", 13: "EACCES",
	17: "EEXIST", 20: "ENOTDIR", 21: "EISDIR", 22: "EINVAL", 28: "ENOSPC", 30: "EROFS", 38: "ENOSYS",
};
const errnoName = (nr) => ERRNO[nr] ?? String(nr);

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
		const [artifactsResponse, journalsResponse] = await Promise.all([
			fetch("/api/artifacts"),
			fetch("/api/journals").catch(() => null),
		]);
		const data = await artifactsResponse.json();
		if (!artifactsResponse.ok) throw new Error(data.error ?? `HTTP ${artifactsResponse.status}`);
		state.artifacts = data.artifacts;
		state.server = data;
		if (journalsResponse?.ok) {
			const journalsData = await journalsResponse.json();
			state.journals = journalsData.journals ?? [];
		} else {
			state.journals = [];
		}
		renderArtifacts();
		renderJournals();
		const keepJournal = state.journal && state.journals.find((journal) => journal.id === state.journal.id);
		const keep = state.info && data.artifacts.find((artifact) => artifact.id === state.info.id);
		if (state.machineView) {
			renderMachineHead();
			updateMachineStatus();
		} else if (keepJournal) await selectJournal(keepJournal.id, { silent: true });
		else if (keep) await select(keep.id, { silent: true });
		else if (data.artifacts.length) await select(data.artifacts[0].id, { silent: true });
		else clearSelection();
		const chunks = await state.cache.stats();
		setStatus(
			`${data.artifacts.length} artifact${data.artifacts.length === 1 ? "" : "s"}` +
				` · ${state.journals.length} journal${state.journals.length === 1 ? "" : "s"} in ${data.target}` +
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
				header.chaos ? node("span", { class: "tag bad", text: `chaos ${header.chaos.outcome}` }) : null,
				info.issues?.length ? node("span", { class: "tag bad", text: "incomplete" }) : null,
			),
		);
		list.append(card);
	}
	markSelected();
}

function renderJournals() {
	const list = $("journals");
	list.replaceChildren();
	for (const journal of state.journals) {
		list.append(
			node(
				"button",
				{ class: "card", "data-id": journal.id, onclick: () => selectJournal(journal.id) },
				node("span", { class: "card-name", text: journal.id }),
				node("span", {
					class: "card-meta",
					text: `${NUM(journal.events)} records · ${journal.checkpoints.length} checkpoints`,
				}),
			),
		);
	}
	$("journals-empty").hidden = state.journals.length > 0;
	$("journals-hint").hidden = state.journals.length > 0;
	markSelected();
}

function markSelected() {
	for (const card of $("artifacts").children) card.classList.toggle("selected", card.dataset.id === state.info?.id);
	for (const card of $("journals").children)
		card.classList.toggle("selected", card.dataset.id === state.journal?.id);
	updateMachineCard();
}

function clearSelection() {
	state.info = null;
	exitJournalMode();
	hideMachineView();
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
	exitJournalMode();
	hideMachineView();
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
			.concat(header.policy?.length ? [node("span", { class: "chip warn", text: `policy ${header.policy.length}` })] : [])
			.concat(header.chaos ? [node("span", { class: "chip bad", text: `chaos ${header.chaos.outcome}` })] : [])
			.concat(info.issues?.length ? [node("span", { class: "chip bad", text: "incomplete" })] : []),
	);
	state.gated = (header.policy?.length ?? 0) > 0;
	renderPolicy(header.policy ?? []);

	const facts = [
		["kernel", header.kernel?.source === "bundled" ? `${header.kernel.release} (bundled)` : `${header.kernel?.release} (${header.kernel?.source})`],
		["memory", memoryMiB(info) ? `${memoryMiB(info)} MiB · ${info.facts?.cpus ?? header.cpus ?? 1} cpu` : `recorded in the snapshot · ${info.facts?.cpus ?? header.cpus ?? 1} cpu`],
		["snapshot", `${fmt.bytes(header.snapshot?.bytes ?? 0)} ${header.snapshot?.storage === "inline" ? "inline" : `in ${info.chunks?.length ?? 0} chunks`}`],
		["artifact", `${fmt.bytes(info.bytes)} on disk`],
		["created", header.created ? new Date(header.created).toLocaleString() : "?"],
	];
	if (header.setup) facts.push(["setup", header.setup]);
	if (header.chaos) {
		facts.push(["chaos", `${header.chaos.outcome}${header.chaos.fault?.text ? ` · ${header.chaos.fault.text}` : ""}`]);
		if (header.chaos.target) facts.push(["target", `${header.chaos.target.name}${header.chaos.target.path ? `:${header.chaos.target.path}` : ""}`]);
		if (header.chaos.check?.command) facts.push(["check", header.chaos.check.command]);
	}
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


/* ── journals: recorded runs, checkpoints, replay ────────────────────────── */

let artifactCommand = null;

function exitJournalMode() {
	if (!state.journal) return;
	state.replay?.vm?.stop().catch(() => {});
	state.journal = null;
	state.checkpoint = null;
	state.replay = null;
	state.run = false;
	document.body.classList.remove("journal", "no-trace");
	$("replay-pane").hidden = true;
	$("replay-lane").replaceChildren();
	$("findings-pane").hidden = true;
	$("findings-lane").replaceChildren();
	$("back").hidden = true;
	$("checkpoint").hidden = true;
	$("replay").hidden = true;
	$("policy").hidden = true;
	$("procs").replaceChildren();
	$("command").closest(".cmd")?.classList.remove("ro");
	$("command").readOnly = false;
	if (artifactCommand !== null) {
		$("command").value = artifactCommand;
		artifactCommand = null;
	}
	const row = document.querySelector(".ruler-row");
	row.hidden = false;
	row.querySelector(".gutter").textContent = "tracks";
	state.gated = false;
}

function renderPolicy(rules) {
	const box = $("policy");
	box.replaceChildren();
	box.hidden = !rules.length;
	if (!rules.length) return;
	box.append(node("span", { class: "lbl", text: "policy" }));
	for (const rule of rules) {
		const call = rule.nr === -1 ? "any" : syscallName(rule.nr);
		const target = rule.to ?? errnoName(rule.err);
		box.append(
			node(
				"span",
				{ class: "rule" },
				node("span", { class: "call", text: call }),
				rule.path ? node("span", { text: `:${rule.path}` }) : null,
				node("span", { class: "arrow", text: "->" }),
				node("span", { class: rule.to ? "to" : "err", text: target }),
			),
		);
	}
}

function updateRuler(journal) {
	const row = document.querySelector(".ruler-row");
	row.hidden = !journal.events;
	if (!journal.events) return;
	row.querySelector(".gutter").textContent = "journal";
	const spans = document.querySelectorAll("#ruler span");
	spans.forEach((span, at) => {
		const records = Math.round((journal.events * at) / (spans.length - 1));
		span.textContent = at === spans.length - 1 ? `${NUM(records)} records` : NUM(records);
	});
}

function updateCheckpointFrom() {
	const cp = state.checkpoint;
	const box = $("checkpoint");
	if (!cp) {
		box.replaceChildren(node("span", { class: "k", text: "from" }), node("span", { class: "dim", text: "no checkpoint" }));
		return;
	}
	box.replaceChildren(
		node("span", { class: "k", text: "from" }),
		node("b", { text: `#${cp.index}` }),
		node("span", { class: "dim", text: `${NUM(cp.events)} records · guest ${guestLabel(cp.guestMs)}` }),
	);
}

function renderCheckpoints() {
	const journal = state.journal;
	const list = $("machines");
	list.replaceChildren();
	if (!journal) return;
	const total = journal.events || 1;
	const selected = state.checkpoint?.index ?? null;
	const lane = node("div", { class: "cp-lane" }, node("div", { class: "cp-spine" }));
	let previous = null;
	for (const cp of journal.checkpoints) {
		const close = previous !== null && (cp.events - previous) / total < 0.022;
		previous = cp.events;
		lane.append(
			node(
				"button",
				{
					class: `cp${cp.index === selected ? " sel" : ""}${close ? " alt" : ""}${cp.break ? " brk" : ""}`,
					style: `left:${(cp.events / total) * 100}%`,
					"data-cp": String(cp.index),
					title: cp.break ? `break ${cp.break}` : "",
					"aria-label": `checkpoint ${cp.index}, ${NUM(cp.events)} records${cp.break ? `, break ${cp.break}` : ""}`,
					onclick: () => selectCheckpoint(cp.index),
				},
				node("span", { class: "lab", text: `#${cp.index}` }),
				node("i", { class: "tick" }),
				node("span", { class: "num", text: NUM(cp.events) }),
			),
		);
	}
	if (!journal.checkpoints.length)
		lane.append(node("span", { class: "cp-note", text: "no checkpoints in this journal" }));
	list.append(
		node(
			"div",
			{ class: "cp-row" },
			node(
				"div",
				{ class: "cp-gutter" },
				node("b", { text: String(journal.checkpoints.length) }),
				node("span", { text: "checkpoints" }),
			),
			lane,
		),
	);
	const cp = state.checkpoint;
	if (cp) {
		list.append(
			node(
				"div",
				{ class: "cp-detail" },
				node("span", { class: "idx", text: `#${cp.index}` }),
				node(
					"div",
					{ class: "cp-facts" },
					node("b", { text: `${NUM(cp.events)} records` }),
					node("span", { class: "d", text: "·" }),
					node("span", { text: `guest ${guestLabel(cp.guestMs)}` }),
					node("span", { class: "d", text: "·" }),
					node("span", { text: fmt.bytes(cp.bytes) }),
					...(cp.break
						? [
								node("span", { class: "d", text: "·" }),
								node(
									"span",
									{ class: "brk" },
									node("span", { class: "k", text: "break" }),
									node("b", { text: cp.break }),
								),
							]
						: []),
					node("span", { class: "d", text: "·" }),
					node("span", { class: "dim", text: cp.artifact ?? "" }),
				),
			),
		);
	} else {
		list.append(
			node(
				"div",
				{ class: "cp-detail" },
				node("span", { class: "idx", text: "—" }),
				node("div", { class: "cp-facts dim", text: "no checkpoint to restore" }),
			),
		);
	}
	updateCheckpointFrom();
}

function selectCheckpoint(index) {
	if (state.replay?.running) return;
	const cp = state.journal?.checkpoints.find((entry) => entry.index === index);
	if (!cp) return;
	state.checkpoint = cp;
	renderCheckpoints();
	renderReplay();
	updateControls();
}

async function selectJournal(id, { silent = false } = {}) {
	const journal = state.journals.find((entry) => entry.id === id);
	if (!journal) return;
	hideMachineView();
	if (!state.journal && artifactCommand === null) artifactCommand = $("command").value;
	const keepCheckpoint = state.journal?.id === journal.id ? state.checkpoint?.index : null;
	state.journal = journal;
	state.info = null;
	state.checkpoint =
		journal.checkpoints.find((entry) => entry.index === keepCheckpoint) ?? journal.checkpoints[0] ?? null;
	state.replay = null;
	state.run = false;
	state.gated = false;
	markSelected();
	document.body.classList.add("journal");
	document.body.classList.toggle("no-trace", !journal.trace?.records);
	$("empty").hidden = true;
	$("detail").hidden = false;
	$("controls").hidden = false;
	$("budget").hidden = true;
	$("policy").hidden = true;
	$("detail-name").textContent = journal.name ?? journal.id;
	const chips = [
		node("span", { class: "chip accent", text: "journal" }),
		node("span", { class: "chip", text: journal.kernel?.release ?? "?" }),
	];
	if (journal.result)
		chips.push(
			node("span", {
				class: `chip ${journal.result.exitCode === 0 ? "good" : "bad"}`,
				text: `exit ${journal.result.exitCode ?? "?"}`,
			}),
		);
	else chips.push(node("span", { class: "chip", text: "no result" }));
	$("detail-chips").replaceChildren(...chips);
	const breaks = [...new Set(journal.checkpoints.map((checkpoint) => checkpoint.break).filter(Boolean))];
	const facts = [
		[
			"kernel",
			journal.kernel?.source ? `${journal.kernel.release} (${journal.kernel.source})` : journal.kernel?.release ?? "?",
		],
		["memory", journal.memory ? `${journal.memory} MiB · ${journal.cpus ?? 1} cpu` : "?"],
		["created", journal.created ? new Date(journal.created).toLocaleString() : "?"],
		["events", `${NUM(journal.events)} records${journal.dropped ? ` · ${NUM(journal.dropped)} dropped` : ""}`],
		...(breaks.length ? [["breaks", breaks.join(", ")]] : []),
		[
			"trace",
			journal.trace?.records ? `${NUM(journal.trace.records)} records · ${fmt.bytes(journal.trace.bytes)}` : "none",
		],
	];
	$("detail-facts").replaceChildren(
		...facts.flatMap(([key, value]) => [node("dt", { text: key }), node("dd", { text: value })]),
	);
	$("command").value = journal.command ?? "";
	$("command").readOnly = true;
	$("command").closest(".cmd")?.classList.add("ro");
	$("back").hidden = true;
	$("replay").hidden = false;
	$("checkpoint").hidden = false;
	renderCheckpoints();
	renderReplay();
	renderFindings(journal);
	$("loadbar").hidden = true;
	resetTimeline();
	updateRuler(journal);
	updateControls();
	if (!silent)
		setStatus(
			`${journal.id} · ${journal.checkpoints.length} checkpoint${journal.checkpoints.length === 1 ? "" : "s"}` +
				` · ${NUM(journal.events)} records · ${journal.trace?.records ? `${NUM(journal.trace.records)} trace records` : "no trace"}`,
		);
	if (journal.trace?.records) {
		$("trace").hidden = false;
		await loadJournalTrace(journal);
	} else {
		$("trace").hidden = true;
	}
}

function renderFindings(journal) {
	const pane = $("findings-pane");
	const lane = $("findings-lane");
	lane.replaceChildren();
	if (!journal.chaos?.findings?.length) {
		pane.hidden = true;
		return;
	}
	pane.hidden = false;
	lane.append(
		node(
			"div",
			{ class: "findings-head" },
			node("b", { text: `${journal.chaos.findings.length} finding${journal.chaos.findings.length === 1 ? "" : "s"}` }),
			node("span", {
				class: "dim",
				text: `${journal.chaos.summary?.crash ?? 0} crash · ${journal.chaos.summary?.corrupt ?? 0} corrupt · ${journal.chaos.summary?.survived ?? 0} survived`,
			}),
		),
	);
	for (const finding of journal.chaos.findings) {
		const target = finding.target?.path || finding.target?.fdPath || finding.target?.name || "?";
		lane.append(
			node(
				"div",
				{ class: `finding ${finding.outcome}` },
				node("span", { class: "id", text: `#${finding.id}` }),
				node("span", { class: "call", text: target }),
				node("span", { class: "fault", text: finding.fault?.text ?? "" }),
				node("span", { class: "outcome", text: finding.outcome }),
				node("button", {
					class: "ghost",
					text: "open live",
					onclick: () => void openFinding(finding),
				}),
			),
		);
	}
}

async function openFinding(finding) {
	const journal = state.journal;
	if (!journal) return;
	await select(finding.artifactId, { silent: true });
	if (!state.info || state.info.id !== finding.artifactId) {
		showBanner(`finding ${finding.id} is not in the artifact list; restart armory serve`);
		return;
	}
	$("command").value = finding.check?.command ?? journal.command ?? "";
	$("count").value = "1";
	$("count-out").textContent = "1";
	updateBudget();
	void fire();
}

async function fetchJournalTrace(journal) {
	if (state.journalTraces.has(journal.id)) return state.journalTraces.get(journal.id);
	const response = await fetch(`/api/journals/${encodeURIComponent(journal.id)}/trace?limit=100000`);
	const data = await response.json();
	if (!response.ok) throw new Error(data.error ?? `HTTP ${response.status}`);
	const entry = { records: data.records ?? [], total: data.total ?? data.records?.length ?? 0 };
	state.journalTraces.set(journal.id, entry);
	return entry;
}

async function loadJournalTrace(journal) {
	$("trace-count").textContent = `loading ${NUM(journal.trace.records)} records`;
	$("trace-bars").replaceChildren();
	$("procs").replaceChildren();
	$("events").replaceChildren(
		node("li", { class: "more", text: `loading trace · ${NUM(journal.trace.records)} records from the journal` }),
	);
	try {
		const entry = await fetchJournalTrace(journal);
		renderTrace(entry.records, { total: entry.total, procs: true });
	} catch (error) {
		showBanner(`trace: ${error?.message ?? error}`);
	}
}

async function ensureCheckpointSnapshot(journal, checkpoint) {
	const key = `${journal.id}:${checkpoint.index}`;
	if (state.checkpointSnapshots.has(key)) return state.checkpointSnapshots.get(key);
	const response = await fetch(`/api/journals/${encodeURIComponent(journal.id)}/checkpoints/${checkpoint.index}/snapshot`);
	if (!response.ok) {
		const data = await response.json().catch(() => ({}));
		throw new Error(data.error ?? `snapshot: HTTP ${response.status}`);
	}
	const bytes = new Uint8Array(await response.arrayBuffer());
	state.checkpointSnapshots.set(key, bytes);
	return bytes;
}

async function fireCheckpoint() {
	const journal = state.journal;
	const checkpoint = state.checkpoint;
	if (!journal || !checkpoint || state.firing || state.replay?.running) return;
	if (!journal.command) {
		showBanner("this journal has no recorded command");
		return;
	}
	showBanner("");
	state.firing = true;
	state.run = true;
	$("replay-pane").hidden = true;
	updateControls();
	const count = Number($("count").value);
	const wallStart = performance.now();
	resetTimeline();
	$("machines").replaceChildren();
	const cards = Array.from({ length: count }, (_, index) => {
		const card = machineCard(index);
		$("machines").append(card.node);
		return card;
	});
	$("detail-chips").replaceChildren(
		node("span", { class: "chip accent", text: "journal" }),
		node("span", { class: "chip", text: journal.kernel?.release ?? "?" }),
		node("span", { class: "chip accent", text: `from #${checkpoint.index}` }),
	);
	$("detail-facts").replaceChildren(
		...[
			[
				"kernel",
				journal.kernel?.source
					? `${journal.kernel.release} (${journal.kernel.source})`
					: journal.kernel?.release ?? "?",
			],
			["memory", journal.memory ? `${journal.memory} MiB · ${journal.cpus ?? 1} cpu` : "?"],
			["checkpoint", `#${checkpoint.index} · ${NUM(checkpoint.events)} records`],
			...(checkpoint.break ? [["break", checkpoint.break]] : []),
			["guest", guestLabel(checkpoint.guestMs)],
			["snapshot", fmt.bytes(checkpoint.bytes)],
			["command", "recorded · read-only"],
		].flatMap(([key, value]) => [node("dt", { text: key }), node("dd", { text: value })]),
	);
	updateCheckpointFrom();
	$("back").hidden = false;
	try {
		const bytes = await ensureCheckpointSnapshot(journal, checkpoint);
		const snapshot = decodeSnapshot(bytes);
		state.timeline.totals = new Array(cards.length).fill(0);
		state.timeline.start = 0;
		layoutTimeline();
		for (const card of cards) card.start();
		const runs = await Promise.all(
			cards.map((card, index) =>
				runMachine({ card, index, snapshot, info: { kernelUrl: journal.kernelUrl }, command: journal.command }),
			),
		);
		const wall = performance.now() - wallStart;
		state.timeline.wall = wall;
		layoutTimeline();
		const failed = runs.filter((run) => run.error || run.exitCode !== 0);
		const restores = runs.filter((run) => run.restoreMs).map((run) => run.restoreMs);
		const range = restores.length ? `${fmt.ms(Math.min(...restores))}–${fmt.ms(Math.max(...restores))} restore` : "";
		setStatus(
			`${count} machine${count === 1 ? "" : "s"} in ${fmt.ms(wall)} · from checkpoint #${checkpoint.index}` +
				`${range ? ` · ${range}` : ""} · ${failed.length ? `${failed.length} failed` : "all green"}`,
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

function backToCheckpoints() {
	if (!state.journal) return;
	void selectJournal(state.journal.id, { silent: true });
}

function compareTrace(recorded, events) {
	const keep = (event) =>
		event.kind === "enter" &&
		event.comm !== "kwtty" &&
		event.comm !== "kwhotplug" &&
		event.comm !== "busybox";
	const shape = (event) => `${event.nr}:${event.name ?? ""}:${event.comm}`;
	const before = recorded.filter(keep);
	const after = events.filter(keep);

	// The replay's reader attaches a moment after the restore, so its trace can
	// start a few calls earlier or later than the checkpoint's. Compare at the
	// best small shift and report it, as `armory replay` does.
	let best = { offset: 0, compared: 0, matched: 0 };
	for (let offset = -512; offset <= 512; offset++) {
		let compared = 0;
		let matched = 0;
		for (let i = 0; i < before.length; i++) {
			const j = i + offset;
			if (j < 0 || j >= after.length) continue;
			compared++;
			if (shape(before[i]) === shape(after[j])) matched++;
		}
		if (compared && matched > best.matched) best = { offset, compared, matched };
	}
	const diverged = [];
	for (let i = 0; i < before.length && diverged.length < 10; i++) {
		const j = i + best.offset;
		if (j < 0 || j >= after.length) continue;
		if (shape(before[i]) !== shape(after[j])) diverged.push({ at: i, expected: shape(before[i]), got: shape(after[j]) });
	}
	// The order can shift on an SMP kernel: also count the same call shapes in
	// any order, as `armory replay` does.
	const counts = new Map();
	for (const event of before) counts.set(shape(event), (counts.get(shape(event)) ?? 0) + 1);
	let shapeMatched = 0;
	for (const event of after) {
		const key = shape(event);
		const count = counts.get(key) ?? 0;
		if (count > 0) {
			shapeMatched++;
			counts.set(key, count - 1);
		}
	}
	const shapeCompared = Math.max(before.length, after.length);
	return {
		compared: best.compared,
		matched: best.matched,
		offset: best.offset,
		recorded: before.length,
		replayed: after.length,
		diverged,
		shape: { compared: shapeCompared, matched: shapeMatched, ratio: shapeCompared ? shapeMatched / shapeCompared : 1 },
	};
}

async function replayCheckpoint() {
	const journal = state.journal;
	const checkpoint = state.checkpoint;
	if (!journal || !checkpoint || state.replay?.running || state.firing) return;
	if (!journal.command) {
		showBanner("this journal has no recorded command");
		return;
	}
	const token = {};
	state.replay = { running: true, token, vm: null };
	renderReplay();
	updateControls();
	const started = performance.now();
	try {
		const trace = await fetchJournalTrace(journal);
		const recorded = (trace.records ?? []).slice(checkpoint.events);
		const bytes = await ensureCheckpointSnapshot(journal, checkpoint);
		const snapshot = decodeSnapshot(bytes);
		const vm = await createKernel({
			restore: snapshot,
			worker: false,
			...(journal.kernelUrl ? { kernel: journal.kernelUrl } : {}),
		});
		state.replay.vm = vm;
		const reader = attachTrace(vm);
		const events = [];
		const timer = setInterval(() => events.push(...reader.drain()), 5);
		let result;
		try {
			result = await vm.exec("sh", ["-c", journal.command], { timeout: 300000 });
			events.push(...reader.drain());
		} finally {
			clearInterval(timer);
			reader.close();
			await vm.stop().catch(() => {});
		}
		const match = compareTrace(recorded, events);
		const elapsed = performance.now() - started;
		state.replays.set(`${journal.id}:${checkpoint.index}`, { match, result, ms: elapsed });
		setStatus(
			`${journal.id} · replay #${checkpoint.index} · ${NUM(match.shape?.matched ?? match.matched)}/${NUM(match.shape?.compared ?? match.compared)} calls match` +
				`${match.recorded !== match.replayed ? ` · recorded ${NUM(match.recorded)}, replayed ${NUM(match.replayed)}` : ""}` +
				` · ${(elapsed / 1000).toFixed(1)} s`,
		);
	} catch (error) {
		showBanner(`replay: ${error?.message ?? error}`);
	} finally {
		if (state.replay?.token === token) state.replay = null;
		renderReplay();
		updateControls();
	}
}

function renderReplay() {
	const pane = $("replay-pane");
	const journal = state.journal;
	const checkpoint = state.checkpoint;
	if (!journal || !checkpoint) {
		pane.hidden = true;
		$("replay-lane").replaceChildren();
		return;
	}
	const running = state.replay?.running;
	const stored = state.replays.get(`${journal.id}:${checkpoint.index}`);
	if (!running && !stored) {
		pane.hidden = true;
		$("replay-lane").replaceChildren();
		return;
	}
	pane.hidden = false;
	const lane = $("replay-lane");
	if (running) {
		lane.replaceChildren(
			node(
				"div",
				{ class: "match" },
				node("b", { class: "run", text: "replay running" }),
				node("span", {
					class: "dim",
					text: `from checkpoint #${checkpoint.index} · restoring the snapshot · comparing after the command`,
				}),
			),
		);
		return;
	}
	const { match, result, ms } = stored;
	const exit = result?.exitCode ?? result?.signal ?? "?";
	const seconds = `${(ms / 1000).toFixed(1)} s`;
	if (!match) {
		lane.replaceChildren(
			node(
				"div",
				{ class: "match" },
				node("b", { class: "bad", text: "no recorded trace" }),
				node("span", {
					class: "dim",
					text: `the replay from #${checkpoint.index} exited ${exit} in ${seconds} · nothing to compare`,
				}),
			),
		);
		return;
	}
	const shapes = match.shape ?? {
		compared: match.compared,
		matched: match.matched,
		ratio: match.compared ? match.matched / match.compared : 0,
	};
	const ok = shapes.compared > 0 && shapes.ratio >= 0.9;
	const pct = (shapes.ratio * 100).toFixed(1);
	if (match.compared === 0) {
		lane.replaceChildren(
			node(
				"div",
				{ class: "match" },
				node("b", { text: "replayed" }),
				node("span", {
					class: "dim",
					text: `no calls in the recorded trace after #${checkpoint.index} · replayed ${NUM(match.replayed)} · exit ${exit} · ${seconds}`,
				}),
			),
		);
		return;
	}
	lane.replaceChildren(
		node(
			"div",
			{ class: "match" },
			node("b", { class: ok ? "ok" : "bad", text: ok ? "matched" : "diverged" }),
			node(
				"span",
				{},
				node("span", { class: "num", text: `${NUM(shapes.matched)}/${NUM(shapes.compared)}` }),
				document.createTextNode(" calls"),
				ok ? null : document.createTextNode(" matched "),
				node("span", { class: "pct", text: `(${pct}%)` }),
			),
			node("span", {
				class: "dim",
				text:
					`recorded ${NUM(match.recorded)} · replayed ${NUM(match.replayed)}` +
					`${match.offset ? ` · aligned ${match.offset > 0 ? "+" : ""}${match.offset}` : ""}` +
					` · exit ${exit} · ${seconds}${ok && match.recorded === match.replayed ? " · no divergences" : ""}`,
			}),
		),
	);
	if (!ok && match.diverged.length) {
		const dv = node(
			"div",
			{ class: "dv" },
			node(
				"div",
				{ class: "dv-head" },
				node("span", { text: "at" }),
				node("span", { text: "expected" }),
				node("span", { text: "got" }),
			),
		);
		for (const row of match.diverged)
			dv.append(
				node(
					"div",
					{ class: "dv-row" },
					node("span", { class: "at", text: String(row.at) }),
					node("span", { class: "ex", text: row.expected }),
					node("span", { class: "go", text: row.got }),
				),
			);
		lane.append(dv, node("div", { class: "dv-note", text: "nr:name:comm · first divergences in compared-call order" }));
	}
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
	const statusText = node("span", { class: "state-text", text: "queued" });
	const status = node("span", { class: "state" }, statusText, state.gated ? node("span", { class: "gated", text: "gated" }) : null);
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
			statusText.textContent = label;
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
	if (state.firing || !state.info || state.journal) return;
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
	const journalMode = Boolean(state.journal);
	const replaying = Boolean(state.replay?.running);
	$("fire").disabled =
		state.firing || replaying || !(journalMode ? state.checkpoint && state.journal.command : state.info);
	$("stop").disabled = state.live.size === 0 && !replaying;
	$("command").disabled = state.firing;
	$("count").disabled = state.firing || replaying;
	$("replay").hidden = !journalMode;
	$("replay").disabled = !journalMode || !state.checkpoint || replaying || state.firing;
	$("back").hidden = !journalMode || !state.run;
	$("back").disabled = state.firing || replaying;
	$("checkpoint").hidden = !journalMode;
}

async function stopAll() {
	const vms = [...state.live];
	if (state.replay?.vm) vms.push(state.replay.vm);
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

function renderTrace(records, { total = records.length, procs = false, live = false, tail = false } = {}) {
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
		const window = tail ? shown.slice(-400) : shown.slice(0, 400);
		const omitted = shown.length - window.length;
		if (omitted > 0 && tail) list.append(node("li", { class: "more", text: `… ${omitted} earlier` }));
		for (const row of window) {
			list.append(
				node(
					"li",
					{},
					node("span", { class: "t", text: traceTime((row.ts - t0) / 1e6) }),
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
			: procs
				? `${live ? "live · " : ""}${NUM(total)} records · ${NUM(rows.length)} calls`
				: `${rows.length} syscalls · ${records.filter((event) => event.kind === "exit").length} returns`;
		$("events").replaceChildren(list);
		if (omitted > 0 && !tail) $("events").append(node("li", { class: "more", text: `… ${omitted} more` }));
	};
	const procsNode = $("procs");
	if (procs) {
		const byComm = new Map();
		for (const row of rows) byComm.set(row.comm, (byComm.get(row.comm) ?? 0) + 1);
		const rankedComm = [...byComm.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
		procsNode.replaceChildren(
			node("h2", { text: "by process" }),
			...rankedComm.map(([comm, count]) =>
				node(
					"div",
					{ class: "prow" },
					node("span", { text: comm }),
					node("b", { text: NUM(count) }),
				),
			),
		);
	} else {
		procsNode.replaceChildren();
	}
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


/* ── the live machine ────────────────────────────────────────────────────── */

const MACHINE_LINE = 16;

/** The kernel this page can boot: the traced one the journals recorded on,
    else a traced artifact's, else whatever the server serves. */
function machineKernel() {
	const journal = state.journals.find((entry) => entry.kernelUrl);
	if (journal) return { url: journal.kernelUrl, release: journal.kernel?.release ?? "?", traced: true, from: journal.id };
	const traced = state.artifacts.find((artifact) => artifact.kernelUrl && artifact.header?.trace);
	if (traced) return { url: traced.kernelUrl, release: traced.header?.kernel?.release ?? "?", traced: true, from: traced.id };
	const any = state.artifacts.find((artifact) => artifact.kernelUrl);
	if (any) return { url: any.kernelUrl, release: any.header?.kernel?.release ?? "?", traced: false, from: any.id };
	// nothing served: the SDK's own kernel boots, untraced
	return { url: bundledKernelUrl, release: "bundled", traced: false, from: "the sdk" };
}

function clockText(seconds) {
	const h = Math.floor(seconds / 3600);
	const m = Math.floor((seconds % 3600) / 60);
	const s = seconds % 60;
	return `${h > 0 ? `${h}:` : ""}${String(m).padStart(h > 0 ? 2 : 1, "0")}:${String(s).padStart(2, "0")}`;
}

function fitConsole() {
	const el = $("console");
	const rect = el.getBoundingClientRect();
	const style = getComputedStyle(el);
	const padX = parseFloat(style.paddingLeft) + parseFloat(style.paddingRight);
	const padY = parseFloat(style.paddingTop) + parseFloat(style.paddingBottom);
	const probe = document.createElement("span");
	probe.style.cssText = "position:absolute;visibility:hidden;white-space:pre;font:inherit";
	probe.textContent = "0".repeat(100);
	el.append(probe);
	const charW = probe.getBoundingClientRect().width / 100 || 7.2;
	probe.remove();
	return {
		cols: Math.max(20, Math.floor((rect.width - padX) / charW)),
		rows: Math.max(6, Math.floor((rect.height - padY) / MACHINE_LINE)),
	};
}

function updateMachineCard() {
	const card = $("machine-card");
	card.classList.toggle("selected", state.machineView);
	card.classList.toggle("live", state.machine.phase === "live");
}

function renderMachineHead() {
	const m = state.machine;
	const kernel = machineKernel();
	const distro = m.options.distro;
	$("detail-name").textContent = "machine";
	const phase =
		m.phase === "live"
			? node("span", { class: "chip good", text: "live" })
			: m.phase === "booting"
				? node("span", { class: "chip accent", text: "booting" })
				: m.phase === "stopped"
					? node("span", { class: "chip", text: "stopped" })
					: m.phase === "failed"
						? node("span", { class: "chip bad", text: "failed" })
						: node("span", { class: "chip", text: "not booted" });
	const chips = [phase, node("span", { class: "chip", text: distro === "none" ? "base shell" : distro })];
	if (kernel) chips.push(node("span", { class: "chip", text: kernel.release }));
	$("detail-chips").replaceChildren(...chips);
	const facts = [
		["distro", distro === "none" ? "none · base shell" : distro],
		["memory", `${m.options.memory} MiB`],
		["kernel", kernel ? `${kernel.release} (${kernel.traced ? "traced" : "bundled"})` : "no served kernel"],
	];
	if (m.cols) facts.push(["console", `${m.cols}×${m.rows}`]);
	if (m.bootMs) facts.push(["boot", fmt.ms(m.bootMs)]);
	if (m.hasTrace) facts.push(["trace", m.total ? `${NUM(m.total)} records` : "waiting"]);
	$("detail-facts").replaceChildren(
		...facts.flatMap(([key, value]) => [node("dt", { text: key }), node("dd", { text: value })]),
	);
	const busy = m.phase === "booting";
	const live = m.phase === "live";
	$("boot-distro").disabled = busy || live;
	$("boot-memory").disabled = busy || live;
	$("boot").hidden = live;
	$("boot").disabled = busy || !kernel;
	$("boot").textContent = busy ? "booting…" : "boot";
	$("reboot").hidden = !live;
	$("shutdown").hidden = !(live || busy);
	$("shutdown").disabled = busy;
	$("console-state").textContent = m.phase;
	$("console-empty").hidden = Boolean(m.term);
	updateMachineCard();
}

function updateMachineStatus() {
	if (!state.machineView) return;
	const m = state.machine;
	const kernel = machineKernel();
	if (m.phase === "live") {
		const seconds = Math.max(0, Math.floor((performance.now() - m.bootedAt) / 1000));
		setStatus(
			`machine · ${m.options.distro === "none" ? "base shell" : m.options.distro} · ${m.options.memory} MiB` +
				` · up ${clockText(seconds)} · ${NUM(m.total)} trace records · click the console to type`,
		);
		return;
	}
	if (m.phase === "booting") return setStatus(`machine · booting ${m.options.distro} · ${m.options.memory} MiB`);
	if (m.phase === "stopped") return setStatus(`machine · stopped · ${m.options.distro} · ${m.options.memory} MiB`);
	if (m.phase === "failed") return setStatus(`machine · boot failed · ${m.error ?? ""}`, "bad");
	setStatus(
		kernel ? `machine · not booted · ${kernel.release} served by ${kernel.from}` : "machine · no served kernel",
	);
}

function selectMachine() {
	exitJournalMode();
	state.machineView = true;
	state.info = null;
	state.journal = null;
	document.body.classList.add("machine");
	$("tracks").hidden = true;
	$("machine-canvas").hidden = false;
	$("detail").hidden = false;
	$("controls").hidden = true;
	$("machine-bar").hidden = false;
	$("budget").hidden = true;
	$("replay-pane").hidden = true;
	$("back").hidden = true;
	$("checkpoint").hidden = true;
	$("policy").hidden = true;
	$("empty").hidden = true;
	markSelected();
	const m = state.machine;
	$("trace").hidden = !(m.hasTrace && m.events.length);
	if (m.hasTrace && m.events.length && state.machineView) renderMachineTrace();
	if (m.phase === "live") {
		const fit = fitConsole();
		if (fit.cols !== m.cols || fit.rows !== m.rows) resizeMachine(fit);
		$("console").focus();
	}
	renderMachineHead();
	updateMachineStatus();
}

function hideMachineView() {
	if (!state.machineView) return;
	state.machineView = false;
	document.body.classList.remove("machine");
	$("machine-canvas").hidden = true;
	$("machine-bar").hidden = true;
	$("tracks").hidden = false;
	$("console").blur();
	updateMachineCard();
}

function resizeMachine(fit) {
	const m = state.machine;
	if (!m.term) return;
	m.term.resize(fit.cols, fit.rows);
	m.cols = fit.cols;
	m.rows = fit.rows;
	try {
		m.vm?.resize?.(fit.cols, fit.rows);
	} catch {}
	$("console").scrollTop = $("console").scrollHeight;
	renderMachineHead();
	updateMachineStatus();
}

async function bootMachine() {
	const m = state.machine;
	if (m.phase === "booting" || m.phase === "live" || !state.machineView) return;
	const kernel = machineKernel();
	if (!kernel) {
		showBanner("no served kernel: keep an artifact or journal in the served directory, then refresh");
		return;
	}
	const distro = $("boot-distro").value;
	const memory = Number($("boot-memory").value);
	m.options = { distro, memory };
	m.phase = "booting";
	m.error = null;
	m.events = [];
	m.total = 0;
	m.hasTrace = false;
	m.bootMs = 0;
	showBanner("");
	const fit = fitConsole();
	if (!m.term) {
		m.term = new Terminal($("console"), {
			cols: fit.cols,
			rows: fit.rows,
			onData: (data) => state.machine.vm?.write(data),
			onLeave: () => $("console").blur(),
		});
	} else {
		m.term.reset(fit.cols, fit.rows);
	}
	m.term.live = false;
	m.cols = fit.cols;
	m.rows = fit.rows;
	$("console-empty").hidden = true;
	$("trace").hidden = true;
	renderMachineHead();
	updateMachineStatus();
	const started = performance.now();
	try {
		const vm = await createKernel({
			kernel: kernel.url,
			...(distro !== "none" ? { distro: `/distro/${distro}` } : {}),
			memoryMiB: memory,
			consoleSize: { cols: m.cols, rows: m.rows },
			onOutput: (bytes) => m.term?.write(bytes),
		});
		m.vm = vm;
		m.bootMs = performance.now() - started;
		m.bootedAt = performance.now();
		m.phase = "live";
		m.term.live = true;
		vm.exited.then(() => {
			if (state.machine.vm === vm) onMachineExit();
		}, () => {});
		try {
			m.reader = attachTrace(vm);
			m.hasTrace = true;
			$("trace").hidden = false;
			requestAnimationFrame(() => {
				if (!state.machineView) return;
				const fit = fitConsole();
				if (fit.cols !== m.cols || fit.rows !== m.rows) resizeMachine(fit);
				$("console").scrollTop = $("console").scrollHeight;
			});
			m.traceTimer = setInterval(() => {
				if (!m.reader) return;
				const batch = m.reader.drain();
				if (!batch.length) return;
				m.events.push(...batch);
				m.total += batch.length;
				if (m.events.length > 20000) m.events.splice(0, m.events.length - 20000);
			}, 120);
			m.renderTimer = setInterval(() => {
				if (state.machineView) renderMachineTrace();
			}, 400);
		} catch {
			m.hasTrace = false;
			$("trace").hidden = true;
		}
		m.upTimer = setInterval(() => {
			if (state.machineView) {
				renderMachineHead();
				updateMachineStatus();
			}
		}, 1000);
		renderMachineHead();
		updateMachineStatus();
		if (state.machineView) $("console").focus();
	} catch (error) {
		m.phase = "failed";
		m.error = error?.message ?? String(error);
		m.vm = null;
		m.term.live = false;
		m.term.write(`\r\n[armory] boot failed: ${m.error}\r\n`);
		showBanner(`boot: ${m.error}`);
		renderMachineHead();
		updateMachineStatus();
	}
}

function onMachineExit() {
	const m = state.machine;
	if (m.phase !== "live") return;
	m.phase = "stopped";
	m.term.live = false;
	clearInterval(m.traceTimer);
	clearInterval(m.renderTimer);
	clearInterval(m.upTimer);
	m.traceTimer = 0;
	m.renderTimer = 0;
	m.upTimer = 0;
	try {
		m.reader?.close();
	} catch {}
	m.reader = null;
	m.vm = null;
	renderMachineHead();
	updateMachineStatus();
	updateMachineCard();
}

async function stopMachine() {
	const m = state.machine;
	if (m.phase === "booting") return;
	if (m.vm) await m.vm.stop().catch(() => {});
	if (m.phase === "live") onMachineExit();
}

async function rebootMachine() {
	const m = state.machine;
	if (m.phase !== "live") return;
	await stopMachine();
	await bootMachine();
}

function renderMachineTrace() {
	const m = state.machine;
	if (!m.hasTrace || !m.events.length) return;
	const list = $("events");
	const top = list.scrollTop;
	const atBottom = top + list.clientHeight >= list.scrollHeight - 24;
	const window = m.events.length > 4000 ? m.events.slice(-4000) : m.events;
	renderTrace(window, { total: m.total, procs: true, live: true, tail: true });
	list.scrollTop = atBottom ? list.scrollHeight : top;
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
	$("fire").onclick = () => (state.journal ? fireCheckpoint() : fire());
	$("replay").onclick = () => replayCheckpoint();
	$("stop").onclick = () => stopAll();
	$("back").onclick = () => backToCheckpoints();
	$("count").oninput = () => {
		$("count-out").textContent = $("count").value;
		updateBudget();
	};
	$("command").onkeydown = (event) => {
		if (event.key === "Enter") {
			if (state.journal) fireCheckpoint();
			else fire();
		}
	};
	$("machine-card").onclick = () => selectMachine();
	$("trace").addEventListener("toggle", () => {
		if (!state.machineView || !state.machine.term) return;
		requestAnimationFrame(() => {
			if (!state.machineView) return;
			resizeMachine(fitConsole());
		});
	});
	$("boot").onclick = () => bootMachine();
	$("reboot").onclick = () => rebootMachine();
	$("shutdown").onclick = () => stopMachine();
	$("boot-distro").onchange = () => {
		state.machine.options.distro = $("boot-distro").value;
		renderMachineHead();
		updateMachineStatus();
	};
	$("boot-memory").onchange = () => {
		state.machine.options.memory = Number($("boot-memory").value);
		renderMachineHead();
		updateMachineStatus();
	};
	let resizeTimer = 0;
	window.addEventListener("resize", () => {
		clearTimeout(resizeTimer);
		resizeTimer = setTimeout(() => {
			if (!state.machineView || !state.machine.term) return;
			const fit = fitConsole();
			if (fit.cols !== state.machine.cols || fit.rows !== state.machine.rows) resizeMachine(fit);
		}, 200);
	});

	updateControls();
	await refresh();
	if (!report.ok) $("fire").disabled = true;

	// A deep link for a demo or a script: ?artifact=rack&count=2&fire=1&command=...
	const params = new URLSearchParams(location.search);
	const wantedJournal = params.get("journal");
	if (wantedJournal) {
		const found = state.journals.find((journal) => journal.id === wantedJournal);
		if (found) await selectJournal(found.id, { silent: true });
		const at = params.get("checkpoint");
		if (found && at !== null) selectCheckpoint(Number(at));
	}
	const wanted = params.get("artifact");
	if (wanted && !wantedJournal) {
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
