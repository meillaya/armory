// A small ANSI terminal for the live machine: a cell grid, cursor moves, SGR
// colours (16, 256 and truecolour), scrollback, the alternate screen, and the
// keyboard — no dependencies and no external fonts. The page's shell is a real
// tty, so the input is written as bytes and the guest echoes it; this class
// only renders what the guest sends and asks the app to write input.

const BG = "#08090b";
const FG = "#dfe3e8";
const LINE = 16;

const PALETTE = [
	"#101215", "#cf5b52", "#4d9f6b", "#c9a24a", "#6fa8e8", "#b07cc6", "#5fa8a8", "#dfe3e8",
	"#5b636d", "#e06c62", "#5fb87e", "#e0b85a", "#8abef2", "#c08fd6", "#6fbcbc", "#f2f5f8",
];

const esc = (text) => text.replace(/[&<>]/g, (c) => (c === "&" ? "&amp;" : c === "<" ? "&lt;" : "&gt;"));
const clamp = (n, lo, hi) => (n < lo ? lo : n > hi ? hi : n);

const blankCell = () => ({ ch: " ", fg: null, bg: null, bold: false, ul: false, inv: false });
const blankRow = (cols) => Array.from({ length: cols }, blankCell);

/* 256-colour palette: 0-15 are the ANSI palette, 16-231 the 6x6x6 cube, 232-255 grey. */
function colour256(index) {
	if (index < 16) return PALETTE[index];
	if (index < 232) {
		const n = index - 16;
		const steps = [0, 95, 135, 175, 215, 255];
		const r = steps[Math.floor(n / 36) % 6];
		const g = steps[Math.floor(n / 6) % 6];
		const b = steps[n % 6];
		return `rgb(${r} ${g} ${b})`;
	}
	const v = 8 + (index - 232) * 10;
	return `rgb(${v} ${v} ${v})`;
}

export class Terminal {
	constructor(el, { cols = 80, rows = 24, onData = null, onLeave = null } = {}) {
		this.el = el;
		this.cols = cols;
		this.rows = rows;
		this.onData = onData;
		this.onLeave = onLeave;
		this.live = false;
		this.decoder = new TextDecoder();
		this.buffer = "";
		this.state = "text";
		this.csi = { params: [], num: "", priv: "" };
		this.fg = null;
		this.bg = null;
		this.bold = false;
		this.ul = false;
		this.inv = false;
		this.cx = 0;
		this.cy = 0;
		this.saved = null;
		this.cursorVisible = true;
		this.appCursor = false;
		this.alt = null;
		this.screen = Array.from({ length: rows }, () => blankRow(cols));
		this.historyEl = document.createElement("div");
		this.historyEl.className = "term-history";
		this.screenEl = document.createElement("div");
		this.screenEl.className = "term-screen";
		el.replaceChildren(this.historyEl, this.screenEl);
		this.raf = 0;
		this.bind();
		this.markDirty();
	}

	/* ── input ─────────────────────────────────────────────────────────────── */

	bind() {
		this.onKeyDown = (event) => this.keyDown(event);
		this.onPaste = (event) => {
			if (!this.live) return;
			const text = event.clipboardData?.getData("text");
			if (!text) return;
			event.preventDefault();
			this.send(text);
		};
		this.onFocusChange = () => this.markDirty();
		this.el.addEventListener("keydown", this.onKeyDown);
		this.el.addEventListener("paste", this.onPaste);
		this.el.addEventListener("focus", this.onFocusChange);
		this.el.addEventListener("blur", this.onFocusChange);
	}

	keyDown(event) {
		if (!this.live) return;
		const ctrl = event.ctrlKey && !event.altKey && !event.metaKey;
		if (ctrl && event.key === "]") {
			event.preventDefault();
			this.onLeave?.();
			return;
		}
		if (ctrl && event.key.length === 1) {
			const code = event.key.toLowerCase().charCodeAt(0) - 96;
			if (code >= 1 && code <= 26) {
				event.preventDefault();
				this.send(String.fromCharCode(code));
				return;
			}
		}
		if (event.metaKey) return;
		let data = null;
		switch (event.key) {
			case "Enter":
				data = "\r";
				break;
			case "Backspace":
				data = "\x7f";
				break;
			case "Tab":
				data = "\t";
				break;
			case "Escape":
				data = "\x1b";
				break;
			case "ArrowUp":
				data = this.appCursor ? "\x1bOA" : "\x1b[A";
				break;
			case "ArrowDown":
				data = this.appCursor ? "\x1bOB" : "\x1b[B";
				break;
			case "ArrowRight":
				data = this.appCursor ? "\x1bOC" : "\x1b[C";
				break;
			case "ArrowLeft":
				data = this.appCursor ? "\x1bOD" : "\x1b[D";
				break;
			case "Home":
				data = "\x1b[H";
				break;
			case "End":
				data = "\x1b[F";
				break;
			case "Insert":
				data = "\x1b[2~";
				break;
			case "Delete":
				data = "\x1b[3~";
				break;
			case "PageUp":
				data = "\x1b[5~";
				break;
			case "PageDown":
				data = "\x1b[6~";
				break;
			default:
				if (event.key.length === 1) data = event.altKey ? `\x1b${event.key}` : event.key;
		}
		if (data === null) return;
		event.preventDefault();
		this.send(data);
	}

	send(data) {
		this.onData?.(data);
	}

	/* ── writing ───────────────────────────────────────────────────────────── */

	write(bytes) {
		this.buffer += this.decoder.decode(bytes, { stream: true });
		this.consume();
		this.markDirty();
	}

	consume() {
		const s = this.buffer;
		let i = 0;
		while (i < s.length) {
			const ch = s[i];
			if (this.state === "text") {
				if (ch === "\x1b") {
					this.state = "esc";
					i++;
					continue;
				}
				const code = ch.charCodeAt(0);
				if (ch === "\r") {
					this.cx = 0;
					i++;
					continue;
				}
				if (ch === "\n") {
					this.lineFeed();
					i++;
					continue;
				}
				if (ch === "\b") {
					this.cx = Math.max(0, this.cx - 1);
					i++;
					continue;
				}
				if (ch === "\t") {
					this.cx = Math.min(this.cols - 1, (this.cx + 8) & ~7);
					i++;
					continue;
				}
				if (code < 0x20 || code === 0x7f) {
					i++;
					continue;
				}
				this.put(ch);
				i++;
				continue;
			}
			if (this.state === "esc") {
				if (ch === "[") {
					this.state = "csi";
					this.csi = { params: [], num: "", priv: "" };
					i++;
					continue;
				}
				if (ch === "]") {
					this.state = "osc";
					i++;
					continue;
				}
				if (ch === "(" || ch === ")" || ch === "*" || ch === "+") {
					this.state = "charset";
					i++;
					continue;
				}
				if (ch === "7") {
					this.saved = { cx: this.cx, cy: this.cy, fg: this.fg, bg: this.bg, bold: this.bold, ul: this.ul, inv: this.inv };
				} else if (ch === "8") {
					if (this.saved) Object.assign(this, this.saved);
				} else if (ch === "M") {
					if (this.cy === 0) this.scrollDown();
					else this.cy--;
				} else if (ch === "D") {
					this.lineFeed();
				} else if (ch === "E") {
					this.cx = 0;
					this.lineFeed();
				} else if (ch === "c") {
					this.clear();
				}
				this.state = "text";
				i++;
				continue;
			}
			if (this.state === "charset") {
				this.state = "text";
				i++;
				continue;
			}
			if (this.state === "osc") {
				if (ch === "\x07") {
					this.state = "text";
					i++;
					continue;
				}
				if (ch === "\x1b" && s[i + 1] === "\\") {
					this.state = "text";
					i += 2;
					continue;
				}
				i++;
				continue;
			}
			if (this.state === "csi") {
				const code = ch.charCodeAt(0);
				if (ch === "?" && !this.csi.params.length && !this.csi.num) {
					this.csi.priv = "?";
					i++;
					continue;
				}
				if (code >= 0x30 && code <= 0x39) {
					this.csi.num += ch;
					i++;
					continue;
				}
				if (ch === ";") {
					this.csi.params.push(this.csi.num ? Number(this.csi.num) : 0);
					this.csi.num = "";
					i++;
					continue;
				}
				if (code >= 0x40 && code <= 0x7e) {
					if (this.csi.num !== "" || this.csi.params.length) this.csi.params.push(Number(this.csi.num || 0));
					this.dispatch(ch);
					this.state = "text";
					this.csi = { params: [], num: "", priv: "" };
					i++;
					continue;
				}
				i++;
				continue;
			}
			i++;
		}
		this.buffer = "";
	}

	put(ch) {
		const cell = this.screen[this.cy][this.cx];
		cell.ch = ch;
		cell.fg = this.fg;
		cell.bg = this.bg;
		cell.bold = this.bold;
		cell.ul = this.ul;
		cell.inv = this.inv;
		this.cx++;
		if (this.cx >= this.cols) {
			this.cx = 0;
			this.lineFeed();
		}
	}

	lineFeed() {
		if (this.cy === this.rows - 1) this.scrollUp();
		else this.cy++;
	}

	scrollDown() {
		this.screen.pop();
		this.screen.unshift(blankRow(this.cols));
	}

	scrollUp() {
		const row = this.screen.shift();
		if (!this.alt) this.pushHistory(row);
		this.screen.push(blankRow(this.cols));
	}

	pushHistory(row) {
		const line = document.createElement("div");
		line.className = "line";
		line.innerHTML = this.renderRow(row, -1);
		this.historyEl.append(line);
		while (this.historyEl.childElementCount > 1500) this.historyEl.firstElementChild.remove();
	}

	/* ── CSI ──────────────────────────────────────────────────────────────── */

	dispatch(final) {
		const params = this.csi.params;
		const n = (index, fallback = 1) => {
			const value = params[index];
			return value === undefined || value === 0 ? fallback : value;
		};
		switch (final) {
			case "A":
				this.cy = Math.max(0, this.cy - n(0));
				break;
			case "B":
				this.cy = Math.min(this.rows - 1, this.cy + n(0));
				break;
			case "C":
				this.cx = Math.min(this.cols - 1, this.cx + n(0));
				break;
			case "D":
				this.cx = Math.max(0, this.cx - n(0));
				break;
			case "E":
				this.cy = Math.min(this.rows - 1, this.cy + n(0));
				this.cx = 0;
				break;
			case "F":
				this.cy = Math.max(0, this.cy - n(0));
				this.cx = 0;
				break;
			case "G":
				this.cx = clamp((params[0] || 1) - 1, 0, this.cols - 1);
				break;
			case "d":
				this.cy = clamp((params[0] || 1) - 1, 0, this.rows - 1);
				break;
			case "H":
			case "f":
				this.cy = clamp((params[0] || 1) - 1, 0, this.rows - 1);
				this.cx = clamp((params[1] || 1) - 1, 0, this.cols - 1);
				break;
			case "J":
				this.eraseDisplay(params[0] ?? 0);
				break;
			case "K":
				this.eraseLine(params[0] ?? 0);
				break;
			case "m":
				this.setSgr(params);
				break;
			case "P": {
				const row = this.screen[this.cy];
				row.splice(this.cx, n(0));
				while (row.length < this.cols) row.push(blankCell());
				break;
			}
			case "X": {
				const row = this.screen[this.cy];
				for (let c = this.cx; c < Math.min(this.cols, this.cx + n(0)); c++) row[c] = blankCell();
				break;
			}
			case "@":
				for (let k = 0; k < n(0); k++) this.screen[this.cy].splice(this.cx, 0, blankCell());
				this.screen[this.cy].length = this.cols;
				break;
			case "L":
				for (let k = 0; k < n(0); k++) {
					this.screen.splice(this.cy, 0, blankRow(this.cols));
					this.screen.pop();
				}
				break;
			case "M":
				for (let k = 0; k < n(0); k++) {
					this.screen.splice(this.cy, 1);
					this.screen.push(blankRow(this.cols));
				}
				break;
			case "h":
				if (this.csi.priv === "?") this.setMode(params, true);
				break;
			case "l":
				if (this.csi.priv === "?") this.setMode(params, false);
				break;
			case "n":
				if (params[0] === 6) this.send(`\x1b[${this.cy + 1};${this.cx + 1}R`);
				else if (params[0] === 5) this.send("\x1b[0n");
				break;
			case "s":
				this.saved = { cx: this.cx, cy: this.cy, fg: this.fg, bg: this.bg, bold: this.bold, ul: this.ul, inv: this.inv };
				break;
			case "u":
				if (this.saved) {
					this.cx = clamp(this.saved.cx, 0, this.cols - 1);
					this.cy = clamp(this.saved.cy, 0, this.rows - 1);
				}
				break;
			default:
				break;
		}
	}

	eraseLine(mode) {
		const row = this.screen[this.cy];
		if (mode === 2) {
			this.screen[this.cy] = blankRow(this.cols);
			return;
		}
		if (mode === 1) {
			for (let c = 0; c <= this.cx; c++) row[c] = blankCell();
		} else {
			for (let c = this.cx; c < this.cols; c++) row[c] = blankCell();
		}
	}

	eraseDisplay(mode) {
		if (mode === 2 || mode === 3) {
			this.screen = Array.from({ length: this.rows }, () => blankRow(this.cols));
			if (mode === 3) this.historyEl.replaceChildren();
			return;
		}
		if (mode === 1) {
			for (let r = 0; r < this.cy; r++) this.screen[r] = blankRow(this.cols);
			this.eraseLine(1);
			return;
		}
		this.eraseLine(0);
		for (let r = this.cy + 1; r < this.rows; r++) this.screen[r] = blankRow(this.cols);
	}

	setMode(params, on) {
		for (const p of params) {
			if (p === 25) this.cursorVisible = on;
			else if (p === 1) this.appCursor = on;
			else if (p === 1049 || p === 47 || p === 1047) {
				if (on && !this.alt) {
					this.alt = { screen: this.screen, cx: this.cx, cy: this.cy };
					this.screen = Array.from({ length: this.rows }, () => blankRow(this.cols));
					this.cx = 0;
					this.cy = 0;
				} else if (!on && this.alt) {
					Object.assign(this, { screen: this.alt.screen, cx: this.alt.cx, cy: this.alt.cy });
					this.alt = null;
				}
			}
		}
	}

	setSgr(params) {
		if (!params.length) {
			this.fg = null;
			this.bg = null;
			this.bold = false;
			this.ul = false;
			this.inv = false;
			return;
		}
		for (let i = 0; i < params.length; i++) {
			const value = params[i];
			if (value === 0) {
				this.fg = null;
				this.bg = null;
				this.bold = false;
				this.ul = false;
				this.inv = false;
			} else if (value === 1) this.bold = true;
			else if (value === 4) this.ul = true;
			else if (value === 7) this.inv = true;
			else if (value === 22) this.bold = false;
			else if (value === 24) this.ul = false;
			else if (value === 27) this.inv = false;
			else if (value >= 30 && value <= 37) this.fg = PALETTE[value - 30];
			else if (value === 39) this.fg = null;
			else if (value >= 40 && value <= 47) this.bg = PALETTE[value - 40];
			else if (value === 49) this.bg = null;
			else if (value >= 90 && value <= 97) this.fg = PALETTE[value - 90 + 8];
			else if (value >= 100 && value <= 107) this.bg = PALETTE[value - 100 + 8];
			else if (value === 38 || value === 48) {
				const mode = params[i + 1];
				if (mode === 5) {
					const colour = colour256(params[i + 2] ?? 0);
					if (value === 38) this.fg = colour;
					else this.bg = colour;
					i += 2;
				} else if (mode === 2) {
					const colour = `rgb(${params[i + 2] ?? 0} ${params[i + 3] ?? 0} ${params[i + 4] ?? 0})`;
					if (value === 38) this.fg = colour;
					else this.bg = colour;
					i += 4;
				}
			}
		}
	}

	/* ── rendering ─────────────────────────────────────────────────────────── */

	styleOf(cell) {
		const css = [];
		if (cell.inv) {
			css.push(`color:${cell.bg ?? BG}`);
			css.push(`background:${cell.fg ?? FG}`);
		} else {
			if (cell.fg) css.push(`color:${cell.fg}`);
			if (cell.bg) css.push(`background:${cell.bg}`);
		}
		if (cell.bold) css.push("font-weight:600");
		if (cell.ul) css.push("text-decoration:underline");
		return css.join(";");
	}

	renderRow(row, withCursorAt) {
		let end = row.length - 1;
		while (end >= 0) {
			const cell = row[end];
			if (cell.ch !== " " || cell.fg || cell.bg || cell.bold || cell.ul || cell.inv) break;
			end--;
		}
		if (withCursorAt >= 0 && withCursorAt < this.cols) end = Math.max(end, withCursorAt);
		if (end < 0) return "";
		const parts = [];
		let run = "";
		let style = null;
		const flush = () => {
			if (!run) return;
			parts.push(style ? `<span style="${style}">${esc(run)}</span>` : esc(run));
			run = "";
		};
		for (let c = 0; c <= end; c++) {
			const cell = row[c];
			if (c === withCursorAt) {
				flush();
				parts.push(`<span class="cur">${esc(cell.ch === " " ? " " : cell.ch)}</span>`);
				style = null;
				continue;
			}
			const next = this.styleOf(cell);
			if (next !== style) {
				flush();
				style = next;
			}
			run += cell.ch;
		}
		flush();
		return parts.join("");
	}

	draw() {
		this.raf = 0;
		const el = this.el;
		const atBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 24;
		const cursorAt = this.cursorVisible ? this.cx : -1;
		const html = [];
		for (let r = 0; r < this.rows; r++) {
			html.push(`<div class="line">${this.renderRow(this.screen[r], r === this.cy ? cursorAt : -1)}</div>`);
		}
		this.screenEl.innerHTML = html.join("");
		if (atBottom) el.scrollTop = el.scrollHeight;
	}

	markDirty() {
		if (this.raf) return;
		this.raf = requestAnimationFrame(() => this.draw());
	}

	clear() {
		this.screen = Array.from({ length: this.rows }, () => blankRow(this.cols));
		this.historyEl.replaceChildren();
		this.cx = 0;
		this.cy = 0;
		this.fg = null;
		this.bg = null;
		this.bold = false;
		this.ul = false;
		this.inv = false;
		this.alt = null;
		this.markDirty();
	}

	resize(cols, rows) {
		if (cols === this.cols && rows === this.rows) return;
		const old = this.screen;
		const screen = Array.from({ length: rows }, () => blankRow(cols));
		const copyRows = Math.min(rows, old.length);
		const copyCols = Math.min(cols, this.cols);
		for (let r = 0; r < copyRows; r++) {
			const src = old[old.length - copyRows + r];
			const dst = screen[rows - copyRows + r];
			for (let c = 0; c < copyCols; c++) dst[c] = { ...src[c] };
		}
		this.screen = screen;
		this.cols = cols;
		this.rows = rows;
		this.cx = Math.min(this.cx, cols - 1);
		this.cy = Math.min(this.cy, rows - 1);
		this.markDirty();
	}

	reset(cols, rows) {
		this.cols = cols;
		this.rows = rows;
		this.clear();
	}

	focus() {
		this.el.focus();
	}

	blur() {
		this.el.blur();
	}

	destroy() {
		cancelAnimationFrame(this.raf);
		this.el.removeEventListener("keydown", this.onKeyDown);
		this.el.removeEventListener("paste", this.onPaste);
		this.el.removeEventListener("focus", this.onFocusChange);
		this.el.removeEventListener("blur", this.onFocusChange);
	}
}

export const TERMINAL_LINE = LINE;
