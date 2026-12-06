// The armory native CLI. Phase 0 surface: `fire` (restore an artifact and run
// a command via the guest console) and the host flags used by the snapshot
// and restore experiments. `record`/`chaos`/`serve` land on top of the same
// `armory-wasm` host.
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use armory_core::artifact::{read_artifact, snapshot_chunks, write_artifact, ArtifactWrite};
use armory_core::chunk::{sha256, ChunkStore};
use armory_core::journal::Journal;
use armory_core::planner::{plan_chaos, Plan, PlanOptions};
use armory_core::report::{
	check_matches, BaselineCheck, BranchResult, BranchRow, ChaosReport, CheckResult, Finding,
	FindingHeader, PlanSummary, ReportBaseline, ReportJournal, Summary,
};
use armory_core::snapshot::Snapshot;
use armory_wasm::{run, BranchSpec, FaultPatch, HostOptions, Session, SnapshotImage};

const HELP: &str = "\
armory native host (Phase 0)

usage:
  armory fire <artifact.armory> [--kernel PATH] [--store DIR] -- <command>
  armory exec <artifact.armory> [--kernel PATH] [--store DIR] -- <command>
  armory chaos <journal-dir> [--list|--json] [--max N] [--at N] [--faults k,k]
               [--paths P]... [--comm NAME] [--all-io] [--strategy S]
               [--run --check CMD [--native] [--parallel N] [--timeout-ms N]]
  armory [host flags]

exec runs the command through the guest's kwtty service (the native vm.exec:
pipes, stdout/stderr, exit status); fire uses the console.

chaos --run executes the planned branches. By default it delegates to the
Node pty host, which resumes recorded points and covers powerloss. --native
runs them in-process in replay mode (five fault kinds; no point resume).

host flags:
  --kernel PATH          Asyncify kernel bundle (default native/artifacts/kwtrace-asyncify.wasm)
  --memory-mib N         guest memory for a fresh boot (default 256)
  --max-switches N       stop after N task switches (default 1200)
  --wall-ms N            stop after N ms of host wall time (0: no budget)
  --input TEXT           console input (the base shell's line editor gets the cursor reply)
  --restore FILE         raw 256 MiB guest-memory image
  --restore-artifact A   restore a .armory artifact's snapshot
  --snapshot FILE        take a stop snapshot at --snapshot-at-switch and write this artifact
  --snapshot-at-switch N raise IRQ 8/11 when the switch count reaches N
  --store DIR            chunk store (default $XDG_CACHE_HOME/armory or ~/.cache/armory)
  --plain                use the original (non-Asyncify) module with sync switch stubs
  --dump                 print the kernel imports/exports and exit
";

fn main() -> Result<()> {
	let args: Vec<String> = env::args().skip(1).collect();
	if args.first().map(String::as_str) == Some("fire") {
		return fire(&args[1..]);
	}
	if args.first().map(String::as_str) == Some("exec") {
		return exec(&args[1..]);
	}
	if args.first().map(String::as_str) == Some("chaos") {
		return chaos(&args[1..]);
	}
	let mut options = HostOptions::default();
	let mut i = 0usize;
	macro_rules! next_value {
		($what:expr) => {{
			let value = args
				.get(i + 1)
				.cloned()
				.with_context(|| format!("{} needs a value", $what))?;
			i += 2;
			value
		}};
	}
	while i < args.len() {
		let flag = args[i].as_str();
		match flag {
			"--help" | "-h" => {
				print!("{HELP}");
				return Ok(());
			}
			"--version" => {
				println!("armory native {}", env!("CARGO_PKG_VERSION"));
				return Ok(());
			}
			"--kernel" => options.kernel = next_value!("--kernel"),
			"--memory-mib" => options.memory_mib = next_value!("--memory-mib").parse()?,
			"--max-switches" => options.max_switches = next_value!("--max-switches").parse()?,
			"--wall-ms" => options.wall_ms = next_value!("--wall-ms").parse()?,
			"--input" => options.input = next_value!("--input"),
			"--restore" => {
				let path = next_value!("--restore");
				options.restore = Some(fs::read(&path).with_context(|| format!("reading {path}"))?);
			}
			"--restore-artifact" => {
				options.restore_artifact = Some(PathBuf::from(next_value!("--restore-artifact")));
			}
			"--snapshot" => options.snapshot = Some(PathBuf::from(next_value!("--snapshot"))),
			"--snapshot-at-switch" => options.snapshot_at_switch = next_value!("--snapshot-at-switch").parse()?,
			"--store" => options.store_path = PathBuf::from(next_value!("--store")),
			"--plain" => {
				options.plain = true;
				i += 1;
			}
			"--dump" => {
				options.dump = true;
				i += 1;
			}
			other => bail!("unknown argument {other}; try --help"),
		}
	}
	run(options)
}

fn fire(args: &[String]) -> Result<()> {
	let mut options = HostOptions {
		wall_ms: 3000,
		max_switches: 1000,
		..HostOptions::default()
	};
	let mut artifact: Option<String> = None;
	let mut command: Vec<String> = Vec::new();
	let mut boot = false;
	let mut after_dash = false;
	let mut i = 0usize;
	while i < args.len() {
		let arg = args[i].as_str();
		if after_dash {
			command.push(args[i].clone());
			i += 1;
		} else if arg == "--" {
			after_dash = true;
			i += 1;
		} else if arg == "--kernel" {
			options.kernel = args
				.get(i + 1)
				.cloned()
				.context("--kernel needs a path")?;
			i += 2;
		} else if arg == "--store" {
			options.store_path = PathBuf::from(
				args.get(i + 1)
					.cloned()
					.context("--store needs a directory")?,
			);
			i += 2;
		} else if arg == "--boot" {
			boot = true;
			i += 1;
		} else if arg == "--wall-ms" {
			options.wall_ms = args
				.get(i + 1)
				.context("--wall-ms needs a number")?
				.parse()?;
			i += 2;
		} else if artifact.is_none() {
			artifact = Some(args[i].clone());
			i += 1;
		} else {
			command.push(args[i].clone());
			i += 1;
		}
	}
	let artifact = artifact.context("fire needs an artifact")?;
	if command.is_empty() {
		bail!("fire needs a command after --");
	}
	// A native artifact's kernel meta points at the Asyncify bundle. A Node
	// artifact points at the original kernel, which this host cannot run;
	// keep the default Asyncify kernel for those.
	if options.kernel.ends_with("kwtrace-asyncify.wasm") {
		if let Ok(header) = armory_core::artifact::read_header(&artifact) {
			if let Ok(Some(meta)) = header.kernel() {
				if let Some(path) = meta.path.as_deref() {
					if path.ends_with("kwtrace-asyncify.wasm") && Path::new(path).exists() {
						options.kernel = path.to_string();
					}
				}
			}
		}
	}
	options.restore_artifact = Some(PathBuf::from(&artifact));
	options.input = command.join(" ");
	println!("fire {artifact}: {}", options.input);
	run(options)
}

fn exec(args: &[String]) -> Result<()> {
	let mut options = HostOptions {
		wall_ms: 30_000,
		max_switches: 2_000_000,
		..HostOptions::default()
	};
	let mut artifact: Option<String> = None;
	let mut command: Vec<String> = Vec::new();
	let mut boot = false;
	let mut after_dash = false;
	let mut i = 0usize;
	while i < args.len() {
		let arg = args[i].as_str();
		if after_dash {
			command.push(args[i].clone());
			i += 1;
		} else if arg == "--" {
			after_dash = true;
			i += 1;
		} else if arg == "--kernel" {
			options.kernel = args.get(i + 1).cloned().context("--kernel needs a path")?;
			i += 2;
		} else if arg == "--store" {
			options.store_path = PathBuf::from(args.get(i + 1).cloned().context("--store needs a directory")?);
			i += 2;
		} else if arg == "--boot" {
			boot = true;
			i += 1;
		} else if arg == "--wall-ms" {
			options.wall_ms = args.get(i + 1).context("--wall-ms needs a number")?.parse()?;
			i += 2;
		} else if artifact.is_none() {
			artifact = Some(args[i].clone());
			i += 1;
		} else {
			command.push(args[i].clone());
			i += 1;
		}
	}
	if command.is_empty() {
		bail!("exec needs a command after --");
	}
	if !boot {
		// The native kwtty path still stalls on the restored guest's vsock IRQ
		// scheduling (see STATUS.md). The Node host completes the same
		// handshake, so exec uses it for artifacts until the native path is
		// fixed; --boot stays on the native host.
		let artifact = artifact.clone().context("exec needs an artifact")?;
		let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
		let cli = repo.join("src/cli.mjs");
		if cli.exists() {
			let status = std::process::Command::new("node")
				.arg(&cli)
				.arg("fire")
				.arg(&artifact)
				.arg("--count")
				.arg("1")
				.arg("--")
				.arg(command.join(" "))
				.status()
				.context("running the Node pty host")?;
			std::process::exit(status.code().unwrap_or(1));
		}
	}
	let session = Session::new(&options)?;
	let (image, restore_input, vsock) = if boot {
		(None, Vec::new(), None)
	} else {
		let artifact = artifact.context("exec needs an artifact (or --boot)")?;
		let mut store = ChunkStore::new(options.store_path.clone());
		let data = read_artifact(&artifact, &mut store)
			.with_context(|| format!("reading artifact {artifact}"))?;
		let snapshot = Snapshot::decode(&data.snapshot)
			.with_context(|| format!("decoding snapshot {artifact}"))?;
		let devices: serde_json::Value = serde_json::from_str(snapshot.devices_json())?;
		let vsock = devices
			.get("vsock")
			.and_then(|value| serde_json::from_value(value.clone()).ok());
		(Some(SnapshotImage::new(&snapshot.memory)?), snapshot.input, vsock)
	};
	let spec = BranchSpec {
		image,
		restoring: !boot,
		input: String::new(),
		restore_input,
		memory_mib: 256,
		wall_ms: options.wall_ms,
		max_switches: options.max_switches,
		stop_marker: Vec::new(),
		snapshot: false,
		fault: None,
		exec: Some(command.join(" ")),
		vsock,
		cursor: true,
	};
	let outcome = session.branch(spec)?;
	if let Some(error) = &outcome.exec_error {
		bail!("exec: {error}");
	}
	if let Some(error) = &outcome.error {
		bail!("exec run: {error}");
	}
	let Some(exec) = &outcome.exec else {
		bail!(
			"exec did not finish (switches {}, exit {:?}, console {})",
			outcome.switches,
			outcome.exit,
			String::from_utf8_lossy(&outcome.console)
		);
	};
	std::io::Write::write_all(&mut std::io::stdout(), &exec.stdout)?;
	std::io::Write::write_all(&mut std::io::stderr(), &exec.stderr)?;
	std::process::exit(i32::from(exec.exit_code.unwrap_or(1)));
}

fn chaos(args: &[String]) -> Result<()> {
	let mut dir: Option<String> = None;
	let mut plan_options = PlanOptions::default();
	let mut host = HostOptions::default();
	let mut json = false;
	let mut run = false;
	let mut check: Option<String> = None;
	let mut limit: Option<usize> = None;
	let mut timeout_ms: u64 = 60_000;
	let mut force = false;
	let mut native_runner = false;
	let mut parallel: Option<usize> = None;
	let mut faults: Option<Vec<String>> = None;
	let mut i = 0usize;
	while i < args.len() {
		let arg = args[i].as_str();
		match arg {
			"--json" => { json = true; i += 1; }
			"--run" => { run = true; i += 1; }
			"--list" => { i += 1; }
			"--force" => { force = true; i += 1; }
			"--native" => { native_runner = true; i += 1; }
			"--parallel" => { parallel = Some(args.get(i + 1).context("--parallel needs a number")?.parse()?); i += 2; }
			"--all-io" => { plan_options.all_io = true; i += 1; }
			"--max" => { plan_options.max = args.get(i + 1).context("--max needs a number")?.parse()?; i += 2; }
			"--limit" => { limit = Some(args.get(i + 1).context("--limit needs a number")?.parse()?); i += 2; }
			"--at" => { plan_options.at = Some(args.get(i + 1).context("--at needs a number")?.parse()?); i += 2; }
			"--timeout-ms" => { timeout_ms = args.get(i + 1).context("--timeout-ms needs a number")?.parse()?; i += 2; }
			"--strategy" => { plan_options.strategy = args.get(i + 1).cloned().context("--strategy needs a value")?; i += 2; }
			"--comm" => { plan_options.comm = Some(args.get(i + 1).cloned().context("--comm needs a value")?); i += 2; }
			"--check" => { check = Some(args.get(i + 1).cloned().context("--check needs a command")?); i += 2; }
			"--kernel" => { host.kernel = args.get(i + 1).cloned().context("--kernel needs a path")?; i += 2; }
			"--store" => { host.store_path = PathBuf::from(args.get(i + 1).cloned().context("--store needs a directory")?); i += 2; }
			"--faults" => {
				let value = args.get(i + 1).context("--faults needs a list")?;
				faults = Some(value.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect());
				i += 2;
			}
			"--paths" => { plan_options.paths.push(args.get(i + 1).cloned().context("--paths needs a value")?); i += 2; }
			other if other.starts_with("--") => bail!("unknown chaos option {other}"),
			other => { dir = Some(other.to_string()); i += 1; }
		}
	}
	if let Some(faults) = &faults { plan_options.faults = Some(faults.clone()); }
	let dir = dir.context("chaos needs a journal directory")?;
	let journal = Journal::read(&dir).with_context(|| format!("reading the journal at {dir}"))?;
	let events = journal.read_trace(&dir)?.unwrap_or_default();
	// The in-process runner replays from the checkpoint through the console;
	// it cannot resume a mid-run park, so the plan must not ask it to.
	plan_options.replay_only = native_runner;
	let plan = plan_chaos(&journal, &events, &plan_options)?;
	if run {
		// Without --native the branch runner uses the Node host's pty/kwtty
		// path: it resumes recorded points and models powerloss, which the
		// in-process console replay cannot. --native plans in replay mode
		// (five fault kinds, every branch from the command checkpoint) and
		// runs the whole matrix in-process.
		if !native_runner {
			let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
			let cli = repo.join("src/cli.mjs");
			if cli.exists() {
				let mut cmd = std::process::Command::new("node");
				cmd.arg(&cli).arg("chaos").arg(&dir);
				if let Some(check) = &check { cmd.arg("--check").arg(check); }
				let max = limit.unwrap_or(plan_options.max);
				cmd.arg("--max").arg(max.to_string());
				if let Some(at) = plan_options.at { cmd.arg("--at").arg(at.to_string()); }
				if let Some(faults) = &faults { cmd.arg("--fault").arg(faults.join(",")); }
				for path in &plan_options.paths { cmd.arg("--path").arg(path); }
				if let Some(comm) = &plan_options.comm { cmd.arg("--comm").arg(comm); }
				if plan_options.all_io { cmd.arg("--all-io"); }
				cmd.arg("--strategy").arg(&plan_options.strategy);
				if force { cmd.arg("--force"); }
				// The Node host must use the journal's kernel (the native
				// default is the Asyncify transform of the same source).
				if let Some(path) = &journal.kernel.path { cmd.arg("--kernel").arg(path); }
				cmd.arg("--store").arg(&host.store_path);
				cmd.arg("--timeout").arg(timeout_ms.to_string());
				if let Some(parallel) = parallel { cmd.arg("--parallel").arg(parallel.to_string()); }
				if json { cmd.arg("--json"); }
				let status = cmd.status().context("running the Node chaos host")?;
				std::process::exit(status.code().unwrap_or(1));
			}
		}
		return run_chaos(&dir, &journal, &plan, &host, check.as_deref(), limit, timeout_ms, force);
	}
	if json {
		let value = serde_json::json!({
			"format": "armory/chaos/1",
			"command": journal.command,
			"checkpoint": plan.checkpoint.index,
			"calls": plan.calls.len(),
			"eligible": plan.eligible.len(),
			"faults": plan.faults,
			"branches": serde_json::to_value(&plan.branches)?,
			"skipped": serde_json::to_value(&plan.skipped)?,
		});
		println!("{}", serde_json::to_string_pretty(&value)?);
		return Ok(());
	}
	println!(
		"chaos plan: {} calls, {} eligible, {} branches, {} skipped (checkpoint {})",
		plan.calls.len(), plan.eligible.len(), plan.branches.len(), plan.skipped.len(), plan.checkpoint.index
	);
	println!("faults: {}", plan.faults.join(", "));
	for warning in &plan.warnings { eprintln!("warning: {warning}"); }
	for branch in &plan.branches {
		println!(
			"  {} {:<10} {:<6} {}({}) [{}] -> {} skip={} replay={} ret={}",
			branch.id, branch.kind, branch.mode, branch.target.name, branch.target.path,
			branch.target.comm, branch.fault.text, branch.skip, branch.replay_events, branch.expected_ret,
		);
	}
	Ok(())
}

struct ParsedConsole {
	status: Option<i64>,
	check_exit: Option<i64>,
	command_stdout: String,
	check_stdout: String,
}

fn marker_with_number(text: &str, marker: &str) -> Option<(usize, i64)> {
	let mut from = 0;
	while let Some(rel) = text[from..].find(marker) {
		let pos = from + rel;
		let rest = &text[pos + marker.len()..];
		let end = rest.find('\n').unwrap_or(rest.len());
		let digits = rest[..end].trim();
		if let Ok(number) = digits.parse::<i64>() {
			return Some((pos, number));
		}
		from = pos + marker.len();
	}
	None
}

/// Take the console text after the last typed echo of `line`, so a parsed
/// stream holds the program's output and not the terminal's echo of the
/// command. A restored console echoes every typed line.
fn after_echo(text: &str, line: &str) -> String {
	let Some(pos) = text.rfind(line) else {
		return text.trim_end().to_string();
	};
	let start = text[pos..]
		.find('\n')
		.map(|n| pos + n + 1)
		.unwrap_or(pos + line.len());
	text[start..].trim_end().to_string()
}

/// Cut a stream at the typed echo of the next command, dropping the prompt
/// that precedes it.
fn before_echo(mut text: String, line: &str) -> String {
	if let Some(pos) = text.find(line) {
		text.truncate(pos);
	}
	match text.rfind('\n') {
		Some(n) => text[..n].trim_end().to_string(),
		None => text.trim_end().to_string(),
	}
}

fn parse_console(console: &[u8], command: &str, check_cmd: &str) -> ParsedConsole {
	let text = String::from_utf8_lossy(console);
	let status = marker_with_number(&text, "__ARMORY_STATUS=");
	let check = marker_with_number(&text, "__ARMORY_COUT_END=");
	// The checker's own output lives between the BEGIN line and the END
	// marker; strip the typed echo of the checker command from it.
	let begin = text.find("__ARMORY_COUT_BEGIN").and_then(|pos| {
		text[pos..]
			.find('\n')
			.map(|n| pos + n + 1)
			.or(Some(pos + "__ARMORY_COUT_BEGIN".len()))
	});
	const STATUS_ECHO: &str = "echo \"__ARMORY_STAT\"\"US=$?\"";
	let command_stdout = match (&status, command.is_empty()) {
		(Some((pos, _)), false) => before_echo(after_echo(&text[..*pos], command), STATUS_ECHO),
		(Some((pos, _)), true) => text[..*pos].trim_end().to_string(),
		_ => String::new(),
	};
	let check_stdout = match (begin, &check) {
		(Some(start), Some((end, _))) if start <= *end => {
			// The END echo's own typed line follows the checker's output and
			// precedes the marker; drop it and the prompt in front of it.
			const END_ECHO: &str = "echo \"__ARMORY_COU\"\"T_END=$?\"";
			before_echo(after_echo(&text[start..*end], check_cmd), END_ECHO)
		}
		_ => String::new(),
	};
	ParsedConsole {
		status: status.map(|(_, number)| number),
		check_exit: check.map(|(_, number)| number),
		command_stdout,
		check_stdout,
	}
}

fn write_finding(
	dir: &str,
	store: &mut ChunkStore,
	checkpoint_path: &Path,
	base: &Snapshot,
	outcome_name: &str,
	outcome: &armory_wasm::BranchOutcome,
	branch: &armory_core::planner::Branch,
	check_cmd: &str,
	check_result: &CheckResult,
	baseline: Option<&BaselineCheck>,
	command: &str,
) -> Result<(PathBuf, Finding)> {
	let capture = outcome.snapshot.as_ref();
	let mut finding = Snapshot::new(
		base.fingerprint.clone(),
		capture.map(|c| c.memory.clone()).unwrap_or_else(|| base.memory.clone()),
	);
	finding.cpus = base.cpus;
	finding.memory64 = base.memory64;
	finding.console_size = base.console_size;
	if let Some(capture) = capture {
		finding.free_bytes = capture.free_bytes;
		finding.monotonic_ms = capture.monotonic_ms;
	}
	finding.set_devices_json(base.devices_json())?;
	finding.set_ttys_json(base.ttys_json())?;
	let encoded = finding.encode()?;
	let findings = std::path::Path::new(dir).join("chaos").join("findings");
	std::fs::create_dir_all(&findings)?;
	let path = findings.join(format!("{}.armory", branch.id));
	let repro = format!("armory fire {} -- '{}'", path.display(), check_cmd);
	let header = FindingHeader {
		format: "armory/chaos/1".to_string(),
		finding: branch.id.clone(),
		outcome: outcome_name.to_string(),
		fault: branch.fault.clone(),
		target: branch.target.clone(),
		checkpoint: branch.checkpoint.clone(),
		skip: branch.skip,
		command: command.to_string(),
		check: Some(BaselineCheck::new(check_cmd, check_result.clone())),
		baseline: baseline.cloned(),
		repro: repro.clone(),
	};
	// Findings are chunked against the store only: the base reference in the
	// core's writer requires the base snapshot's chunk list to match, which a
	// branch's dirtied memory does not.
	write_artifact(
		&path,
		store,
		ArtifactWrite::new(&encoded).meta("chaos", header.to_value()?),
	)?;
	let base_chunks = snapshot_chunks(checkpoint_path)?.unwrap_or_default();
	let finding_chunks = snapshot_chunks(&path)?.unwrap_or_default();
	let changed = base_chunks
		.iter()
		.zip(finding_chunks.iter())
		.filter(|(a, b)| a != b)
		.count() as u64;
	let bytes = std::fs::metadata(&path)?.len();
	Ok((
		path,
		Finding {
			artifact: format!("chaos/findings/{}", branch.id),
			sha256: sha256(&encoded),
			bytes,
			changed_chunks: changed,
			repro,
		},
	))
}

fn run_chaos(
	dir: &str,
	journal: &Journal,
	plan: &Plan,
	host: &HostOptions,
	check: Option<&str>,
	limit: Option<usize>,
	timeout_ms: u64,
	force: bool,
) -> Result<()> {
	let check_cmd = check.context("chaos --run needs --check (the checker command)")?;
	let report_path = std::path::Path::new(dir).join("chaos").join("report.json");
	if report_path.exists() && !force {
		bail!("{} already exists (pass --force)", report_path.display());
	}
	let checkpoint = &plan.checkpoint;
	let checkpoint_path = std::path::Path::new(dir).join(&checkpoint.artifact);
	let mut store = ChunkStore::new(host.store_path.clone());
	let artifact = read_artifact(&checkpoint_path, &mut store)
		.with_context(|| format!("reading checkpoint {}", checkpoint_path.display()))?;
	let base = Snapshot::decode(&artifact.snapshot)?;
	let image = SnapshotImage::new(&base.memory)?;
	let session = Session::new(host)?;
	let restore_input = base.input.clone();
	let stop_marker = b"__ARMORY_COUT_END=".to_vec();
	// The baseline checker runs on the checkpoint *after* the command (the
	// durable state the recording produced), as the Node host does.
	let baseline_checkpoint = journal
		.checkpoints
		.last()
		.context("the journal has no checkpoint after the command")?;
	let baseline_path = std::path::Path::new(dir).join(&baseline_checkpoint.artifact);
	let baseline_artifact = read_artifact(&baseline_path, &mut store)
		.with_context(|| format!("reading checkpoint {}", baseline_path.display()))?;
	let baseline_snapshot = Snapshot::decode(&baseline_artifact.snapshot)?;
	let baseline_image = SnapshotImage::new(&baseline_snapshot.memory)?;
	let baseline_out = session.branch(BranchSpec {
		image: Some(baseline_image),
		restoring: true,
		input: format!(
			"echo \"__ARMORY_COU\"\"T_BEGIN\"\n{check_cmd}\necho \"__ARMORY_COU\"\"T_END=$?\""
		),
		restore_input: baseline_snapshot.input.clone(),
		memory_mib: 256,
		// The END marker ends the run as soon as the checker's exit is on
		// the console; the wall is a backstop if the checker never returns.
		wall_ms: 8000,
		max_switches: 1200,
		stop_marker: stop_marker.clone(),
		snapshot: false,
		fault: None,
		exec: None,
		vsock: None,
		cursor: true,
	})?;
	let base_parsed = parse_console(&baseline_out.console, "", check_cmd);
	let baseline_check = CheckResult::normalize(base_parsed.check_exit, None, &base_parsed.check_stdout, "");
	if baseline_check.exit_code != Some(0) {
		bail!("the baseline check failed (exit {:?})", baseline_check.exit_code);
	}
	let baseline = BaselineCheck::new(check_cmd, baseline_check.clone());
	let branch_input = format!(
		"{}\necho \"__ARMORY_STAT\"\"US=$?\"\necho \"__ARMORY_COU\"\"T_BEGIN\"\n{check_cmd}\necho \"__ARMORY_COU\"\"T_END=$?\"",
		journal.command
	);
	let total = limit.unwrap_or(plan.branches.len()).min(plan.branches.len());
	println!("chaos run: {} branches from checkpoint {} (limit {})", plan.branches.len(), checkpoint.index, total);
	let started = Instant::now();
	let mut rows = Vec::new();
	for branch in plan.branches.iter().take(total) {
		let fault = FaultPatch {
			address: journal.fault_addr.unwrap_or(0) as u32,
			rules: vec![branch.rule.clone()],
		};
		let outcome = session.branch(BranchSpec {
			image: Some(image.clone()),
			restoring: true,
			input: branch_input.clone(),
			restore_input: restore_input.clone(),
			memory_mib: 256,
			wall_ms: timeout_ms,
			max_switches: 1200,
			stop_marker: stop_marker.clone(),
			snapshot: true,
			fault: Some(fault),
			exec: None,
			vsock: None,
			cursor: true,
		})?;
		let parsed = parse_console(&outcome.console, &journal.command, check_cmd);
		let check_result = CheckResult::normalize(parsed.check_exit, None, &parsed.check_stdout, "");
		let matched = outcome.fault.as_ref().map(|state| state.matched > 0).unwrap_or(false);
		let signal = parsed.status.filter(|status| *status >= 128).map(|status| status - 128);
		let exit_code = parsed.status.filter(|status| *status < 128);
		let check_ok = check_matches(Some(&baseline), &check_result);
		let hang = outcome
			.error
			.as_deref()
			.map(|error| error.contains("wall budget"))
			.unwrap_or(false);
		let outcome_name = if hang {
			"hang"
		} else if !matched {
			"missed"
		} else if parsed.check_exit.is_none() {
			"error"
		} else if signal.is_some() {
			"crash"
		} else if !check_ok {
			"corrupt"
		} else if exit_code.unwrap_or(1) != 0 {
			"error"
		} else {
			"survived"
		};
		let mut row = BranchRow {
			branch: branch.clone(),
			outcome: outcome_name.to_string(),
			crashed: outcome_name == "crash",
			powered: branch.kind == "powerloss",
			crash_parked: false,
			result: Some(BranchResult {
				exit_code,
				signal,
				stdout: parsed.command_stdout.clone(),
				stderr: String::new(),
				ms: Some(outcome.ms),
			}),
			check: Some(BaselineCheck::new(check_cmd, check_result.clone())),
			applied: outcome
				.fault
				.as_ref()
				.map(|state| {
					serde_json::json!({
						"seen": state.seen,
						"matched": state.matched,
						"overflow": state.overflow,
					})
				})
				.unwrap_or(serde_json::Value::Null),
			novel_calls: 0,
			duplicate_of: None,
			finding: None,
			error: outcome.error.clone(),
		};
		if matches!(outcome_name, "crash" | "corrupt" | "error" | "hang") {
			let (_, finding) = write_finding(
				dir,
				&mut store,
				&checkpoint_path,
				&base,
				outcome_name,
				&outcome,
				branch,
				check_cmd,
				&check_result,
				Some(&baseline),
				&journal.command,
			)?;
			row.finding = Some(finding);
		}
		println!(
			"  {} {:<10} {:<8} matched={} check={:?}",
			branch.id,
			branch.kind,
			row.outcome,
			matched,
			check_result.exit_code
		);
		rows.push(row);
	}
	let wall_ms = started.elapsed().as_millis() as u64;
	let summary = Summary::from_branches(&rows, wall_ms, 1);
	let mut faults_by_kind: BTreeMap<String, u64> = BTreeMap::new();
	for branch in &plan.branches {
		*faults_by_kind.entry(branch.kind.clone()).or_insert(0) += 1;
	}
	let created = std::process::Command::new("date")
		.args(["-u", "+%Y-%m-%dT%H:%M:%S.000Z"])
		.output()
		.ok()
		.and_then(|output| String::from_utf8(output.stdout).ok())
		.map(|text| text.trim().to_string())
		.unwrap_or_default();
	let report = ChaosReport {
		format: "armory/chaos/1".to_string(),
		created,
		journal: ReportJournal {
			dir: dir.to_string(),
			command: journal.command.clone(),
			kernel: journal.kernel.clone(),
			memory: journal.memory,
			cpus: journal.cpus,
			events: journal.events,
		},
		baseline: ReportBaseline {
			checkpoint: checkpoint.index,
			exit_code: journal.result.as_ref().and_then(|result| result.exit_code),
			check: Some(baseline),
		},
		plan: PlanSummary {
			calls: plan.calls.len() as u64,
			eligible: plan.eligible.len() as u64,
			branches: plan.branches.len() as u64,
			faults: faults_by_kind,
			skipped: plan.skipped.clone(),
		},
		summary,
		branches: rows,
	};
	report.write(dir)?;
	println!(
		"chaos report: {} ({} branches, {} findings, {} ms)",
		report_path.display(),
		report.summary.branches,
		report.summary.findings,
		report.summary.wall_ms
	);
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parses_the_checker_between_the_cout_markers() {
		let console = b"\x1b[33mbase\x1b[0m ~ # echo \"__ARMORY_COU\"\"T_BEGIN\"\r\n\
__ARMORY_COUT_BEGIN\r\n\
\x1b[33mbase\x1b[0m ~ # /work/bin/chaosdb checkloop /work 50\r\n\
ok\r\n\
\x1b[33mbase\x1b[0m ~ # echo \"__ARMORY_COU\"\"T_END=$?\"\r\n\
__ARMORY_COUT_END=0\r\n";
		let parsed = parse_console(console, "", "/work/bin/chaosdb checkloop /work 50");
		assert_eq!(parsed.check_exit, Some(0));
		assert_eq!(parsed.check_stdout, "ok");
	}

	#[test]
	fn parses_the_command_and_checker_of_a_branch() {
		let console = b"/work/bin/chaosdb loop /work 50\r\nwrote 50 records\r\n\
\x1b[33mbase\x1b[0m ~ # echo \"__ARMORY_STAT\"\"US=$?\"\r\n\
__ARMORY_STATUS=0\r\n\
\x1b[33mbase\x1b[0m ~ # echo \"__ARMORY_COU\"\"T_BEGIN\"\r\n\
__ARMORY_COUT_BEGIN\r\n\
\x1b[33mbase\x1b[0m ~ # /work/bin/chaosdb checkloop /work 50\r\n\
CORRUPT f3.db (missing)\r\n\
\x1b[33mbase\x1b[0m ~ # echo \"__ARMORY_COU\"\"T_END=$?\"\r\n\
__ARMORY_COUT_END=1\r\n";
		let parsed = parse_console(
			console,
			"/work/bin/chaosdb loop /work 50",
			"/work/bin/chaosdb checkloop /work 50",
		);
		assert_eq!(parsed.status, Some(0));
		assert_eq!(parsed.check_exit, Some(1));
		assert_eq!(parsed.command_stdout, "wrote 50 records");
		assert_eq!(parsed.check_stdout, "CORRUPT f3.db (missing)");
	}

	#[test]
	fn a_missing_marker_is_no_result() {
		let parsed = parse_console(b"base ~ # ", "", "/work/bin/chaosdb checkloop /work 50");
		assert_eq!(parsed.check_exit, None);
		assert_eq!(parsed.check_stdout, "");
	}
}
