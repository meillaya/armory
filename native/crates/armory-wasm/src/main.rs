// The armory native CLI. Phase 0 surface: `fire` (restore an artifact and run
// a command via the guest console) and the host flags used by the snapshot
// and restore experiments. `record`/`chaos`/`serve` land on top of the same
// `armory-wasm` host.
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::env;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use armory_core::artifact::read_artifact;
use armory_core::journal::Journal;
use armory_core::planner::{plan_chaos, PlanOptions};
use armory_core::chunk::ChunkStore;
use armory_core::snapshot::Snapshot;
use armory_wasm::{run, BranchSpec, HostOptions, Session, SnapshotImage};

const HELP: &str = "\
armory native host (Phase 0)

usage:
  armory fire <artifact.armory> [--kernel PATH] [--store DIR] -- <command>
  armory exec <artifact.armory> [--kernel PATH] [--store DIR] -- <command>
  armory chaos <journal-dir> [--list|--json] [--max N] [--at N] [--faults k,k]
               [--paths P]... [--comm NAME] [--all-io] [--strategy S]
  armory [host flags]

exec runs the command through the guest's kwtty service (the native vm.exec:
pipes, stdout/stderr, exit status); fire uses the console.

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
	let mut options = PlanOptions::default();
	let mut json = false;
	let mut faults: Option<Vec<String>> = None;
	let mut i = 0usize;
	while i < args.len() {
		let arg = args[i].as_str();
		match arg {
			"--json" => {
				json = true;
				i += 1;
			}
			"--list" => {
				i += 1;
			}
			"--max" => {
				options.max = args.get(i + 1).context("--max needs a number")?.parse()?;
				i += 2;
			}
			"--at" => {
				options.at = Some(args.get(i + 1).context("--at needs a number")?.parse()?);
				i += 2;
			}
			"--strategy" => {
				options.strategy = args.get(i + 1).cloned().context("--strategy needs a value")?;
				i += 2;
			}
			"--comm" => {
				options.comm = Some(args.get(i + 1).cloned().context("--comm needs a value")?);
				i += 2;
			}
			"--all-io" => {
				options.all_io = true;
				i += 1;
			}
			"--faults" => {
				let value = args.get(i + 1).context("--faults needs a list")?;
				let list: Vec<String> = value
					.split(',')
					.map(str::trim)
					.filter(|s| !s.is_empty())
					.map(str::to_string)
					.collect();
				faults = Some(list);
				i += 2;
			}
			"--paths" => {
				options.paths.push(args.get(i + 1).cloned().context("--paths needs a value")?);
				i += 2;
			}
			other if other.starts_with("--") => bail!("unknown chaos option {other}"),
			other => {
				dir = Some(other.to_string());
				i += 1;
			}
		}
	}
	if let Some(faults) = &faults {
		options.faults = Some(faults.clone());
	}
	let dir = dir.context("chaos needs a journal directory")?;
	let journal = Journal::read(&dir).with_context(|| format!("reading the journal at {dir}"))?;
	let events = journal
		.read_trace(&dir)?
		.unwrap_or_default();
	let plan = plan_chaos(&journal, &events, &options)?;
	if json {
		let branches = serde_json::to_value(&plan.branches)?;
		let skipped = serde_json::to_value(&plan.skipped)?;
		let value = serde_json::json!({
			"format": "armory/chaos/1",
			"command": journal.command,
			"checkpoint": plan.checkpoint.index,
			"calls": plan.calls.len(),
			"eligible": plan.eligible.len(),
			"faults": plan.faults,
			"branches": branches,
			"skipped": skipped,
		});
		println!("{}", serde_json::to_string_pretty(&value)?);
		return Ok(());
	}
	println!(
		"chaos plan: {} calls, {} eligible, {} branches, {} skipped (checkpoint {})",
		plan.calls.len(),
		plan.eligible.len(),
		plan.branches.len(),
		plan.skipped.len(),
		plan.checkpoint.index
	);
	println!("faults: {}", plan.faults.join(", "));
	for warning in &plan.warnings {
		eprintln!("warning: {warning}");
	}
	for branch in &plan.branches {
		println!(
			"  {} {:<10} {:<6} {}({}) [{}] -> {} skip={} replay={} ret={}",
			branch.id,
			branch.kind,
			branch.mode,
			branch.target.name,
			branch.target.path,
			branch.target.comm,
			branch.fault.text,
			branch.skip,
			branch.replay_events,
			branch.expected_ret,
		);
	}
	Ok(())
}
