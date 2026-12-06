// armory-host-spike: the Phase 0 Wasmtime/Asyncify host.
//
// The kernel is armory's v2 bundle, transformed with Binaryen's plain
// `wasm-opt --asyncify`. The host provides the 84 imports the kernel asks for:
// the 13 WASI calls (console, clock, random, the initrd as a read-only
// preopened "/"), the 70 `unkernel` host calls (switching, snapshot point,
// no-device stubs for every driver armory's base guest does not use), and the
// imported linear memory.
//
// Switching: the kernel calls `wasm_switch_to(prev, next, is_new, prev_dead)`
// as a normal import. The host starts an Asyncify unwind into the task's slice
// in the arena the kernel reserved, returns, and the guest unwinds to the root
// (`_start`) which returns to the host. The host then rewinds the next task and
// re-enters its stored root; the replayed import returns the resumer pointer.
// This is the prior Rust-host contract, reconstructed here.
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use armory_core::artifact::{read_artifact, write_artifact, ArtifactWrite};
use armory_core::chunk::{sha256, ChunkStore};
use armory_core::journal::KernelMeta;
use crate::memory::{MmapMemory, SnapshotImage};
use armory_host_abi::{ExecRequest, ExecResult, KwttyHost, KwttyHost as _KwttyHostAlias, SessionKey, VsockHost};
use std::ptr;
use armory_core::snapshot::Snapshot;
use serde_json::Value;
use wasmtime::{
	AsContext, AsContextMut, Caller, Config, Engine, Func, Instance, Linker, Memory, MemoryType,
	LinearMemory, Module, Store, Val, ValType,
};

const STRIDE: u32 = 256 * 1024;
const GUARD: u32 = 4 * 1024;
const GUARD_WORD: u32 = 0xdead_beef;
const ENODEV: i32 = -19;
const ENOENT: i32 = 44;
const EBADF: i32 = 8;
const EAGAIN: i32 = 6;
const EINVAL: i32 = 28;
const EROFS: i32 = 69;
const ENOTDIR: i32 = 54;
const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;
const IRQ_SNAPSHOT: i32 = 8;
const IRQ_VSOCK: i32 = 6;

#[derive(Debug, Clone, Copy)]
enum Root {
	Start,
	Resume,
	Fork { prev: i64, next: i64 },
}

#[derive(Debug)]
struct Task {
	slice: u32,
	root: Root,
	resumer: i64,
}

#[derive(Debug)]
struct Switch {
	prev: i64,
	next: i64,
	is_new: bool,
	prev_dead: bool,
}

#[derive(Debug)]
enum Fd {
	Stdin,
	Stdout,
	Stderr,
	Dir { name: Vec<u8>, files: HashMap<String, Arc<Vec<u8>>> },
	File { data: Arc<Vec<u8>>, pos: usize },
}

struct WasiState {
	args: Vec<Vec<u8>>,
	fds: HashMap<u32, Fd>,
	next_fd: u32,
	mono: Instant,
	rng: u64,
	stdin: VecDeque<u8>,
}

#[derive(Clone)]
pub struct SnapshotCapture {
	pub memory: Vec<u8>,
	pub free_bytes: u64,
	pub monotonic_ms: f64,
}

struct State {
	memory: Option<Memory>,
	wasi: WasiState,
	tasks: HashMap<u64, Task>,
	current: Option<u64>,
	pending: Option<Switch>,
	next_slot: u32,
	arena: u32,
	arena_bytes: u32,
	arena_sym: u32,
	bytes_sym: u32,
	start_unwind: Option<Func>,
	stop_unwind: Option<Func>,
	start_rewind: Option<Func>,
	stop_rewind: Option<Func>,
	get_state: Option<Func>,
	exit: Option<i32>,
	switches: u32,
	max_switches: u32,
	wall: Option<Instant>,
	wall_ms: u64,
	started: Instant,
	initial_root: Root,
	snapshot_path: Option<PathBuf>,
	store_path: PathBuf,
	kernel_meta: Option<KernelMeta>,
	banner: String,
	irq: Option<u32>,
	snapshot_armed: bool,
	snapshot_at_switch: u32,
	snapshot: Option<SnapshotCapture>,
	console: Vec<u8>,
	stop_marker: Vec<u8>,
	vsock: VsockHost,
	kwtty: KwttyHost,
	exec_command: Option<String>,
	exec_key: Option<SessionKey>,
	exec_result: Option<ExecResult>,
	exec_error: Option<String>,
	ready: bool,
}


/// Everything the host needs for one boot/restore/snapshot run.
pub struct HostOptions {
	pub kernel: String,
	pub memory_mib: u32,
	pub max_switches: u32,
	pub wall_ms: u64,
	pub input: String,
	pub restore: Option<Vec<u8>>,
	pub restore_artifact: Option<PathBuf>,
	pub snapshot: Option<PathBuf>,
	pub snapshot_at_switch: u32,
	pub store_path: PathBuf,
	pub plain: bool,
	pub dump: bool,
}

impl Default for HostOptions {
	fn default() -> Self {
		Self {
			kernel: "native/artifacts/kwtrace-asyncify.wasm".to_string(),
			memory_mib: 256,
			max_switches: 1200,
			wall_ms: 0,
			input: String::new(),
			restore: None,
			restore_artifact: None,
			snapshot: None,
			snapshot_at_switch: 0,
			store_path: armory_core::chunk::default_store_location(),
			plain: false,
			dump: false,
		}
	}
}

#[path = "host_session.rs"]
pub mod session;

pub use session::{BranchOutcome, BranchSpec, FaultPatch, Session};

pub fn run(mut options: HostOptions) -> Result<()> {
	let kernel = options.kernel;
	let memory_mib = options.memory_mib;
	let max_switches = options.max_switches;
	let wall_ms = options.wall_ms;
	let input = options.input;
	let mut restore = options.restore.take();
	let restore_artifact = options.restore_artifact.clone();
	let mut restore_input: Vec<u8> = Vec::new();
	let snapshot_path = options.snapshot.take();
	let snapshot_at_switch = options.snapshot_at_switch;
	let store_path = options.store_path.clone();
	let plain = options.plain;
	let dump = options.dump;
	let bytes = fs::read(&kernel).with_context(|| format!("reading {kernel}"))?;
	let kernel_sha = sha256(&bytes);
	let (initrd, cmdline) = bundle_parts(&bytes)?;
	if let Some(path) = &restore_artifact {
		let mut store = ChunkStore::new(store_path.clone());
		let artifact = read_artifact(path, &mut store)
			.with_context(|| format!("reading artifact {}", path.display()))?;
		let snapshot = Snapshot::decode(&artifact.snapshot)
			.with_context(|| format!("decoding snapshot {}", path.display()))?;
		restore_input = snapshot.input.clone();
		let snapshot_mib = snapshot.memory.len() / (1024 * 1024);
		let free_bytes = snapshot.free_bytes;
		let cpus = snapshot.cpus;
		restore = Some(snapshot.memory);
		println!(
			"host: artifact {} -> snapshot {} MiB, freeBytes {}, cpus {}",
			path.display(),
			snapshot_mib,
			free_bytes,
			cpus
		);
	}
	let restoring = restore.is_some();
	let cmdline = cmdline.unwrap_or_else(|| "console=hvc0 rdinit=/init".to_string());
	println!(
		"host: kernel {kernel} ({} bytes), initrd {} bytes, cmdline {:?}",
		bytes.len(),
		initrd.as_ref().map(|v| v.len()).unwrap_or(0),
		cmdline
	);

	let mut config = Config::new();
	config.wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Enable);
	// Snapshot-backed guest memory: the imported env.memory is a host Memory
	// created with this creator, and CoW init lets a restore skip the module's
	// data segments (the snapshot already holds the post-boot data).
	config.memory_init_cow(true);
	config.with_host_memory(Arc::new(crate::memory::SnapshotMemoryCreator));
	let engine = Engine::new(&config)?;
	let t = Instant::now();
	let module = Module::from_binary(&engine, &bytes).map_err(|e| anyhow!("compiling the kernel: {e}"))?;
	println!("host: compiled in {:?}", t.elapsed());

	let mut store = Store::new(
		&engine,
		State {
			memory: None,
			wasi: WasiState {
				args: make_args(&cmdline),
				fds: HashMap::new(),
				next_fd: 4,
				mono: Instant::now(),
				rng: 0x9e37_79b9_7f4a_7c15 ^ std::process::id() as u64,
				stdin: VecDeque::new(),
			},
			tasks: HashMap::new(),
			current: None,
			pending: None,
			next_slot: 0,
			arena: 0,
			arena_bytes: 0,
			arena_sym: 0,
			bytes_sym: 0,
			start_unwind: None,
			stop_unwind: None,
			start_rewind: None,
			stop_rewind: None,
			get_state: None,
			exit: None,
			switches: 0,
			max_switches,
			wall: if wall_ms > 0 { Some(Instant::now()) } else { None },
			wall_ms,
			started: Instant::now(),
			initial_root: if restoring { Root::Resume } else { Root::Start },
			snapshot_path,
			store_path: store_path.clone(),
			kernel_meta: None,
			banner: String::new(),
			irq: None,
			snapshot_armed: false,
			snapshot_at_switch,
			snapshot: None,
			console: Vec::new(),
			stop_marker: Vec::new(),
			vsock: VsockHost::new(),
			kwtty: KwttyHost::new(),
			exec_command: None,
			exec_key: None,
			exec_result: None,
			exec_error: None,
			ready: false,
		},
	);
	let pages = match &restore {
		Some(memory) => (memory.len() / 65536) as u32,
		None => memory_mib * 16,
	};
	// The restore image is a memfd; each branch maps it MAP_PRIVATE and only
	// its dirty pages are private. The mapping is installed after
	// instantiation (the module's data segments are discarded) and before
	// kw_resume, keeping the guest memory base stable.
	let restore_image = match &restore {
		Some(memory) => Some(SnapshotImage::new(memory).with_context(|| "creating the snapshot image")?),
		None => None,
	};
	let memory = Memory::new(
		&mut store,
		MemoryType::new(pages, Some(pages)).map_err(|e| anyhow!("{e}"))?,
	)?;
	store.data_mut().memory = Some(memory);
	// The image is mapped below; the decoded 256 MiB Vec is no longer needed.
	restore = None;
	{
		let wasi = &mut store.data_mut().wasi;
		wasi.fds.insert(0, Fd::Stdin);
		wasi.fds.insert(1, Fd::Stdout);
		wasi.fds.insert(2, Fd::Stderr);
		let mut files = HashMap::new();
		if let Some(initrd) = initrd {
			files.insert("initrd".to_string(), Arc::new(initrd));
		}
		wasi.fds.insert(
			3,
			Fd::Dir {
				name: b"/".to_vec(),
				files,
			},
		);
		if !input.is_empty() {
			// The base shell's line editor asks the terminal for its cursor
			// position ([6n); answer it before the command text, or the shell
			// blocks waiting for a reply.
			wasi.stdin.extend(b"\x1b[1;1R");
			wasi.stdin.extend(input.bytes());
			wasi.stdin.push_back(b'\n');
		}
		if !restore_input.is_empty() {
			wasi.stdin.extend(restore_input.iter().copied());
		}
	}

	let imports: Vec<_> = module.imports().collect();
	if dump {
		for import in &imports {
			println!("import {} {} {:?}", import.module(), import.name(), import.ty());
		}
		for export in module.exports() {
			println!("export {} {:?}", export.name(), export.ty());
		}
		return Ok(());
	}

	let mut linker: Linker<State> = Linker::new(&engine);
	linker.define(&mut store, "env", "memory", memory)?;
	for import in &imports {
		match import.ty() {
			wasmtime::ExternType::Func(ty) => {
				let name = import.name().to_string();
				let result_types: Vec<ValType> = ty.results().collect();
				linker.func_new(import.module(), import.name(), ty, move |mut caller, params, results| {
					dispatch(&name, &mut caller, params, results, &result_types)
						.map_err(|e| wasmtime::Error::msg(format!("{e:#}")))
				})?;
			}
			wasmtime::ExternType::Memory(_) => {}
			other => bail!("unsupported import {} {}: {other:?}", import.module(), import.name()),
		}
	}

	let instance: Instance = linker
		.instantiate(&mut store, &module)
		.map_err(|e| anyhow!("instantiating: {e}"))?;
	// The snapshot image is remapped AFTER instantiation: the module's data
	// segments are discarded with the anonymous mapping, and kw_resume sees
	// the saved memory at the same base.
	if let Some(image) = &restore_image {
		let memory = store.data().memory.unwrap();
		let Some(mapped) = memory.linear_memory::<MmapMemory, State>(&mut store) else {
			bail!("the guest memory is not the snapshot MmapMemory");
		};
		mapped.remap(image).with_context(|| "mapping the snapshot image")?;
		println!(
			"host: mapped snapshot image {} MiB at {:p}",
			image.size() / (1024 * 1024),
			mapped.as_ptr()
		);
	}
	let start = instance.get_func(&mut store, "_start").context("_start")?;
	let resume = instance.get_func(&mut store, "kw_resume").context("kw_resume")?;
	let ret_from_fork = instance.get_func(&mut store, "ret_from_fork").context("ret_from_fork")?;
	let start_unwind = instance.get_func(&mut store, "asyncify_start_unwind");
	let stop_unwind = instance.get_func(&mut store, "asyncify_stop_unwind");
	let start_rewind = instance.get_func(&mut store, "asyncify_start_rewind");
	let stop_rewind = instance.get_func(&mut store, "asyncify_stop_rewind");
	let get_state = instance.get_func(&mut store, "asyncify_get_state");
	if !plain && start_unwind.is_none() {
		bail!("the kernel has no Asyncify exports; pass --plain only for the original JSPI module");
	}

	// The exports are the addresses of the C variables, not their values.
	// The kernel sets the arena during boot (before its first switch), so the
	// value is read lazily in the switch import; reading it here would be zero.
	let arena_sym = global_u32(&mut store, &instance, "kw_asyncify_arena")?;
	let bytes_sym = global_u32(&mut store, &instance, "kw_asyncify_bytes")?;
	let banner_ptr = instance
		.get_global(&mut store, "linux_banner")
		.map(|_g| global_u32(&mut store, &instance, "linux_banner").unwrap_or(0))
		.unwrap_or(0);
	let mut banner = String::new();
	if banner_ptr != 0 {
		let bytes = read_mem(&store.data().memory.unwrap(), &store, banner_ptr as usize, 256).unwrap_or_default();
		banner = bytes.iter().take_while(|b| **b != 0).map(|b| *b as char).collect();
		println!("host: linux_banner {banner:?}");
	}
	// wasm_host_irqs is an immutable global holding the linear address of the
	// kernel's IRQ word; the host writes the bits into memory there.
	let irq = match instance.get_global(&mut store, "wasm_host_irqs") {
		Some(_) => Some(global_u32(&mut store, &instance, "wasm_host_irqs")?),
		None => None,
	};
	if let Some(addr) = irq {
		println!("host: IRQ word at {addr:#x}");
	}
	let release = banner
		.strip_prefix("Linux version ")
		.and_then(|rest| rest.split(' ').next())
		.unwrap_or("")
		.to_string();
	let kernel_meta = KernelMeta {
		release,
		source: "file".to_string(),
		path: Some(kernel.clone()),
		sha256: Some(kernel_sha.clone()),
	};
	{
		let state = store.data_mut();
		state.arena_sym = arena_sym;
		state.bytes_sym = bytes_sym;
		state.start_unwind = start_unwind;
		state.stop_unwind = stop_unwind;
		state.start_rewind = start_rewind;
		state.stop_rewind = stop_rewind;
		state.get_state = get_state;
		state.banner = banner.clone();
		state.kernel_meta = Some(kernel_meta);
		state.irq = irq;
	}
	if restoring {
		// Restore starts with an empty task table (ABI spec §4.3/§6.4):
		// the kernel marks every parked task TIF_NEVER_RUN, so the first
		// switch of each task is isNew=1 on a fresh stack. The arena base is
		// read from the snapshot's own variables.
		let memory = store.data().memory.unwrap();
		let arena = read_u32(&memory, &store, arena_sym as usize)?;
		let arena_bytes = read_u32(&memory, &store, bytes_sym as usize)?;
		let state = store.data_mut();
		state.arena = arena;
		state.arena_bytes = arena_bytes;
		println!(
			"host: restored arena {arena:#x} ({} MiB); task table starts empty",
			arena_bytes / (1024 * 1024)
		);
	}

	let t = Instant::now();
	let result = run_guest(&mut store, start, resume, ret_from_fork, restoring);
	println!("host: run finished in {:?} ({:?})", t.elapsed(), result);
	match result {
		Ok(()) => {
			if store.data().snapshot.is_some() {
				write_native_snapshot(&store)?;
			}
			Ok(())
		}
		Err(error) if format!("{error:#}").contains("host wall budget") => {
			println!("host: wall budget reached; stopping the guest");
			Ok(())
		}
		Err(error) if format!("{error:#}").contains("branch finished") => Ok(()),
		Err(error) if format!("{error:#}").contains("snapshot captured") => {
			write_native_snapshot(&store)?;
			Ok(())
		}
		Err(error) => Err(error),
	}
}

fn write_native_snapshot(store: &Store<State>) -> Result<()> {
	let Some(path) = store.data().snapshot_path.as_ref() else {
		return Ok(());
	};
	let Some(capture) = store.data().snapshot.as_ref() else {
		bail!("snapshot requested but not captured");
	};
	let state = store.data();
	let mut snapshot = Snapshot::new(state.banner.clone(), capture.memory.clone());
	snapshot.free_bytes = capture.free_bytes;
	snapshot.monotonic_ms = capture.monotonic_ms;
	snapshot.console_size = 0;
	snapshot.input = Vec::new();
	let encoded = snapshot.encode()?;
	let mut chunk_store = ChunkStore::new(state.store_path.clone());
	let kernel_meta = state
		.kernel_meta
		.as_ref()
		.map(serde_json::to_value)
		.transpose()?
		.unwrap_or(Value::Null);
	let wrote = write_artifact(
		path,
		&mut chunk_store,
		ArtifactWrite::new(&encoded)
			.inline()
			.meta("kernel", kernel_meta)
			.meta("engine", Value::String("asyncify".to_string()))
			.meta("native", Value::Bool(true))
			.meta("note", Value::String("native armory Wasmtime/Asyncify snapshot".to_string())),
	)?;
	println!(
		"host: wrote native snapshot {} ({} MiB snapshot, {} bytes artifact, sha {})",
		path.display(),
		encoded.len() / (1024 * 1024),
		wrote.snapshot.as_ref().map(|s| s.bytes).unwrap_or(0),
		wrote.snapshot.as_ref().map(|s| s.sha256.as_str()).unwrap_or("")
	);
	Ok(())
}

fn make_args(cmdline: &str) -> Vec<Vec<u8>> {
	vec![b"vmlinux\0".to_vec(), format!("{cmdline}\0").into_bytes()]
}

fn bundle_parts(bytes: &[u8]) -> Result<(Option<Vec<u8>>, Option<String>)> {
	if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
		bail!("not a wasm module");
	}
	let mut i = 8usize;
	let mut initrd = None;
	let mut cmdline = None;
	while i < bytes.len() {
		let id = bytes[i];
		i += 1;
		let (size, n) = leb(bytes, i)?;
		i = n;
		let end = i.checked_add(size as usize).context("section length overflow")?;
		if end > bytes.len() {
			bail!("truncated section");
		}
		if id == 0 {
			let payload = &bytes[i..end];
			let (name_len, n) = leb(payload, 0)?;
			if n + name_len as usize <= payload.len() {
				let name = String::from_utf8_lossy(&payload[n..n + name_len as usize]).to_string();
				let data = payload[n + name_len as usize..].to_vec();
				match name.as_str() {
					"unkernel.initrd" => initrd = Some(data),
					"unkernel.cmdline" => {
						cmdline = Some(String::from_utf8_lossy(&data).trim_end_matches('\0').to_string())
					}
					_ => {}
				}
			}
		}
		i = end;
	}
	Ok((initrd, cmdline))
}

fn leb(bytes: &[u8], mut i: usize) -> Result<(u32, usize)> {
	let mut value = 0u32;
	let mut shift = 0u32;
	loop {
		let byte = *bytes.get(i).context("truncated LEB128")?;
		i += 1;
		value |= ((byte & 0x7f) as u32) << shift;
		if byte & 0x80 == 0 {
			return Ok((value, i));
		}
		shift += 7;
		if shift >= 35 {
			bail!("LEB128 too long");
		}
	}
}

fn global_u32(store: &mut Store<State>, instance: &Instance, name: &str) -> Result<u32> {
	let global = instance
		.get_global(&mut *store, name)
		.ok_or_else(|| anyhow!("missing global {name}"))?;
	match global.get(&mut *store) {
		Val::I32(v) => Ok(v as u32),
		Val::I64(v) => Ok(v as u32),
		other => bail!("global {name} is {other:?}"),
	}
}

trait HostCtx {
	fn host_state(&self) -> &State;
	fn host_state_mut(&mut self) -> &mut State;
}
impl HostCtx for Store<State> {
	fn host_state(&self) -> &State { self.data() }
	fn host_state_mut(&mut self) -> &mut State { self.data_mut() }
}
impl HostCtx for Caller<'_, State> {
	fn host_state(&self) -> &State { self.data() }
	fn host_state_mut(&mut self) -> &mut State { self.data_mut() }
}

/// Guest memory as a raw pointer for the vsock/kwtty state machines. The
/// guest memory is fixed-size and the host is single-threaded; the pointer is
/// taken from the Store while no other borrow is live.
struct RawMem {
	ptr: *mut u8,
	len: usize,
}

impl RawMem {
	fn read_slice(&self, offset: u32, len: usize) -> Option<&[u8]> {
		let offset = offset as usize;
		let end = offset.checked_add(len)?;
		if end > self.len {
			return None;
		}
		Some(unsafe { std::slice::from_raw_parts(self.ptr.add(offset), len) })
	}

	fn write_slice(&mut self, offset: u32, bytes: &[u8]) -> bool {
		let offset = offset as usize;
		let Some(end) = offset.checked_add(bytes.len()) else {
			return false;
		};
		if end > self.len {
			return false;
		}
		unsafe {
			std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(offset), bytes.len());
		}
		true
	}
}

impl armory_host_abi::GuestMemory for RawMem {
	fn read(&self, offset: u32, dst: &mut [u8]) -> bool {
		let Some(src) = self.read_slice(offset, dst.len()) else {
			return false;
		};
		dst.copy_from_slice(src);
		true
	}

	fn write(&mut self, offset: u32, src: &[u8]) -> bool {
		self.write_slice(offset, src)
	}
}

/// Run the host-side devices between guest entries: service vsock/kwtty,
/// raise IRQ 6 for queued packets, start the queued exec, and collect its
/// result. Called at every switch and at the guest's idle host imports, so
/// the sync host's liveness does not depend on the guest busy-looping.
fn service<C>(ctx: &mut C) -> Result<()>
where
	C: AsContextMut<Data = State> + HostCtx,
{
	let now = ctx.host_state().wasi.mono.elapsed().as_millis() as u64;
	let (memory, irq, needs, error) = {
		let state = ctx.host_state_mut();
		let events = state.kwtty.poll(&mut state.vsock, now);
		if !events.is_empty() || state.exec_key.is_some() || state.exec_command.is_some() {
			eprintln!(
				"svc: ready={} rx={} needs={} events={:?} exec_key={:?} exec_cmd={:?}",
				state.ready,
				state.vsock.rx_len(),
				state.vsock.needs_irq(),
				events.len(),
				state.exec_key,
				state.exec_command
			);
		}
		let memory = state
			.memory
			.context("the guest memory is not installed")?;
		let needs = state.vsock.needs_irq();
		let irq = state.irq;
		if state.ready && state.exec_key.is_none() && state.exec_error.is_none() {
			if let Some(command) = state.exec_command.take() {
				let request = ExecRequest::new("sh").arg("-c").arg(command);
				match state.kwtty.exec(&mut state.vsock, &request, now) {
					Ok(key) => state.exec_key = Some(key),
					Err(error) => {
						state.exec_error = Some(format!("{error:?}"));
						state.exit = Some(1);
					}
				}
			}
		}
		if let Some(key) = state.exec_key {
			if let Some(result) = state.kwtty.take_exec_result(key) {
				match result {
					Ok(result) => {
						let code = result
							.exit_code
							.map(i32::from)
							.unwrap_or_else(|| 128 + i32::from(result.signal.unwrap_or(0)));
						state.exit = Some(code);
						state.exec_result = Some(result);
					}
					Err(error) => {
						state.exec_error = Some(format!("{error:?}"));
						state.exit = Some(1);
					}
				}
				state.exec_key = None;
			}
		}
		let error = state.exec_error.clone();
		(memory, irq, needs, error)
	};
	if needs {
		if let Some(irq) = irq {
			let ptr = memory.data_ptr(&*ctx) as *mut u8;
			let len = memory.data_size(&*ctx);
			let mut raw = RawMem { ptr, len };
			// OR the bit, like the JS host's setIrqBits: the guest and other
			// CPUs set their own bits in the same word.
			let mut current = [0u8; 4];
			if raw.read_slice(irq, 4).map(|slice| current.copy_from_slice(slice)).is_some() {
				let word = (u32::from_le_bytes(current) | (1u32 << IRQ_VSOCK)).to_le_bytes();
				raw.write_slice(irq, &word);
			}
		}
	}
	if let Some(error) = error {
		bail!("{error}");
	}
	Ok(())
}

fn get_state<C>(store: &mut C) -> Result<i32>
where
	C: AsContextMut<Data = State> + HostCtx,
{
	let Some(f) = store.host_state().get_state else {
		return Ok(0);
	};
	let mut results = [Val::I32(0)];
	f.call(&mut *store, &[], &mut results)?;
	results[0]
		.i32()
		.ok_or_else(|| anyhow!("asyncify_get_state did not return an i32"))
}

fn call_asyncify<C>(store: &mut C, which: &str, arg: Option<u32>) -> Result<()>
where
	C: AsContextMut<Data = State> + HostCtx,
{
	let f = match which {
		"start_unwind" => store.host_state().start_unwind,
		"stop_unwind" => store.host_state().stop_unwind,
		"start_rewind" => store.host_state().start_rewind,
		"stop_rewind" => store.host_state().stop_rewind,
		_ => bail!("unknown asyncify export {which}"),
	};
	let Some(f) = f else {
		return Ok(());
	};
	let mut params = Vec::new();
	if let Some(v) = arg {
		params.push(Val::I32(v as i32));
	}
	f.call(&mut *store, &params, &mut [])?;
	Ok(())
}

fn read_mem<C>(memory: &Memory, store: &C, ptr: usize, len: usize) -> Result<Vec<u8>>
where
	C: AsContext<Data = State>,
{
	let mut buf = vec![0u8; len];
	memory.read(store, ptr, &mut buf)?;
	Ok(buf)
}

fn write_mem<C>(memory: &Memory, store: &mut C, ptr: usize, bytes: &[u8]) -> Result<()>
where
	C: AsContextMut<Data = State>,
{
	memory.write(store, ptr, bytes)?;
	Ok(())
}

fn read_u32<C>(memory: &Memory, store: &C, ptr: usize) -> Result<u32>
where
	C: AsContext<Data = State>,
{
	let mut b = [0u8; 4];
	memory.read(store, ptr, &mut b)?;
	Ok(u32::from_le_bytes(b))
}

fn write_u32<C>(memory: &Memory, store: &mut C, ptr: usize, value: u32) -> Result<()>
where
	C: AsContextMut<Data = State>,
{
	memory.write(store, ptr, &value.to_le_bytes())?;
	Ok(())
}

fn read_iovs<C>(memory: &Memory, store: &C, iovs: u32, n: u32) -> Result<Vec<(u32, u32)>>
where
	C: AsContext<Data = State>,
{
	let mut out = Vec::with_capacity(n as usize);
	for i in 0..n {
		let base = iovs as usize + i as usize * 8;
		let ptr = read_u32(memory, store, base)?;
		let len = read_u32(memory, store, base + 4)?;
		out.push((ptr, len));
	}
	Ok(out)
}

fn param_i32(params: &[Val], i: usize) -> Result<i32> {
	params
		.get(i)
		.and_then(Val::i32)
		.ok_or_else(|| anyhow!("param {i} is not i32: {:?}", params.get(i)))
}

fn param_i64(params: &[Val], i: usize) -> Result<i64> {
	params
		.get(i)
		.and_then(Val::i64)
		.ok_or_else(|| anyhow!("param {i} is not i64: {:?}", params.get(i)))
}

fn set_result(results: &mut [Val], i: usize, value: Val) -> Result<()> {
	if let Some(slot) = results.get_mut(i) {
		*slot = value;
	}
	Ok(())
}

fn dispatch(
	name: &str,
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
	result_types: &[ValType],
) -> Result<()> {
	if let Some(wall) = caller.data().wall {
		if wall.elapsed().as_millis() >= caller.data().wall_ms as u128 {
			bail!("host wall budget reached");
		}
	}
	if !caller.data().snapshot_armed
		&& caller.data().snapshot_path.is_some()
		&& caller.data().snapshot_at_switch > 0
		&& caller.data().switches >= caller.data().snapshot_at_switch
	{
		let memory = caller.data().memory.unwrap();
		if let Some(irq) = caller.data().irq {
			// Bit 8: snapshot; bit 11: drop clean caches before the park.
			write_u32(&memory, &mut *caller, irq as usize, (1 << IRQ_SNAPSHOT) | (1 << 11))?;
		}
		caller.data_mut().snapshot_armed = true;
		println!(
			"host: switch {} reached; snapshot IRQ 8/11 raised",
			caller.data().switches
		);
	}
	match name {
		"wasm_switch_to" => switch(name, caller, params, results),
		"wasm_snapshot_point" => wasm_snapshot_point(caller, params, results),
		"wasm_dump_stacktrace" => Ok(()),
		"wasm_driver_vsock_init" => {
			eprintln!("vsock: init call");
			let cid = param_i32(params, 0)? as u32;
			let rx_max = param_i32(params, 1)? as u32;
			let result = caller.data_mut().vsock.init(cid, rx_max);
			set_result(results, 0, Val::I32(result))?;
			Ok(())
		}
		"wasm_driver_vsock_send" => {
			eprintln!("vsock: send call");
			let header = param_i64(params, 0)? as u32;
			let data = param_i64(params, 1)? as u32;
			let len = param_i32(params, 2)? as u32;
			let memory = caller.data().memory.context("guest memory")?;
			let ptr = memory.data_ptr(&*caller) as *mut u8;
			let size = memory.data_size(&*caller);
			let raw = RawMem { ptr, len: size };
			let result = caller
				.data_mut()
				.vsock
				.guest_send_from(&raw, header, data, len);
			set_result(results, 0, Val::I32(result))?;
			Ok(())
		}
		"wasm_driver_vsock_rx_len" => {
			let result = caller.data().vsock.rx_len();
			eprintln!("vsock: rx_len -> {result}");
			set_result(results, 0, Val::I32(result as i32))?;
			Ok(())
		}
		"wasm_driver_vsock_recv" => {
			eprintln!("vsock: recv call");
			let buf = param_i64(params, 0)? as u32;
			let max = param_i32(params, 1)? as u32;
			let memory = caller.data().memory.context("guest memory")?;
			let ptr = memory.data_ptr(&*caller) as *mut u8;
			let size = memory.data_size(&*caller);
			let mut raw = RawMem { ptr, len: size };
			let dst = if buf == 0 { None } else { Some(buf) };
			let result = caller.data_mut().vsock.recv_into(&mut raw, dst, max);
			set_result(results, 0, Val::I32(result))?;
			Ok(())
		}
		"wasm_driver_vsock_keep" => {
			let guest_port = param_i32(params, 0)? as u32;
			let host_port = param_i32(params, 1)? as u32;
			let result = caller.data().vsock.keep(guest_port, host_port);
			set_result(results, 0, Val::I32(result))?;
			Ok(())
		}
		"args_sizes_get" => wasi_args_sizes_get(caller, params, results),
		"args_get" => wasi_args_get(caller, params, results),
		"random_get" => wasi_random_get(caller, params, results),
		"clock_time_get" => wasi_clock_time_get(caller, params, results),
		"proc_exit" => wasi_proc_exit(caller, params),
		"fd_write" => wasi_fd_write(caller, params, results),
		"fd_read" => wasi_fd_read(caller, params, results),
		"poll_oneoff" => wasi_poll_oneoff(caller, params, results),
		"sched_yield" => {
			service(&mut *caller)?;
			if caller.data().exit.is_some() {
				bail!("branch finished");
			}
			set_result(results, 0, Val::I32(0))?;
			Ok(())
		}
		"fd_prestat_get" => wasi_fd_prestat_get(caller, params, results),
		"path_open" => wasi_path_open(caller, params, results),
		"fd_close" => wasi_fd_close(caller, params, results),
		"fd_filestat_get" => wasi_fd_filestat_get(caller, params, results),
		"kw_host_jit_caps" => {
			set_result(results, 0, Val::I32(0))?;
			Ok(())
		}
		"kw_host_jit_compile" => {
			set_result(results, 0, Val::I32(-1))?;
			Ok(())
		}
		"kw_host_jit_free" => Ok(()),
		_ => stub(name, results, result_types),
	}
}

fn stub(name: &str, results: &mut [Val], result_types: &[ValType]) -> Result<()> {
	let init = name.ends_with("_init");
	let value = if init {
		ENODEV
	} else if name == "wasm_driver_block_info" || name == "wasm_driver_virtio_init" {
		ENODEV
	} else {
		0
	};
	for (slot, ty) in results.iter_mut().zip(result_types.iter()) {
		*slot = match ty {
			ValType::I32 => Val::I32(value),
			ValType::I64 => Val::I64(value as i64),
			ValType::F32 => Val::F32(0),
			ValType::F64 => Val::F64(0),
			ValType::V128 => Val::V128(0u128.into()),
			other => bail!("unsupported result type {other:?} for {name}"),
		};
	}
	Ok(())
}

fn wasm_snapshot_point(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let result = param_i32(params, 0)?;
	let _blocker = param_i64(params, 1)?;
	let free_map = param_i64(params, 2)? as u32;
	let free_bits = param_i64(params, 3)? as u32;
	if caller.data().snapshot_path.is_none() {
		set_result(results, 0, Val::I32(0))?;
		return Ok(());
	}
	if result != 0 {
		set_result(results, 0, Val::I32(-16))?;
		return Ok(());
	}
	// The snapshot task map is not saved: the kernel marks every parked task
	// TIF_NEVER_RUN, so a restore starts with an empty host table and each
	// first switch is isNew=1 on a fresh stack. Persisting a map here would
	// rewind stacks that no longer exist (ABI spec §4.3).
	let memory = caller.data().memory.unwrap();
	let mut mem = memory.data(&*caller).to_vec();
	let bits = free_bits as usize;
	let map_len = if bits > 0 { bits.div_ceil(8) } else { 0 };
	let mut free = vec![0u8; map_len];
	if map_len > 0 {
		memory.read(&*caller, free_map as usize, &mut free)?;
	}
	let page = 4096usize;
	let pages = bits.min(mem.len() / page).min(free.len() * 8);
	let mut skipped = 0u64;
	for p in 0..pages {
		if free[p >> 3] & (1 << (p & 7)) != 0 {
			let start = p * page;
			mem[start..start + page].fill(0);
			skipped += 1;
		}
	}
	let monotonic_ms = caller.data().wasi.mono.elapsed().as_millis() as f64;
	caller.data_mut().snapshot = Some(SnapshotCapture {
		memory: mem,
		free_bytes: skipped * page as u64,
		monotonic_ms,
	});
	// A stop snapshot: unwind the root stack; the entry export returns and the
	// run loop stops after stop_unwind. Do not return an error (that is a trap,
	// not an Asyncify unwind).
	let slice = caller
		.data()
		.current
		.and_then(|cur| caller.data().tasks.get(&cur).map(|t| t.slice))
		.or_else(|| caller.data().tasks.values().next().map(|t| t.slice));
	if let Some(slice) = slice {
		reset_slice(caller, slice)?;
		call_asyncify(&mut *caller, "start_unwind", Some(slice))?;
	}
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

// ---------------------------------------------------------------------------
// Asyncify switching

fn switch(
	_name: &str,
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let prev = param_i64(params, 0)?;
	let next = param_i64(params, 1)?;
	let is_new = param_i32(params, 2)? != 0;
	let prev_dead = param_i32(params, 3)? != 0;
	let state = get_state(&mut *caller)?;
	if state == 2 {
		// Replay: the host already rewound this task's slice. Return the task
		// that resumed it.
		call_asyncify(&mut *caller, "stop_rewind", None)?;
		let resumer = caller
			.data()
			.current
			.and_then(|cur| caller.data().tasks.get(&cur).map(|t| t.resumer))
			.unwrap_or(0);
		set_result(results, 0, Val::I64(resumer))?;
		return Ok(());
	}
	if state != 0 {
		bail!("wasm_switch_to in asyncify state {state}");
	}
	service(&mut *caller)?;
	{
		if caller.data().arena == 0 {
			let mem = caller.data().memory.unwrap();
			let arena_sym = caller.data().arena_sym;
			let bytes_sym = caller.data().bytes_sym;
			let arena = read_u32(&mem, &*caller, arena_sym as usize)?;
			let bytes = read_u32(&mem, &*caller, bytes_sym as usize)?;
			let st = caller.data_mut();
			st.arena = arena;
			st.arena_bytes = bytes;
			println!(
				"host: arena {arena:#x} ({} MiB) at the first switch, {} slices",
				bytes / (1024 * 1024),
				bytes / (STRIDE + GUARD)
			);
			if arena == 0 || bytes == 0 {
				bail!("the kernel has no Asyncify arena (CONFIG_KW_ASYNCIFY)");
			}
		}
		let st = caller.data_mut();
		if st.current.is_none() {
			// The first switch is the init task, started by `_start`.
			st.current = Some(prev as u64);
			let root = st.initial_root;
			ensure_task(st, prev as u64, root)?;
		}
		if st.pending.is_some() {
			bail!("nested wasm_switch_to");
		}
		st.pending = Some(Switch {
			prev,
			next,
			is_new,
			prev_dead,
		});
	}
	let slice = caller
		.data()
		.current
		.and_then(|cur| caller.data().tasks.get(&cur).map(|t| t.slice));
	let Some(slice) = slice else {
		set_result(results, 0, Val::I64(0))?;
		return Ok(());
	};
	if caller.data().start_unwind.is_some() {
		reset_slice(caller, slice)?;
		call_asyncify(&mut *caller, "start_unwind", Some(slice))?;
	}
	set_result(results, 0, Val::I64(0))?;
	Ok(())
}

fn ensure_task(st: &mut State, ptr: u64, root: Root) -> Result<()> {
	if st.tasks.contains_key(&ptr) {
		return Ok(());
	}
	let slots = st.arena_bytes / (STRIDE + GUARD);
	if st.next_slot >= slots {
		bail!("asyncify arena exhausted ({} slices)", slots);
	}
	let slice = st.arena + st.next_slot * (STRIDE + GUARD);
	st.next_slot += 1;
	st.tasks.insert(ptr, Task { slice, root, resumer: 0 });
	Ok(())
}

fn reset_slice(caller: &mut Caller<'_, State>, slice: u32) -> Result<()> {
	let memory = caller.data().memory.unwrap();
	// Header [cursor, end]; saved words from +8 to +STRIDE.
	let cursor = slice + 8;
	let end = slice + STRIDE;
	write_mem(&memory, &mut *caller, slice as usize, &cursor.to_le_bytes())?;
	write_mem(&memory, &mut *caller, slice as usize + 4, &end.to_le_bytes())?;
	write_mem(&memory, &mut *caller, (slice + STRIDE) as usize, &GUARD_WORD.to_le_bytes())?;
	Ok(())
}

fn saved_bytes(caller: &Caller<'_, State>, slice: u32) -> Result<u32> {
	let cursor = read_u32(&caller.data().memory.unwrap(), caller, slice as usize)?;
	let base = read_u32(&caller.data().memory.unwrap(), caller, slice as usize + 4)?;
	if cursor < base {
		bail!("asyncify cursor {cursor:#x} < end {base:#x}");
	}
	Ok(base - cursor)
}

fn check_guard(caller: &Caller<'_, State>, slice: u32) -> Result<()> {
	let guard = read_u32(&caller.data().memory.unwrap(), caller, (slice + STRIDE) as usize)?;
	if guard != GUARD_WORD {
		bail!("asyncify slice {slice:#x} guard was {guard:#x}; stack overflow");
	}
	Ok(())
}

fn call_root(
	store: &mut Store<State>,
	start: Func,
	resume: Func,
	ret_from_fork: Func,
	root: Root,
) -> Result<()> {
	match root {
		Root::Start => {
			start.call(&mut *store, &[], &mut [])?;
		}
		Root::Resume => {
			resume.call(&mut *store, &[], &mut [])?;
		}
		Root::Fork { prev, next } => {
			let mut results = [];
			ret_from_fork.call(
				&mut *store,
				&[Val::I64(prev), Val::I64(next)],
				&mut results,
			)?;
		}
	}
	Ok(())
}

fn run_guest(store: &mut Store<State>, start: Func, resume: Func, ret_from_fork: Func, restored: bool) -> Result<()> {
	let _t = Instant::now();
	let entry = if restored { resume } else { start };
	entry.call(&mut *store, &[], &mut [])?;
	let mut first = true;
	loop {
		let state = get_state(&mut *store)?;
		if state == 1 {
			call_asyncify(&mut *store, "stop_unwind", None)?;
		}
		service(store)?;
		if store.data().snapshot.is_some() {
			println!("host: snapshot captured; stopping after stop_unwind");
			return Ok(());
		}
		if let Some(code) = store.data().exit {
			println!("host: kernel exit {code} after {} switches", store.data().switches);
			return Ok(());
		}
		let Some(sw) = store.data_mut().pending.take() else {
			if state == 0 {
				println!("host: kernel returned without a pending switch; stopping");
				return Ok(());
			}
			continue;
		};
		if store.data().switches >= store.data().max_switches {
			println!(
				"host: stopping after {} switches (--max-switches)",
				store.data().switches
			);
			return Ok(());
		}
		let (current_slice, tasks_len) = {
			let st = store.data_mut();
			st.switches += 1;
			if sw.prev_dead {
				st.tasks.remove(&(sw.prev as u64));
			}
			let slice = st.current.and_then(|cur| st.tasks.get(&cur).map(|t| t.slice));
			(slice, st.tasks.len())
		};
		if let Some(slice) = current_slice {
			let log = first || store.data().switches <= 20 || store.data().switches % 100 == 0;
			let saved = if log { saved_bytes_store(store, slice)? } else { 0 };
			check_guard_store(store, slice)?;
			if log {
				first = false;
				println!(
					"switch #{:4}: prev={:#x} next={:#x} new={} dead={} saved={}B tasks={}",
					store.data().switches,
					sw.prev as u64,
					sw.next as u64,
					sw.is_new as u8,
					sw.prev_dead as u8,
					saved,
					tasks_len
				);
			}
		}
		if sw.is_new {
			{
				let st = store.data_mut();
				ensure_task(
					st,
					sw.next as u64,
					Root::Fork {
						prev: sw.prev,
						next: sw.next,
					},
				)?;
				st.current = Some(sw.next as u64);
			}
			call_root(store, start, resume, ret_from_fork, Root::Fork { prev: sw.prev, next: sw.next })?;
		} else {
			let (slice, root) = {
				let st = store.data_mut();
				let task = st
					.tasks
					.get_mut(&(sw.next as u64))
					.ok_or_else(|| anyhow!("switch to unknown task {:#x}", sw.next))?;
				task.resumer = sw.prev;
				(task.slice, task.root)
			};
			call_asyncify(&mut *store, "start_rewind", Some(slice))?;
			store.data_mut().current = Some(sw.next as u64);
			call_root(store, start, resume, ret_from_fork, root)?;
		}
	}
}

fn saved_bytes_store(store: &Store<State>, slice: u32) -> Result<u32> {
	let memory = store.data().memory.unwrap();
	let cursor = read_u32(&memory, store, slice as usize)?;
	Ok(cursor.saturating_sub(slice + 8))
}

fn check_guard_store(store: &Store<State>, slice: u32) -> Result<()> {
	let memory = store.data().memory.unwrap();
	let guard = read_u32(&memory, store, (slice + STRIDE) as usize)?;
	if guard != GUARD_WORD {
		bail!("asyncify slice {slice:#x} guard was {guard:#x}; stack overflow");
	}
	Ok(())
}

// ---------------------------------------------------------------------------
// WASI

fn wasi_args_sizes_get(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let argc = param_i32(params, 0)? as usize;
	let size = param_i32(params, 1)? as usize;
	let memory = caller.data().memory.unwrap();
	let total: usize = caller.data().wasi.args.iter().map(|a| a.len()).sum();
	let count = caller.data().wasi.args.len() as u32;
	write_u32(&memory, &mut *caller, argc, count)?;
	write_u32(&memory, &mut *caller, size, total as u32)?;
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

fn wasi_args_get(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let mut argv = param_i32(params, 0)? as usize;
	let mut buf = param_i32(params, 1)? as usize;
	let memory = caller.data().memory.unwrap();
	let args = caller.data().wasi.args.clone();
	for arg in &args {
		write_u32(&memory, &mut *caller, argv, buf as u32)?;
		write_mem(&memory, &mut *caller, buf, arg)?;
		argv += 4;
		buf += arg.len();
	}
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

fn wasi_random_get(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let ptr = param_i32(params, 0)? as usize;
	let len = param_i32(params, 1)? as usize;
	let memory = caller.data().memory.unwrap();
	let mut rng = caller.data_mut().wasi.rng;
	let mut bytes = vec![0u8; len];
	for b in bytes.iter_mut() {
		rng ^= rng << 13;
		rng ^= rng >> 7;
		rng ^= rng << 17;
		*b = rng as u8;
	}
	caller.data_mut().wasi.rng = rng;
	write_mem(&memory, &mut *caller, ptr, &bytes)?;
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

fn wasi_clock_time_get(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	service(&mut *caller)?;
	if caller.data().exit.is_some() {
		bail!("branch finished");
	}
	let id = param_i32(params, 0)?;
	let out = param_i64(params, 1)? as usize;
	let memory = caller.data().memory.unwrap();
	let ns = if id == 0 {
		SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.unwrap_or_default()
			.as_nanos()
	} else {
		caller.data().wasi.mono.elapsed().as_nanos()
	};
	write_mem(&memory, &mut *caller, out, &(ns as u64).to_le_bytes())?;
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

fn wasi_proc_exit(caller: &mut Caller<'_, State>, params: &[Val]) -> Result<()> {
	let code = param_i32(params, 0)?;
	caller.data_mut().exit = Some(code);
	Ok(())
}

fn wasi_fd_write(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let fd = param_i32(params, 0)? as u32;
	let iovs = param_i32(params, 1)? as u32;
	let n = param_i32(params, 2)? as u32;
	let nwritten = param_i32(params, 3)? as usize;
	let memory = caller.data().memory.unwrap();
	match caller.data().wasi.fds.get(&fd) {
		Some(Fd::Stdout) | Some(Fd::Stderr) => {}
		_ => {
			set_result(results, 0, Val::I32(EBADF))?;
			return Ok(());
		}
	}
	let mut total = 0u32;
	for (ptr, len) in read_iovs(&memory, &*caller, iovs, n)? {
		if len == 0 {
			continue;
		}
		let bytes = read_mem(&memory, &*caller, ptr as usize, len as usize)?;
		if fd == 2 {
			std::io::stderr().write_all(&bytes)?;
		} else {
			std::io::stdout().write_all(&bytes)?;
		}
		if std::env::var_os("ARMORY_TRACE_FD").is_some() {
			eprintln!(
				"trace: fd_write fd={fd} len={} {:?}",
				len,
				String::from_utf8_lossy(&bytes[..bytes.len().min(80)])
			);
		}
		{
			let state = caller.data_mut();
			state.console.extend_from_slice(&bytes);
			if state.console.len() > 65536 {
				let drop = state.console.len() - 65536;
				state.console.drain(..drop);
			}
			if bytes.windows(b"base shell".len()).any(|w| w == b"base shell")
				|| bytes.windows(b"~ #".len()).any(|w| w == b"~ #")
			{
				state.ready = true;
			}
			let marker = state.stop_marker.clone();
			if !marker.is_empty()
				&& state.console.windows(marker.len()).any(|w| w == marker)
			{
				if state.snapshot_path.is_some() && !state.snapshot_armed {
					let irq = state.irq;
					state.snapshot_armed = true;
					if let Some(irq) = irq {
						write_u32(&memory, &mut *caller, irq as usize, (1 << IRQ_SNAPSHOT) | (1 << 11))?;
					}
				} else if state.snapshot_path.is_none() && state.exit.is_none() {
					state.exit = Some(0);
				}
			}
		}
		total += len;
	}
	std::io::stdout().flush()?;
	write_u32(&memory, &mut *caller, nwritten, total)?;
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

fn wasi_fd_read(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let fd = param_i32(params, 0)? as u32;
	let iovs = param_i32(params, 1)? as u32;
	let n = param_i32(params, 2)? as u32;
	let nread = param_i32(params, 3)? as usize;
	let memory = caller.data().memory.unwrap();
	let iov = read_iovs(&memory, &*caller, iovs, n)?;
	if std::env::var_os("ARMORY_TRACE_FD").is_some() {
		eprintln!("trace: fd_read fd={fd} want={n} stdin={}", caller.data().wasi.stdin.len());
	}
	if fd == 0 {
		if caller.data().wasi.stdin.is_empty() {
			set_result(results, 0, Val::I32(EAGAIN))?;
			return Ok(());
		}
		let mut total = 0u32;
		for (ptr, len) in iov {
			for _ in 0..len {
				let Some(byte) = caller.data_mut().wasi.stdin.pop_front() else {
					break;
				};
				write_mem(&memory, &mut *caller, ptr as usize + total as usize, &[byte])?;
				total += 1;
			}
			if total >= len {
				break;
			}
		}
		write_u32(&memory, &mut *caller, nread, total)?;
		set_result(results, 0, Val::I32(0))?;
		return Ok(());
	}
	let (data, mut pos) = match caller.data().wasi.fds.get(&fd) {
		Some(Fd::File { data, pos }) => (data.clone(), *pos),
		Some(Fd::Stdin) => {
			set_result(results, 0, Val::I32(EAGAIN))?;
			return Ok(());
		}
		_ => {
			set_result(results, 0, Val::I32(EBADF))?;
			return Ok(());
		}
	};
	let mut total = 0u32;
	for (ptr, len) in iov {
		let take = (len as usize).min(data.len().saturating_sub(pos));
		if take == 0 {
			break;
		}
		let chunk = data[pos..pos + take].to_vec();
		write_mem(&memory, &mut *caller, ptr as usize, &chunk)?;
		pos += take;
		total += take as u32;
		if take < len as usize {
			break;
		}
	}
	if let Some(Fd::File { pos: p, .. }) = caller.data_mut().wasi.fds.get_mut(&fd) {
		*p = pos;
	}
	write_u32(&memory, &mut *caller, nread, total)?;
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

fn wasi_poll_oneoff(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	service(&mut *caller)?;
	let inp = param_i32(params, 0)? as usize;
	let out = param_i32(params, 1)? as usize;
	let nsubs = param_i32(params, 2)? as u32;
	let nevents = param_i32(params, 3)? as usize;
	if nsubs == 0 {
		set_result(results, 0, Val::I32(EINVAL))?;
		return Ok(());
	}
	let memory = caller.data().memory.unwrap();
	// The kernel's idle waits on a clock subscription. A synchronous host
	// cannot park the engine thread, so it reports the clock event at once:
	// the kernel's timer advances and its scheduler can run the ready tasks.
	// Without this, the idle task spins and the boot starves after the first
	// few kernel threads (observed at the "Memory:" line).
	let mut written = 0u32;
	for i in 0..nsubs {
		let b = inp + 48 * i as usize;
		let userdata = {
			let mut x = [0u8; 8];
			memory.read(&*caller, b, &mut x)?;
			u64::from_le_bytes(x)
		};
		let tag = {
			let mut x = [0u8; 1];
			memory.read(&*caller, b + 8, &mut x)?;
			x[0]
		};
		let mut ev = [0u8; 32];
		ev[0..8].copy_from_slice(&userdata.to_le_bytes());
		ev[10] = tag;
		if tag == 0 {
			// Clock: ready at once (the sync host cannot park the engine).
		} else if tag == 1 {
			let fd = {
				let mut x = [0u8; 4];
				memory.read(&*caller, b + 16, &mut x)?;
				u32::from_le_bytes(x)
			};
			if fd != 0 || caller.data().wasi.stdin.is_empty() {
				continue;
			}
			let n = caller.data().wasi.stdin.len() as u64;
			ev[16..24].copy_from_slice(&n.to_le_bytes());
		} else {
			continue;
		}
		write_mem(&memory, &mut *caller, out + 32 * written as usize, &ev)?;
		written += 1;
	}
	write_u32(&memory, &mut *caller, nevents, written)?;
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

fn wasi_fd_prestat_get(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let fd = param_i32(params, 0)? as u32;
	let buf = param_i32(params, 1)? as usize;
	let memory = caller.data().memory.unwrap();
	let name_len = match caller.data().wasi.fds.get(&fd) {
		Some(Fd::Dir { name, .. }) => Some(name.len() as u32),
		_ => None,
	};
	match name_len {
		Some(name_len) => {
			write_u32(&memory, &mut *caller, buf, 0)?;
			write_u32(&memory, &mut *caller, buf + 4, name_len)?;
			set_result(results, 0, Val::I32(0))?;
		}
		None => {
			set_result(results, 0, Val::I32(EBADF))?;
		}
	}
	Ok(())
}

fn wasi_path_open(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let dirfd = param_i32(params, 0)? as u32;
	let path = param_i32(params, 2)? as usize;
	let path_len = param_i32(params, 3)? as usize;
	let oflags = param_i32(params, 4)? as u32;
	let opened = param_i32(params, 8)? as usize;
	let memory = caller.data().memory.unwrap();
	let raw = read_mem(&memory, &*caller, path, path_len)?;
	let name = String::from_utf8_lossy(&raw)
		.trim_start_matches('/')
		.to_string();
	let file = match caller.data().wasi.fds.get(&dirfd) {
		Some(Fd::Dir { files, .. }) => files.get(&name).cloned(),
		Some(_) => {
			set_result(results, 0, Val::I32(ENOTDIR))?;
			return Ok(());
		}
		None => {
			set_result(results, 0, Val::I32(EBADF))?;
			return Ok(());
		}
	};
	let data = match file {
		Some(data) => data,
		None => {
			set_result(results, 0, Val::I32(ENOENT))?;
			return Ok(());
		}
	};
	if oflags & 1 != 0 || oflags & 8 != 0 {
		set_result(results, 0, Val::I32(EROFS))?;
		return Ok(());
	}
	let fd = caller.data().wasi.next_fd;
	caller.data_mut().wasi.next_fd += 1;
	caller
		.data_mut()
		.wasi
		.fds
		.insert(fd, Fd::File { data, pos: 0 });
	write_u32(&memory, &mut *caller, opened, fd)?;
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}

fn wasi_fd_close(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let fd = param_i32(params, 0)? as u32;
	let errno = if matches!(caller.data().wasi.fds.get(&fd), Some(Fd::File { .. })) {
		caller.data_mut().wasi.fds.remove(&fd);
		0
	} else {
		EBADF
	};
	set_result(results, 0, Val::I32(errno))?;
	Ok(())
}

fn wasi_fd_filestat_get(
	caller: &mut Caller<'_, State>,
	params: &[Val],
	results: &mut [Val],
) -> Result<()> {
	let fd = param_i32(params, 0)? as u32;
	let buf = param_i32(params, 1)? as usize;
	let memory = caller.data().memory.unwrap();
	let (filetype, size) = match caller.data().wasi.fds.get(&fd) {
		Some(Fd::File { data, .. }) => (FILETYPE_REGULAR_FILE, data.len() as u64),
		Some(Fd::Dir { .. }) => (FILETYPE_DIRECTORY, 0),
		Some(Fd::Stdin) | Some(Fd::Stdout) | Some(Fd::Stderr) => (FILETYPE_CHARACTER_DEVICE, 0),
		None => {
			set_result(results, 0, Val::I32(EBADF))?;
			return Ok(());
		}
	};
	let mut out = [0u8; 64];
	out[16] = filetype;
	out[24..32].copy_from_slice(&1u64.to_le_bytes());
	out[32..40].copy_from_slice(&size.to_le_bytes());
	write_mem(&memory, &mut *caller, buf, &out)?;
	set_result(results, 0, Val::I32(0))?;
	Ok(())
}
