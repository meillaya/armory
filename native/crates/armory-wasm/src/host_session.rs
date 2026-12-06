// A reusable Wasmtime session: compile the Asyncify kernel once, then run
// independent branches that restore a CoW snapshot image, patch the fault
// gate, drive a console command/checker, and return the machine state.
//
// This is the native chaos runner's engine. `host::run` (the one-shot fire /
// boot path) keeps its own copy of the boot wiring; the branch path here is
// the shared-engine one that makes 200 parallel branches practical.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use armory_core::abi::{read_fault_layout, read_fault_rule, write_fault, FaultRule, FaultRuleState};
use armory_core::journal::KernelMeta;
use wasmtime::{Config, Engine, Instance, Linker, Memory, MemoryType, Module, Store, ValType};

use super::*;
use armory_host_abi::{ExecResult, KwttyHost, VsockHost};
use crate::memory::{MmapMemory, SnapshotImage};

/// A compiled kernel session. Cheap to share across threads: the Engine and
/// Module are Send+Sync and the per-branch work lives in branch().
pub struct Session {
	pub kernel: String,
	pub kernel_sha: String,
	pub cmdline: String,
	pub initrd: Option<Vec<u8>>,
	pub plain: bool,
	engine: Engine,
	module: Module,
}

/// One fault branch's patch: the kw_fault address and the exact rule.
pub struct FaultPatch {
	pub address: u32,
	pub rules: Vec<FaultRule>,
}

/// Everything one branch needs.
pub struct BranchSpec {
	/// The snapshot image to restore (None: boot from scratch).
	pub image: Option<Arc<SnapshotImage>>,
	pub restoring: bool,
	/// Console input queued before the guest runs (the command/checker).
	pub input: String,
	/// Console input the restored snapshot already carried.
	pub restore_input: Vec<u8>,
	pub memory_mib: u32,
	pub wall_ms: u64,
	pub max_switches: u32,
	/// A console marker that ends the branch (the checker's echo).
	pub stop_marker: Vec<u8>,
	/// Enable the final snapshot at the stop marker (the finding).
	pub snapshot: bool,
	/// The fault gate patch, if any.
	pub fault: Option<FaultPatch>,
	/// A command to run through the guest's kwtty service once the shell is
	/// ready (the native vm.exec).
	pub exec: Option<String>,
	/// The vsock device state from the snapshot's devices.vsock.
	pub vsock: Option<armory_host_abi::VsockSnapshot>,
	/// Queue the base shell's cursor-position reply before the console
	/// input. The console path needs it to reach the prompt; the raw
	/// command path (as the Node host's vm.exec) does not.
	pub cursor: bool,
}

/// What a branch produced.
pub struct BranchOutcome {
	pub console: Vec<u8>,
	pub switches: u32,
	pub exit: Option<i32>,
	pub error: Option<String>,
	/// The kernel's snapshot at the stop marker, when requested.
	pub snapshot: Option<SnapshotCapture>,
	pub banner: String,
	pub kernel_meta: KernelMeta,
	pub fault: Option<FaultRuleState>,
	pub exec: Option<ExecResult>,
	pub exec_error: Option<String>,
	pub ms: u64,
}

impl Session {
	pub fn new(options: &HostOptions) -> Result<Self> {
		let bytes = std::fs::read(&options.kernel)
			.with_context(|| format!("reading {}", options.kernel))?;
		let kernel_sha = armory_core::chunk::sha256(&bytes);
		let (initrd, cmdline) = bundle_parts(&bytes)?;
		let mut config = Config::new();
		config.wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Enable);
		config.memory_init_cow(true);
		config.with_host_memory(Arc::new(crate::memory::SnapshotMemoryCreator));
		let engine = Engine::new(&config)?;
		let t = Instant::now();
		let module = Module::from_binary(&engine, &bytes)
			.map_err(|e| anyhow!("compiling the kernel: {e}"))?;
		println!("session: compiled {} in {:?}", options.kernel, t.elapsed());
		Ok(Self {
			kernel: options.kernel.clone(),
			kernel_sha,
			cmdline: cmdline.unwrap_or_else(|| "console=hvc0 rdinit=/init".to_string()),
			initrd,
			plain: options.plain,
			engine,
			module,
		})
	}

	pub fn dump(&self) {
		for import in self.module.imports() {
			println!("import {} {} {:?}", import.module(), import.name(), import.ty());
		}
		for export in self.module.exports() {
			println!("export {} {:?}", export.name(), export.ty());
		}
	}

	pub fn branch(&self, spec: BranchSpec) -> Result<BranchOutcome> {
		let started = Instant::now();
		let restoring = spec.restoring;
		let pages = match &spec.image {
			Some(image) => (image.size() / 65536) as u32,
			None => spec.memory_mib.max(1) * 16,
		};
		let mut stdin = std::collections::VecDeque::new();
		// The base shell's line editor asks the terminal for its cursor
		// position before it prints the prompt. Even an executor-only branch
		// with no console input must answer that query, or the shell never
		// becomes ready and the kwtty exec is never started.
		if !spec.input.is_empty() || spec.exec.is_some() {
			if spec.cursor {
				stdin.extend(b"\x1b[1;1R");
			}
			if !spec.input.is_empty() {
				stdin.extend(spec.input.bytes());
			}
			stdin.push_back(b'\n');
		}
		stdin.extend(spec.restore_input.iter().copied());
		let store_path = armory_core::chunk::default_store_location();
		let mut store = Store::new(
			&self.engine,
			State {
				memory: None,
				wasi: WasiState {
					args: make_args(&self.cmdline),
					fds: HashMap::new(),
					next_fd: 4,
					mono: Instant::now(),
					rng: 0x9e37_79b9_7f4a_7c15 ^ std::process::id() as u64,
					stdin,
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
				max_switches: spec.max_switches,
				wall: if spec.wall_ms > 0 {
					Some(Instant::now())
				} else {
					None
				},
				wall_ms: spec.wall_ms,
				started: Instant::now(),
				initial_root: if restoring { Root::Resume } else { Root::Start },
				snapshot_path: if spec.snapshot {
					Some(PathBuf::from("/tmp/armory-branch.snap"))
				} else {
					None
				},
				store_path,
				kernel_meta: None,
				banner: String::new(),
				irq: None,
				snapshot_armed: false,
				snapshot_at_switch: 0,
				snapshot: None,
				console: Vec::new(),
				stop_marker: spec.stop_marker.clone(),
				vsock: VsockHost::new(),
				kwtty: KwttyHost::new(),
				exec_command: spec.exec.clone(),
				exec_key: None,
				exec_result: None,
				exec_error: None,
				ready: false,
			},
		);
		{
			let wasi = &mut store.data_mut().wasi;
			wasi.fds.insert(0, Fd::Stdin);
			wasi.fds.insert(1, Fd::Stdout);
			wasi.fds.insert(2, Fd::Stderr);
			let mut files = HashMap::new();
			if let Some(initrd) = &self.initrd {
				files.insert("initrd".to_string(), Arc::new(initrd.clone()));
			}
			wasi.fds.insert(
				3,
				Fd::Dir {
					name: b"/".to_vec(),
					files,
				},
			);
		}
		let memory = Memory::new(
			&mut store,
			MemoryType::new(pages, Some(pages)).map_err(|e| anyhow!("{e}"))?,
		)?;
		store.data_mut().memory = Some(memory);
		let mut linker: Linker<State> = Linker::new(&self.engine);
		linker.define(&mut store, "env", "memory", memory)?;
		for import in self.module.imports() {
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
			.instantiate(&mut store, &self.module)
			.map_err(|e| anyhow!("instantiating: {e}"))?;
		if let Some(image) = &spec.image {
			let memory = store.data().memory.unwrap();
			let Some(mapped) = memory.linear_memory::<MmapMemory, State>(&mut store) else {
				bail!("the guest memory is not the snapshot MmapMemory");
			};
			mapped.remap(image).with_context(|| "mapping the snapshot image")?;
		}
		let start = instance.get_func(&mut store, "_start").context("_start")?;
		let resume = instance.get_func(&mut store, "kw_resume").context("kw_resume")?;
		let ret_from_fork = instance.get_func(&mut store, "ret_from_fork").context("ret_from_fork")?;
		let start_unwind = instance.get_func(&mut store, "asyncify_start_unwind");
		let stop_unwind = instance.get_func(&mut store, "asyncify_stop_unwind");
		let start_rewind = instance.get_func(&mut store, "asyncify_start_rewind");
		let stop_rewind = instance.get_func(&mut store, "asyncify_stop_rewind");
		let get_state = instance.get_func(&mut store, "asyncify_get_state");
		if !self.plain && start_unwind.is_none() {
			bail!("the kernel has no Asyncify exports");
		}
		let arena_sym = global_u32(&mut store, &instance, "kw_asyncify_arena")?;
		let bytes_sym = global_u32(&mut store, &instance, "kw_asyncify_bytes")?;
		let banner_ptr = instance
			.get_global(&mut store, "linux_banner")
			.map(|_g| global_u32(&mut store, &instance, "linux_banner").unwrap_or(0))
			.unwrap_or(0);
		let mut banner = String::new();
		if banner_ptr != 0 {
			let bytes = read_mem(&store.data().memory.unwrap(), &store, banner_ptr as usize, 256)
				.unwrap_or_default();
			banner = bytes.iter().take_while(|b| **b != 0).map(|b| *b as char).collect();
		}
		let irq = match instance.get_global(&mut store, "wasm_host_irqs") {
			Some(_) => Some(global_u32(&mut store, &instance, "wasm_host_irqs")?),
			None => None,
		};
		let release = banner
			.strip_prefix("Linux version ")
			.and_then(|rest| rest.split(' ').next())
			.unwrap_or("")
			.to_string();
		let kernel_meta = KernelMeta {
			release,
			source: "file".to_string(),
			path: Some(self.kernel.clone()),
			sha256: Some(self.kernel_sha.clone()),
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
			state.kernel_meta = Some(kernel_meta.clone());
			state.irq = irq;
		}
		if restoring {
			let memory = store.data().memory.unwrap();
			let arena = read_u32(&memory, &store, arena_sym as usize)?;
			let arena_bytes = read_u32(&memory, &store, bytes_sym as usize)?;
			let state = store.data_mut();
			state.arena = arena;
			state.arena_bytes = arena_bytes;
		}
		if let Some(device) = spec.vsock {
			store
				.data_mut()
				.vsock
				.restore(&armory_host_abi::VsockRestore {
					device,
					keep: Default::default(),
				})
				.map_err(|e| anyhow!("restoring the vsock device: {e}"))?;
		}
		if let Some(fault) = &spec.fault {
			let memory = store.data().memory.unwrap();
			let data = memory.data_mut(&mut store);
			write_fault(data, fault.address as usize, &fault.rules, true)
				.map_err(|e| anyhow!("patching the fault gate: {e}"))?;
		}
		let result = run_guest(&mut store, start, resume, ret_from_fork, restoring);
		let error = result.err().map(|e| format!("{e:#}")).and_then(|text| {
			if text.contains("branch finished")
				|| text.contains("host wall budget")
				|| text.contains("snapshot captured")
			{
				None
			} else {
				Some(text)
			}
		});
		let state = store.data();
		let console = state.console.clone();
		let switches = state.switches;
		let exit = state.exit;
		let snapshot = state.snapshot.clone();
		let exec = state.exec_result.clone();
		let exec_error = state.exec_error.clone();
		let fault = if let Some(fault) = &spec.fault {
			let memory = state.memory.unwrap();
			let data = memory.data(&store);
			read_fault_layout(data, fault.address as usize)
				.ok()
				.and_then(|layout| read_fault_rule(data, fault.address as usize, layout, 0).ok())
		} else {
			None
		};
		Ok(BranchOutcome {
			console,
			switches,
			exit,
			error,
			snapshot,
			banner,
			kernel_meta,
			fault,
			exec,
			exec_error,
			ms: started.elapsed().as_millis() as u64,
		})
	}
}
