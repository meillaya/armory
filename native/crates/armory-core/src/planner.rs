//! The chaos planner (`src/chaos.mjs` `planChaos`).
//!
//! A journal is a clean run: the command's syscalls and a checkpoint before it.
//! The planner turns every interesting I/O call into a fault branch: it pairs
//! each enter with its exit, follows the fds each call names, and counts the
//! matching calls the recording made before the target (the `skip` the fault
//! gate will use). A branch that starts from a mid-run point uses
//! `mode: "resume"`; one that replays from the checkpoint uses
//! `mode: "replay"`. A `powerloss` branch rolls back to the last `fsync` point
//! before a write and kills the process there.
//!
//! Pure and deterministic: no VMs, no filesystem, no clock.

use std::collections::{HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::abi::{
    action as abi_action, flags as abi_flags, format_fault, match_path, when, FaultRule,
};
use crate::error::{Error, Result};
use crate::journal::{Checkpoint, Journal, Point, TraceEvent};
use crate::syscalls::{syscall_name, syscall_nr};
use crate::util::js_to_uint32;

/// How many records a branch may replay before it is skipped (`maxReplay`).
pub const DEFAULT_MAX_REPLAY: i64 = 50_000;

/// The default number of branches.
pub const DEFAULT_MAX: usize = 200;

/// The fault kinds the planner can inject, in the JS `FAULT_NAMES` order.
pub const FAULT_NAMES: [&str; 6] = [
    "errno",
    "short",
    "crash",
    "eintr",
    "post-error",
    "powerloss",
];

// The action/flag aliases keep the planner readable; the values come from abi.
const ACTION_EINTR: u32 = abi_action::EINTR;
const ACTION_ERR: u32 = abi_action::ERR;
const ACTION_RET: u32 = abi_action::RET;
const ACTION_SET_ARG: u32 = abi_action::SET_ARG;
const FLAG_KILL: u32 = abi_flags::KILL;
const FLAG_PARK: u32 = abi_flags::PARK;
const MATCH_EXACT: u32 = crate::abi::match_kind::EXACT;
const EINTR: i64 = 4;

/// One syscall the planner can inject a fault into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FaultKind {
    /// Return an errno before the call runs.
    Errno,
    /// Shorten a read/write count (a true short read/write).
    Short,
    /// Shorten the write and kill the process.
    Crash,
    /// Return `-EINTR` after the call.
    Eintr,
    /// Replace the result after the call.
    PostError,
    /// Roll back to the last fsync point and kill the process.
    Powerloss,
}

impl FaultKind {
    /// Every kind, in the `FAULT_NAMES` order.
    pub const ALL: [FaultKind; 6] = [
        FaultKind::Errno,
        FaultKind::Short,
        FaultKind::Crash,
        FaultKind::Eintr,
        FaultKind::PostError,
        FaultKind::Powerloss,
    ];

    /// The JS name (`errno`, `short`, `crash`, `eintr`, `post-error`,
    /// `powerloss`).
    pub fn as_str(self) -> &'static str {
        match self {
            FaultKind::Errno => "errno",
            FaultKind::Short => "short",
            FaultKind::Crash => "crash",
            FaultKind::Eintr => "eintr",
            FaultKind::PostError => "post-error",
            FaultKind::Powerloss => "powerloss",
        }
    }

    /// Parse one of [`FAULT_NAMES`].
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "errno" => Some(FaultKind::Errno),
            "short" => Some(FaultKind::Short),
            "crash" => Some(FaultKind::Crash),
            "eintr" => Some(FaultKind::Eintr),
            "post-error" => Some(FaultKind::PostError),
            "powerloss" => Some(FaultKind::Powerloss),
            _ => None,
        }
    }
}

/// One fault a matrix entry applies to its syscalls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultSpec {
    /// The fault kind.
    pub kind: FaultKind,
    /// The errno, for `errno` and `post-error`.
    pub errno: Option<i64>,
}

/// The calls one matrix entry watches and the faults it can inject.
#[derive(Clone, Copy, Debug)]
pub struct MatrixEntry {
    /// The syscall names.
    pub names: &'static [&'static str],
    /// The faults.
    pub faults: &'static [FaultSpec],
}

const fn errno_spec(kind: FaultKind, errno: i64) -> FaultSpec {
    FaultSpec {
        kind,
        errno: Some(errno),
    }
}

const fn plain_spec(kind: FaultKind) -> FaultSpec {
    FaultSpec { kind, errno: None }
}

/// The syscall/fault matrix (`chaos.mjs` `MATRIX`), in its exact order.
pub static MATRIX: &[MatrixEntry] = &[
    MatrixEntry {
        names: &[
            "openat",
            "openat2",
            "execve",
            "execveat",
            "faccessat",
            "faccessat2",
            "statx",
            "newfstatat",
        ],
        faults: &[
            errno_spec(FaultKind::Errno, 2),  // ENOENT
            errno_spec(FaultKind::Errno, 13), // EACCES
            errno_spec(FaultKind::Errno, 5),  // EIO
        ],
    },
    MatrixEntry {
        names: &["read", "pread64"],
        faults: &[
            errno_spec(FaultKind::Errno, 5), // EIO
            plain_spec(FaultKind::Eintr),
            plain_spec(FaultKind::Short),
        ],
    },
    MatrixEntry {
        names: &["write", "pwrite64"],
        faults: &[
            errno_spec(FaultKind::Errno, 28), // ENOSPC
            errno_spec(FaultKind::Errno, 5),  // EIO
            plain_spec(FaultKind::Eintr),
            plain_spec(FaultKind::Short),
            plain_spec(FaultKind::Crash),
            plain_spec(FaultKind::Powerloss),
        ],
    },
    MatrixEntry {
        names: &["fsync", "fdatasync"],
        faults: &[
            errno_spec(FaultKind::Errno, 5), // EIO
            errno_spec(FaultKind::PostError, 5),
        ],
    },
    MatrixEntry {
        names: &[
            "renameat",
            "renameat2",
            "linkat",
            "symlinkat",
            "unlinkat",
            "mkdirat",
        ],
        faults: &[
            errno_spec(FaultKind::Errno, 5),  // EIO
            errno_spec(FaultKind::Errno, 28), // ENOSPC
            errno_spec(FaultKind::Errno, 13), // EACCES
        ],
    },
    MatrixEntry {
        names: &["getdents64"],
        faults: &[
            errno_spec(FaultKind::Errno, 5), // EIO
            plain_spec(FaultKind::Short),
        ],
    },
    MatrixEntry {
        names: &["connect"],
        faults: &[
            errno_spec(FaultKind::Errno, 111), // ECONNREFUSED
            errno_spec(FaultKind::Errno, 110), // ETIMEDOUT
        ],
    },
    MatrixEntry {
        names: &["sendto"],
        faults: &[
            errno_spec(FaultKind::Errno, 32), // EPIPE
            errno_spec(FaultKind::Errno, 5),  // EIO
        ],
    },
    MatrixEntry {
        names: &["recvfrom"],
        faults: &[
            errno_spec(FaultKind::Errno, 5), // EIO
            plain_spec(FaultKind::Eintr),
        ],
    },
    MatrixEntry {
        names: &["mmap"],
        faults: &[
            errno_spec(FaultKind::Errno, 12), // ENOMEM
            errno_spec(FaultKind::Errno, 11), // EAGAIN
        ],
    },
    MatrixEntry {
        names: &["fallocate"],
        faults: &[
            errno_spec(FaultKind::Errno, 28), // ENOSPC
            errno_spec(FaultKind::Errno, 5),  // EIO
        ],
    },
];

const INFRA: [&str; 2] = ["kwtty", "kwhotplug"];

const SYSTEM: [&str; 8] = [
    "/proc/",
    "/sys/",
    "/dev/",
    "/usr/lib/",
    "/lib/",
    "/bin/",
    "/sbin/",
    "/etc/ld.so",
];

const PATH_CALLS: [&str; 16] = [
    "openat",
    "openat2",
    "execve",
    "execveat",
    "faccessat",
    "faccessat2",
    "statx",
    "newfstatat",
    "unlinkat",
    "mkdirat",
    "renameat",
    "renameat2",
    "readlinkat",
    "linkat",
    "symlinkat",
    "chdir",
];

/// One syscall of the recording, paired with its exit.
#[derive(Clone, Debug)]
pub struct PairedCall {
    /// The event index of the enter record.
    pub trace_index: usize,
    /// The syscall number.
    pub nr: i64,
    /// The syscall name (or `syscall<nr>`).
    pub name: String,
    /// The task `comm`.
    pub comm: String,
    /// The thread id.
    pub pid: u32,
    /// The process id.
    pub tgid: u32,
    /// The path the call names, when it names one.
    pub path: String,
    /// The six arguments.
    pub args: Vec<i64>,
    /// The enter record's kernel timestamp.
    pub ts: u64,
    /// The exit record, when the recording has one.
    pub exit: Option<TraceEvent>,
    /// The exit return value.
    pub ret: Option<i64>,
    /// The event index of the exit record.
    pub exit_index: Option<usize>,
    /// The path of the fd the call names, followed through openat/close/dup.
    pub fd_path: Option<String>,
    /// The matrix entry the call matched (eligible calls only).
    pub matrix: Option<usize>,
}

impl PairedCall {
    /// The path the call is about: the path it names, else the fd's path.
    pub fn target_path(&self) -> Option<&str> {
        if !self.path.is_empty() {
            Some(&self.path)
        } else {
            self.fd_path.as_deref()
        }
    }
}

/// A branch the planner skipped, with why.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Skipped {
    /// The target call's event index.
    #[serde(rename = "traceIndex")]
    pub trace_index: u64,
    /// The reason (`chaos.mjs` wording).
    pub reason: String,
}

/// Where a branch starts: the mid-run point it resumed from, if any.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchPoint {
    /// The point number.
    pub index: u64,
    /// Trace records produced before the park.
    pub events: u64,
    /// Whether the park came after an fsync.
    pub sync: bool,
}

/// The call a branch targets.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchTarget {
    /// The call's enter event index.
    #[serde(rename = "traceIndex")]
    pub trace_index: u64,
    /// The syscall number.
    pub nr: i64,
    /// The syscall name.
    pub name: String,
    /// The task `comm`.
    pub comm: String,
    /// The path the call names.
    pub path: String,
    /// The path of the fd the call names.
    #[serde(rename = "fdPath")]
    pub fd_path: Option<String>,
    /// The return value the recording saw.
    #[serde(rename = "baselineRet")]
    pub baseline_ret: Option<i64>,
}

/// The human-readable fault of a branch.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchFault {
    /// The fault kind.
    pub kind: String,
    /// The rule text (`write@before=short:2048+crash`).
    pub text: String,
    /// `enter` or `exit`.
    pub when: String,
    /// The `action::*` value.
    pub action: u32,
    /// The errno name, when the fault is an errno.
    pub errno: Option<String>,
    /// The short amount, for short/crash.
    pub shrink: u64,
    /// `park` / `kill`, in that order.
    pub flags: Vec<String>,
}

/// The checkpoint a branch starts from.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchCheckpoint {
    /// The checkpoint number.
    pub index: u64,
    /// Trace records produced before it.
    pub events: u64,
    /// Whether the start is a mid-run point (resume) or the checkpoint
    /// (replay).
    pub point: bool,
}

/// One fault branch, ready for the runner.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Branch {
    /// The branch id (`001`).
    pub id: String,
    /// The fault kind.
    pub kind: String,
    /// The rule status (the same as `kind`).
    pub status: String,
    /// `resume` (from a point) or `replay` (from the checkpoint).
    pub mode: String,
    /// The artifact to restore, relative to the journal directory.
    pub artifact: String,
    /// The point it resumes from, when `mode` is `resume`.
    pub point: Option<BranchPoint>,
    /// The target call.
    pub target: BranchTarget,
    /// The fault as a report shows it.
    pub fault: BranchFault,
    /// The exact rule and skip count for the gate.
    pub rule: FaultRule,
    /// The checkpoint the runner records.
    pub checkpoint: BranchCheckpoint,
    /// Matching calls the gate lets pass first.
    pub skip: u64,
    /// Records between the start and the target.
    #[serde(rename = "replayEvents")]
    pub replay_events: i64,
    /// The return the recording saw without the fault.
    #[serde(rename = "expectedRet")]
    pub expected_ret: i64,
}

/// What `plan_chaos` found.
#[derive(Clone, Debug)]
pub struct Plan {
    /// Every paired call in the recording.
    pub calls: Vec<PairedCall>,
    /// The calls a fault can be injected into.
    pub eligible: Vec<PairedCall>,
    /// The planned branches.
    pub branches: Vec<Branch>,
    /// The branches that were skipped, with why.
    pub skipped: Vec<Skipped>,
    /// The `comm` the plan targets.
    pub comm: Option<String>,
    /// The checkpoint the plan starts from.
    pub checkpoint: Checkpoint,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
    /// The fault kinds that were allowed, in `FAULT_NAMES` order.
    pub faults: Vec<String>,
}

/// Options of [`plan_chaos`] (the `planChaos` arguments and defaults).
#[derive(Clone, Debug)]
pub struct PlanOptions {
    /// Plan from this checkpoint (records); `None` means the last checkpoint.
    pub at: Option<u64>,
    /// The maximum number of branches.
    pub max: usize,
    /// The fault kinds to allow; `None` or `all` means every kind.
    pub faults: Option<Vec<String>>,
    /// Path patterns the target must match (`/work/**`, `/work/`, exact).
    pub paths: Vec<String>,
    /// Only fault calls with this task `comm`.
    pub comm: Option<String>,
    /// Fault calls without a path too (the default excludes system paths).
    pub all_io: bool,
    /// `coverage`, `first`, `spread`, or `random:<seed>`.
    pub strategy: String,
    /// Replay distance above which a branch is skipped.
    pub max_replay: i64,
    /// Plan only branches that replay from the chosen checkpoint: no
    /// mid-run point resume, and no `powerloss` (it needs a durable point).
    pub replay_only: bool,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            at: Some(0),
            max: DEFAULT_MAX,
            faults: None,
            paths: Vec::new(),
            comm: None,
            all_io: false,
            strategy: "coverage".to_string(),
            max_replay: DEFAULT_MAX_REPLAY,
            replay_only: false,
        }
    }
}

impl PlanOptions {
    /// Options that plan every fault kind with the JS defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Keep only these fault kinds.
    pub fn with_faults(mut self, faults: &[&str]) -> Self {
        self.faults = Some(faults.iter().map(|fault| (*fault).to_string()).collect());
        self
    }

    /// Restrict to these path patterns.
    pub fn with_paths(mut self, paths: &[&str]) -> Self {
        self.paths = paths.iter().map(|path| (*path).to_string()).collect();
        self
    }

    /// Plan from a specific checkpoint.
    pub fn at(mut self, at: u64) -> Self {
        self.at = Some(at);
        self
    }

    /// Cap the number of branches.
    pub fn max(mut self, max: usize) -> Self {
        self.max = max;
        self
    }
}

/// Pair enter records with their exits and follow the fds each call names
/// (the JS `pairCalls`).
pub fn pair_calls(events: &[TraceEvent]) -> Vec<PairedCall> {
    let nr_openat = syscall_nr("openat").unwrap_or(56);
    let nr_openat2 = syscall_nr("openat2").unwrap_or(437);
    let nr_close = syscall_nr("close").unwrap_or(57);
    let nr_dup = syscall_nr("dup").unwrap_or(23);
    let nr_dup3 = syscall_nr("dup3").unwrap_or(24);

    let mut pending: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    let mut fds: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut calls: Vec<PairedCall> = Vec::new();
    for (index, event) in events.iter().enumerate() {
        if event.is_exit() {
            let key = format!("{}:{}", event.pid, event.nr);
            let enter_index = pending.get_mut(&key).and_then(Vec::pop);
            let Some(call_index) = enter_index else {
                continue;
            };
            calls[call_index].exit = Some(event.clone());
            calls[call_index].ret = Some(event.ret);
            calls[call_index].exit_index = Some(index);
            let tgid = calls[call_index].tgid;
            let first_arg = calls[call_index].args.first().copied();
            let path = calls[call_index].path.clone();
            if event.nr == nr_openat || event.nr == nr_openat2 {
                if event.ret >= 0 && !path.is_empty() {
                    fds.insert(format!("{tgid}:{}", event.ret), path);
                }
            } else if event.nr == nr_close {
                if let Some(fd) = first_arg {
                    if fd >= 0 {
                        fds.remove(&format!("{tgid}:{fd}"));
                    }
                }
            } else if (event.nr == nr_dup || event.nr == nr_dup3) && event.ret >= 0 {
                if let Some(fd) = first_arg {
                    if let Some(from) = fds.get(&format!("{tgid}:{fd}")).cloned() {
                        fds.insert(format!("{tgid}:{}", event.ret), from);
                    }
                }
            }
            continue;
        }
        if !event.is_enter() {
            continue;
        }
        let name = syscall_name(event.nr);
        let fd = event.args.first().copied();
        let path = if is_path_call(&name) {
            event.name.clone()
        } else {
            String::new()
        };
        let fd_path = if !is_path_call(&name) {
            match fd {
                Some(fd) if fd >= 0 => fds.get(&format!("{}:{fd}", event.tgid)).cloned(),
                _ => None,
            }
        } else {
            None
        };
        let call = PairedCall {
            trace_index: index,
            nr: event.nr,
            name,
            comm: event.comm.clone(),
            pid: event.pid,
            tgid: event.tgid,
            path,
            args: event.args.clone(),
            ts: event.ts,
            exit: None,
            ret: None,
            exit_index: None,
            fd_path,
            matrix: None,
        };
        pending
            .entry(format!("{}:{}", event.pid, event.nr))
            .or_default()
            .push(calls.len());
        calls.push(call);
    }
    calls
}

fn is_path_call(name: &str) -> bool {
    PATH_CALLS.contains(&name)
}

fn system_path(path: &str) -> bool {
    SYSTEM.iter().any(|prefix| path.starts_with(prefix))
}

/// Whether a path passes the `--path` filter (the JS `pathWanted`).
pub fn path_wanted(path: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return !system_path(path);
    }
    patterns.iter().any(|pattern| {
        if pattern.contains('*') || pattern.contains('?') {
            match_path(pattern, path, crate::abi::match_kind::GLOB)
        } else if pattern.ends_with('/') {
            path.starts_with(pattern)
        } else {
            path == pattern || path.starts_with(&format!("{pattern}/"))
        }
    })
}

fn matrix_for(name: &str) -> Option<usize> {
    MATRIX.iter().position(|entry| entry.names.contains(&name))
}

fn short_length(call: &PairedCall) -> i64 {
    let Some(ret) = call.ret else {
        return 0;
    };
    if ret <= 0 {
        return 0;
    }
    if call.name == "getdents64" {
        let count = call.args.get(2).copied().unwrap_or(ret);
        let want = (ret - 24).max(1).min(count.max(1));
        if want < ret {
            want
        } else {
            (ret - 1).max(1)
        }
    } else {
        (ret / 2).max(1)
    }
}

fn fault_rule(call: &PairedCall, spec: &FaultSpec) -> Option<FaultRule> {
    let mut rule = FaultRule {
        nr: call.nr,
        comm: call.comm.clone(),
        path: call.path.clone(),
        match_kind: MATCH_EXACT,
        skip: 0,
        count: 1,
        when: when::ENTER,
        action: ACTION_ERR,
        value: 0,
        arg_index: -1,
        arg_value: 0,
        shrink: 0,
        flags: 0,
        status: None,
        class: None,
        point: None,
    };
    match spec.kind {
        FaultKind::Errno => {
            rule.status = Some("errno".to_string());
            rule.action = ACTION_ERR;
            rule.value = spec.errno.unwrap_or(0) as i32;
        }
        FaultKind::Eintr => {
            rule.status = Some("eintr".to_string());
            rule.when = when::EXIT;
            rule.action = ACTION_EINTR;
        }
        FaultKind::PostError => {
            rule.status = Some("post-error".to_string());
            rule.when = when::EXIT;
            rule.action = ACTION_RET;
            rule.value = -(spec.errno.unwrap_or(0) as i32);
        }
        FaultKind::Short | FaultKind::Crash => {
            let length = short_length(call);
            if length <= 0 {
                return None;
            }
            rule.status = Some(spec.kind.as_str().to_string());
            rule.action = ACTION_SET_ARG;
            rule.arg_index = 2;
            rule.arg_value = length as u64;
            if spec.kind == FaultKind::Crash {
                rule.flags = FLAG_PARK | FLAG_KILL;
            }
        }
        FaultKind::Powerloss => return None,
    }
    Some(rule)
}

/// Count the calls matching a rule before `to`, the way the kernel counts
/// (the JS `countMatches`).
pub fn count_matches(events: &[TraceEvent], from: usize, to: usize, rule: &FaultRule) -> u64 {
    let mut count = 0u64;
    let start = from.min(events.len());
    let end = to.min(events.len());
    if start >= end {
        return 0;
    }
    for event in &events[start..end] {
        if !event.is_enter() {
            continue;
        }
        if rule.nr >= 0 && event.nr != rule.nr {
            continue;
        }
        if !rule.comm.is_empty() && event.comm != rule.comm {
            continue;
        }
        if !rule.path.is_empty() {
            if event.name.is_empty() {
                continue;
            }
            if !match_path(&rule.path, &event.name, rule.match_kind) {
                continue;
            }
        }
        count += 1;
    }
    count
}

fn point_before(points: &[Point], index: usize, sync_only: bool) -> Option<Point> {
    let mut found = None;
    for point in points {
        if point.events > index as u64 {
            break;
        }
        if !sync_only || point.sync {
            found = Some(point.clone());
        }
    }
    found
}

struct Candidate {
    call_index: usize,
    spec_index: usize,
    kind: FaultKind,
    key: String,
    rule: FaultRule,
}

fn strategy_pick(
    candidates: &[Candidate],
    eligible: &[PairedCall],
    max: usize,
    strategy: &str,
) -> Vec<usize> {
    if candidates.len() <= max {
        return (0..candidates.len()).collect();
    }
    match strategy {
        "first" => (0..max).collect(),
        "coverage" => {
            let mut groups: Vec<(FaultKind, Vec<usize>)> = Vec::new();
            for (index, candidate) in candidates.iter().enumerate() {
                if let Some(group) = groups.iter_mut().find(|(kind, _)| *kind == candidate.kind) {
                    group.1.push(index);
                } else {
                    groups.push((candidate.kind, vec![index]));
                }
            }
            for group in &mut groups {
                group
                    .1
                    .sort_by_key(|index| eligible[candidates[*index].call_index].trace_index);
            }
            let mut queues: Vec<VecDeque<usize>> = groups
                .into_iter()
                .map(|(_, indexes)| indexes.into())
                .collect();
            let mut picked = Vec::new();
            while picked.len() < max && queues.iter().any(|queue| !queue.is_empty()) {
                for queue in &mut queues {
                    if picked.len() >= max {
                        break;
                    }
                    if let Some(index) = queue.pop_front() {
                        picked.push(index);
                    }
                }
            }
            picked.sort_by_key(|index| eligible[candidates[*index].call_index].trace_index);
            picked
        }
        random if random.starts_with("random:") => {
            let seed_text = &random["random:".len()..];
            let parsed = seed_text.parse::<f64>().unwrap_or(f64::NAN);
            let mut seed = if parsed.is_nan() || parsed == 0.0 {
                1.0
            } else {
                parsed
            };
            let mut picked: Vec<usize> = (0..candidates.len()).collect();
            for i in (1..picked.len()).rev() {
                seed = js_to_uint32(seed * 1_664_525.0 + 1_013_904_223.0) as f64;
                let j = (seed % (i as f64 + 1.0)) as usize;
                picked.swap(i, j);
            }
            picked.truncate(max);
            picked.sort_by_key(|index| eligible[candidates[*index].call_index].trace_index);
            picked
        }
        _ => {
            // The default "spread": evenly spaced through the candidates.
            let mut picked = Vec::new();
            let mut seen = HashSet::new();
            for i in 0..max {
                let at = ((i as f64 * (candidates.len() - 1) as f64)
                    / (max.max(1) - 1).max(1) as f64)
                    .round() as usize;
                if seen.insert(at) {
                    picked.push(at);
                }
            }
            picked
        }
    }
}

/// Turn a journal and its trace into fault branches. Pure: no VMs, no writes.
pub fn plan_chaos(journal: &Journal, events: &[TraceEvent], options: &PlanOptions) -> Result<Plan> {
    if events.is_empty() {
        return Err(Error::Chaos(
            "the journal has no trace to plan from".to_string(),
        ));
    }
    if journal.dropped != 0 {
        return Err(Error::Chaos(format!(
			"the journal dropped {} trace records; re-record with a smaller --every or a larger ring",
			journal.dropped
		)));
    }
    let checkpoint = journal
        .checkpoint_at(options.at)
        .cloned()
        .ok_or_else(|| Error::Chaos("the journal has no checkpoint to restore".to_string()))?;

    let mut points = journal.points.clone();
    points.sort_by_key(|point| point.events);

    let all_faults = options
        .faults
        .as_ref()
        .is_none_or(|faults| faults.iter().any(|fault| fault == "all"));
    let mut allowed: HashSet<FaultKind> = HashSet::new();
    if all_faults {
        allowed.extend(FaultKind::ALL);
    } else {
        let requested = options.faults.as_deref().unwrap_or(&[]);
        let mut unknown: Vec<&str> = Vec::new();
        for name in requested {
            match FaultKind::parse(name) {
                Some(kind) => {
                    allowed.insert(kind);
                }
                None => {
                    if !unknown.iter().any(|seen| seen == name) {
                        unknown.push(name);
                    }
                }
            }
        }
        if !unknown.is_empty() {
            return Err(Error::Chaos(format!(
                "--fault takes {} or all, not {}",
                FAULT_NAMES.join(", "),
                unknown.join(", ")
            )));
        }
    }
    if allowed.is_empty() {
        return Err(Error::Chaos(format!(
            "--fault takes {} or all",
            FAULT_NAMES.join(", ")
        )));
    }

    // A replay-only plan starts every branch at the chosen checkpoint. The
    // point-resume and power-loss modes need the detachable pty (the original
    // process continues from a mid-run park), which a console replay runner
    // does not have.
    let powerloss_skipped = options.replay_only && allowed.remove(&FaultKind::Powerloss);
    if allowed.is_empty() {
        return Err(Error::Chaos(
            "powerloss needs a durable-point resume; the replay runner supports the other five fault kinds"
                .to_string(),
        ));
    }

    let mut calls = pair_calls(events);
    let mut eligible = Vec::new();
    for call in &mut calls {
        let Some(matrix) = matrix_for(&call.name) else {
            continue;
        };
        if INFRA.contains(&call.comm.as_str()) {
            continue;
        }
        if let Some(comm) = &options.comm {
            if &call.comm != comm {
                continue;
            }
        }
        if let Some(target) = call.target_path() {
            if !path_wanted(target, &options.paths) {
                continue;
            }
        } else if !options.paths.is_empty() || !options.all_io {
            continue;
        }
        let Some(ret) = call.ret else {
            continue;
        };
        if ret < 0 {
            continue;
        }
        if matches!(
            call.name.as_str(),
            "read" | "pread64" | "write" | "pwrite64" | "getdents64"
        ) && ret <= 0
        {
            continue;
        }
        call.matrix = Some(matrix);
        eligible.push(call.clone());
    }

    let target_comm = match &options.comm {
        Some(comm) => Some(comm.clone()),
        None => {
            // The most frequent comm among the eligible calls; ties keep the
            // first seen (the JS stable sort over insertion-ordered entries).
            let mut counts: Vec<(String, u64)> = Vec::new();
            for call in &eligible {
                if let Some(entry) = counts.iter_mut().find(|(comm, _)| comm == &call.comm) {
                    entry.1 += 1;
                } else {
                    counts.push((call.comm.clone(), 1));
                }
            }
            let mut best: Option<(String, u64)> = None;
            for (comm, count) in counts {
                if best
                    .as_ref()
                    .is_none_or(|(_, best_count)| count > *best_count)
                {
                    best = Some((comm, count));
                }
            }
            best.map(|(comm, _)| comm)
        }
    };
    let mut warnings = Vec::new();
    if powerloss_skipped {
        warnings.push(
            "powerloss branches are skipped: they need a durable-point resume, and the replay runner has no detachable pty".to_string(),
        );
    }
    if let Some(comm) = &target_comm {
        if matches!(comm.as_str(), "sh" | "ash" | "busybox" | "dash") {
            warnings.push(format!(
				"the command's comm is \"{comm}\", which the shell shares; skip counts may drift. Use a real binary or --comm."
			));
        }
    }

    let mut candidates: Vec<Candidate> = Vec::new();
    let mut skipped: Vec<Skipped> = Vec::new();
    for (call_index, call) in eligible.iter().enumerate() {
        if let Some(comm) = &target_comm {
            if &call.comm != comm {
                continue;
            }
        }
        let matrix = &MATRIX[call.matrix.expect("eligible calls carry a matrix")];
        for (spec_index, spec) in matrix.faults.iter().enumerate() {
            if !allowed.contains(&spec.kind) {
                continue;
            }
            let rule = if spec.kind == FaultKind::Powerloss {
                // Power loss: roll back to the last fsync before this write and
                // kill the process before it can redo the lost writes.
                let Some(point) = point_before(&points, call.trace_index, true) else {
                    skipped.push(Skipped {
                        trace_index: call.trace_index as u64,
                        reason: "no fsync point before this write".to_string(),
                    });
                    continue;
                };
                FaultRule {
                    nr: -1,
                    comm: call.comm.clone(),
                    path: String::new(),
                    match_kind: MATCH_EXACT,
                    skip: 0,
                    count: 1,
                    when: when::ENTER,
                    action: ACTION_ERR,
                    value: EINTR as i32,
                    arg_index: -1,
                    arg_value: 0,
                    shrink: 0,
                    flags: FLAG_KILL,
                    status: Some("powerloss".to_string()),
                    class: Some(0),
                    point: Some(point),
                }
            } else {
                let Some(rule) = fault_rule(call, spec) else {
                    continue;
                };
                rule
            };
            let key = format!(
                "{}:{}:{}",
                call.trace_index,
                spec.kind.as_str(),
                spec.errno
                    .map(|errno| errno.to_string())
                    .unwrap_or_else(|| rule.arg_value.to_string())
            );
            if candidates.iter().any(|candidate| candidate.key == key) {
                continue;
            }
            candidates.push(Candidate {
                call_index,
                spec_index,
                kind: spec.kind,
                key,
                rule,
            });
        }
    }

    let max = options.max.max(1);
    let selected = strategy_pick(&candidates, &eligible, max, &options.strategy);
    let mut branches = Vec::new();
    let mut next_id = 0u64;
    for candidate in selected {
        let candidate = &candidates[candidate];
        let call = &eligible[candidate.call_index];
        let spec = &MATRIX[call.matrix.expect("eligible calls carry a matrix")].faults
            [candidate.spec_index];
        let point = if spec.kind == FaultKind::Powerloss {
            candidate.rule.point.clone()
        } else {
            point_before(&points, call.trace_index, false)
        };
        let start = if options.replay_only {
            None
        } else {
            point
                .as_ref()
                .filter(|point| point.events >= checkpoint.events)
                .cloned()
        };
        let start_events = start
            .as_ref()
            .map(|point| point.events)
            .unwrap_or(checkpoint.events);
        let replay_events = call.trace_index as i64 - start_events as i64;
        if replay_events > options.max_replay {
            skipped.push(Skipped {
                trace_index: call.trace_index as u64,
                reason: format!("replay distance {replay_events} > {}", options.max_replay),
            });
            continue;
        }
        if replay_events < 0 {
            skipped.push(Skipped {
                trace_index: call.trace_index as u64,
                reason: format!("the checkpoint starts after the call ({start_events})"),
            });
            continue;
        }
        let mut rule = candidate.rule.clone();
        let skip = if spec.kind == FaultKind::Powerloss {
            0
        } else {
            count_matches(events, start_events as usize, call.trace_index, &rule)
        };
        rule.skip = skip as u32;
        next_id += 1;
        let artifact = start
            .as_ref()
            .map(|point| point.artifact.clone())
            .unwrap_or_else(|| checkpoint.artifact.clone());
        let fault_text = if spec.kind == FaultKind::Powerloss {
            format!(
                "powerloss:{}{}",
                call.name,
                if call.path.is_empty() {
                    String::new()
                } else {
                    format!(":{}", call.path)
                }
            )
        } else {
            format_fault(&rule)
        };
        let mut fault_flags = Vec::new();
        if rule.flags & FLAG_PARK != 0 {
            fault_flags.push("park".to_string());
        }
        if rule.flags & FLAG_KILL != 0 {
            fault_flags.push("kill".to_string());
        }
        let expected_ret = match spec.kind {
            FaultKind::Powerloss => -EINTR,
            FaultKind::Errno => -spec.errno.unwrap_or(0),
            FaultKind::Eintr => -EINTR,
            FaultKind::PostError => -spec.errno.unwrap_or(0),
            FaultKind::Short | FaultKind::Crash => rule.arg_value as i64,
        };
        branches.push(Branch {
            id: format!("{next_id:03}"),
            kind: spec.kind.as_str().to_string(),
            status: rule
                .status
                .clone()
                .unwrap_or_else(|| spec.kind.as_str().to_string()),
            mode: if start.is_some() {
                "resume".to_string()
            } else {
                "replay".to_string()
            },
            artifact,
            point: start.as_ref().map(|point| BranchPoint {
                index: point.index,
                events: point.events,
                sync: point.sync,
            }),
            target: BranchTarget {
                trace_index: call.trace_index as u64,
                nr: call.nr,
                name: call.name.clone(),
                comm: call.comm.clone(),
                path: call.path.clone(),
                fd_path: call.fd_path.clone(),
                baseline_ret: call.ret,
            },
            fault: BranchFault {
                kind: spec.kind.as_str().to_string(),
                text: fault_text,
                when: if rule.when == when::EXIT {
                    "exit".to_string()
                } else {
                    "enter".to_string()
                },
                action: rule.action,
                errno: spec.errno.map(crate::abi::errno_name),
                shrink: if matches!(spec.kind, FaultKind::Short | FaultKind::Crash) {
                    rule.arg_value
                } else {
                    0
                },
                flags: fault_flags,
            },
            rule,
            checkpoint: BranchCheckpoint {
                index: start
                    .as_ref()
                    .map(|point| point.index)
                    .unwrap_or(checkpoint.index),
                events: start_events,
                point: start.is_some(),
            },
            skip,
            replay_events,
            expected_ret,
        });
    }

    Ok(Plan {
        calls,
        eligible,
        branches,
        skipped,
        comm: target_comm,
        checkpoint,
        warnings,
        faults: FAULT_NAMES
            .iter()
            .filter_map(|name| FaultKind::parse(name))
            .filter(|kind| allowed.contains(kind))
            .map(|kind| kind.as_str().to_string())
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::Journal;

    fn enter(
        nr: i64,
        comm: &str,
        args: &[i64],
        name: &str,
        pid: u32,
        tgid: u32,
        ts: u64,
    ) -> TraceEvent {
        TraceEvent {
            cpu: 0,
            kind: "enter".to_string(),
            flags: 0,
            faulted: false,
            pid,
            tgid,
            comm: comm.to_string(),
            nr,
            args: args.to_vec(),
            name: name.to_string(),
            ts,
            ..TraceEvent::default()
        }
    }

    fn exit(nr: i64, comm: &str, ret: i64, pid: u32, tgid: u32, ts: u64) -> TraceEvent {
        TraceEvent {
            cpu: 0,
            kind: "exit".to_string(),
            flags: 1,
            faulted: false,
            pid,
            tgid,
            comm: comm.to_string(),
            nr,
            ret,
            args: vec![0; 6],
            ts,
            ..TraceEvent::default()
        }
    }

    struct World {
        events: Vec<TraceEvent>,
        ts: u64,
    }

    impl World {
        fn new() -> Self {
            Self {
                events: Vec::new(),
                ts: 0,
            }
        }

        fn enter(&mut self, nr: i64, comm: &str, args: &[i64], name: &str) {
            self.events
                .push(enter(nr, comm, args, name, 10, 10, self.ts));
            self.ts += 1;
        }

        fn exit(&mut self, nr: i64, comm: &str, ret: i64) {
            self.events.push(exit(nr, comm, ret, 10, 10, self.ts));
            self.ts += 1;
        }
    }

    /// The world of `test/chaos-plan.test.mjs`.
    fn world() -> (Vec<TraceEvent>, Journal) {
        let mut world = World::new();
        // openat /work/a.tmp -> fd 3
        world.enter(56, "chaosdb", &[-100, 0, 0, 0, 0, 0], "/work/a.tmp");
        world.exit(56, "chaosdb", 3);
        // a read of the same fd
        world.enter(63, "chaosdb", &[3, 0, 16, 0, 0, 0], "");
        world.exit(63, "chaosdb", 16);
        // two writes to the same fd
        world.enter(64, "chaosdb", &[3, 0, 4096, 0, 0, 0], "");
        world.exit(64, "chaosdb", 4096);
        world.enter(64, "chaosdb", &[3, 0, 4096, 0, 0, 0], "");
        world.exit(64, "chaosdb", 4096);
        // fsync
        world.enter(82, "chaosdb", &[3, 0, 0, 0, 0, 0], "");
        world.exit(82, "chaosdb", 0);
        // a rename (the trace names the source path)
        world.enter(38, "chaosdb", &[-100, 0, -100, 0, 0, 0], "/work/a.tmp");
        world.exit(38, "chaosdb", 0);
        // the shell's write to stdout, which must be ignored by comm
        world.events.push(enter(
            64,
            "busybox",
            &[1, 0, 10, 0, 0, 0],
            "",
            20,
            20,
            world.ts,
        ));
        world.ts += 1;
        world.events.push(exit(64, "busybox", 10, 20, 20, world.ts));
        let events = world.events;
        let journal = Journal {
            format: "armory/journal/1".to_string(),
            created: "2026-12-06T00:00:00.000Z".to_string(),
            command: "chaosdb write /work".to_string(),
            setup: None,
            puts: Vec::new(),
            kernel: crate::journal::KernelMeta::default(),
            distro: "none".to_string(),
            cpus: 1,
            memory: 256,
            every: 100_000,
            ring: crate::journal::Ring::default(),
            events: events.len() as u64,
            dropped: 0,
            checkpoints: vec![Checkpoint {
                index: 0,
                events: 0,
                artifact: "snapshots/000.armory".to_string(),
                ..Checkpoint::default()
            }],
            points: Vec::new(),
            fault_addr: None,
            point_every: None,
            wrap: None,
            trace: Some(crate::journal::JournalTrace {
                file: "trace.jsonl".to_string(),
                ..crate::journal::JournalTrace::default()
            }),
            result: None,
            error: None,
            failures: Vec::new(),
            warnings: Vec::new(),
        };
        (events, journal)
    }

    #[test]
    fn pair_calls_follows_the_fd_each_write_names() {
        let (events, _) = world();
        let calls = pair_calls(&events);
        let names: Vec<_> = calls.iter().map(|call| call.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["openat", "read", "write", "write", "fsync", "renameat", "write"]
        );
        assert_eq!(calls[1].fd_path.as_deref(), Some("/work/a.tmp"));
        assert_eq!(calls[2].fd_path.as_deref(), Some("/work/a.tmp"));
        assert_eq!(calls[4].fd_path.as_deref(), Some("/work/a.tmp"));
        assert_eq!(calls[5].path, "/work/a.tmp");
        assert_eq!(calls[6].comm, "busybox");
    }

    #[test]
    fn the_planner_targets_the_nth_matching_call_not_the_first() {
        let (events, journal) = world();
        let plan = plan_chaos(
            &journal,
            &events,
            &PlanOptions::new()
                .with_paths(&["/work/**"])
                .max(100)
                .with_faults(&["crash", "errno"]),
        )
        .unwrap();
        assert_eq!(plan.comm.as_deref(), Some("chaosdb"));
        let writes: Vec<_> = plan
            .branches
            .iter()
            .filter(|branch| branch.target.name == "write" && branch.kind == "crash")
            .collect();
        assert_eq!(writes.len(), 2, "crash writes: {:?}", plan.branches);
        let first = writes[0];
        let second = writes[1];
        assert_eq!(first.skip, 0);
        assert_eq!(second.skip, 1);
        assert_eq!(first.rule.comm, "chaosdb");
        assert_eq!(first.fault.text, "write@before=short:2048+crash");
        assert!(plan
            .branches
            .iter()
            .any(|branch| branch.target.name == "renameat"));
    }

    #[test]
    fn replay_only_starts_every_branch_at_the_checkpoint() {
        let (events, mut journal) = world();
        journal.points = vec![Point {
            index: 0,
            events: 4,
            sync: true,
            artifact: "points/000.armory".to_string(),
            ..Point::default()
        }];
        let mut options = PlanOptions::new().with_faults(&["errno", "crash", "powerloss"]);
        options.replay_only = true;
        let plan = plan_chaos(&journal, &events, &options).unwrap();
        assert!(
            !plan
                .branches
                .iter()
                .any(|branch| branch.kind == "powerloss"),
            "the replay plan kept a powerloss branch"
        );
        assert!(plan.branches.iter().all(|branch| {
            branch.mode == "replay"
                && !branch.checkpoint.point
                && branch.checkpoint.events == 0
                && branch.artifact == "snapshots/000.armory"
        }));
        assert!(
            plan.warnings
                .iter()
                .any(|warning| warning.contains("powerloss")),
            "no warning about the skipped powerloss matrix: {:?}",
            plan.warnings
        );
        // The same branches a journal with no points at all would plan.
        journal.points.clear();
        let without = plan_chaos(
            &journal,
            &events,
            &PlanOptions::new().with_faults(&["errno", "crash"]),
        )
        .unwrap();
        assert_eq!(plan.branches.len(), without.branches.len());
        for (a, b) in plan.branches.iter().zip(without.branches.iter()) {
            assert_eq!(a.target.trace_index, b.target.trace_index);
            assert_eq!(a.skip, b.skip);
            assert_eq!(a.artifact, b.artifact);
            assert_eq!(a.checkpoint, b.checkpoint);
        }
    }

    #[test]
    fn the_path_filter_and_all_io_keep_system_calls_out() {
        let (events, journal) = world();
        let plan = plan_chaos(
            &journal,
            &events,
            &PlanOptions::new()
                .with_paths(&["/work/**"])
                .max(100)
                .with_faults(&["errno"]),
        )
        .unwrap();
        assert!(plan
            .eligible
            .iter()
            .all(|call| call.target_path().unwrap_or("").starts_with("/work/")));
        let no_paths = plan_chaos(
            &journal,
            &events,
            &PlanOptions::new()
                .with_paths(&[])
                .max(100)
                .with_faults(&["errno"]),
        )
        .unwrap();
        assert!(no_paths.eligible.iter().any(|call| call.name == "write"));
    }

    #[test]
    fn count_matches_counts_only_the_same_nr_comm_and_path() {
        let (events, _) = world();
        let rule = crate::abi::FaultRule {
            nr: 64,
            comm: "chaosdb".to_string(),
            path: String::new(),
            match_kind: MATCH_EXACT,
            ..crate::abi::FaultRule::default()
        };
        assert_eq!(count_matches(&events, 0, 8, &rule), 2);
        assert_eq!(count_matches(&events, 5, 8, &rule), 1);
        let path_rule = crate::abi::FaultRule {
            nr: 56,
            comm: "chaosdb".to_string(),
            path: "/work/a.tmp".to_string(),
            match_kind: MATCH_EXACT,
            ..crate::abi::FaultRule::default()
        };
        assert_eq!(count_matches(&events, 0, 8, &path_rule), 1);
    }

    #[test]
    fn a_branch_too_far_from_its_checkpoint_is_skipped() {
        let (events, journal) = world();
        let plan = plan_chaos(
            &journal,
            &events,
            &PlanOptions {
                max_replay: 2,
                ..PlanOptions::new()
                    .with_paths(&["/work/**"])
                    .max(100)
                    .with_faults(&["errno"])
            },
        )
        .unwrap();
        assert!(!plan.branches.is_empty() || !plan.skipped.is_empty());
        for branch in &plan.branches {
            assert!(branch.replay_events <= 2);
        }
        assert!(plan
            .skipped
            .iter()
            .any(|skip| skip.reason.starts_with("replay distance")));
    }

    #[test]
    fn a_point_resumes_and_powerloss_targets_the_last_fsync() {
        let (events, mut journal) = world();
        journal.points = vec![
            Point {
                index: 0,
                events: 0,
                sync: false,
                artifact: "points/000.armory".to_string(),
                ..Point::default()
            },
            Point {
                index: 1,
                events: 2,
                sync: true,
                artifact: "points/001.armory".to_string(),
                ..Point::default()
            },
        ];
        let plan = plan_chaos(
            &journal,
            &events,
            &PlanOptions::new()
                .with_paths(&["/work/**"])
                .max(100)
                .with_faults(&["powerloss", "crash"]),
        )
        .unwrap();
        let loss = plan
            .branches
            .iter()
            .find(|branch| branch.kind == "powerloss")
            .expect("a power-loss branch");
        assert_eq!(loss.mode, "resume");
        assert!(loss.point.as_ref().unwrap().sync);
        assert_eq!(loss.artifact, "points/001.armory");
        assert_eq!(loss.rule.nr, -1);
        assert_eq!(loss.rule.flags, 2);
        assert_eq!(loss.expected_ret, -4);
        assert_eq!(loss.fault.text, "powerloss:write");
        let crash = plan
            .branches
            .iter()
            .find(|branch| branch.kind == "crash")
            .expect("a crash branch");
        assert_eq!(crash.mode, "resume");
        assert_eq!(crash.artifact, "points/001.armory");
    }

    #[test]
    fn fault_validation_matches_the_js() {
        let (events, journal) = world();
        let unknown = plan_chaos(
            &journal,
            &events,
            &PlanOptions {
                faults: Some(vec!["nope".to_string()]),
                ..PlanOptions::default()
            },
        )
        .unwrap_err()
        .to_string();
        assert!(unknown.contains("--fault takes"));
        assert!(unknown.contains("not nope"));
        let empty = plan_chaos(
            &journal,
            &events,
            &PlanOptions {
                faults: Some(Vec::new()),
                ..PlanOptions::default()
            },
        )
        .unwrap_err()
        .to_string();
        assert!(empty.contains("or all"));
        let mut dropped = journal.clone();
        dropped.dropped = 3;
        assert!(plan_chaos(&dropped, &events, &PlanOptions::default())
            .unwrap_err()
            .to_string()
            .contains("dropped 3"));
        assert!(plan_chaos(&journal, &[], &PlanOptions::default())
            .unwrap_err()
            .to_string()
            .contains("no trace"));
    }

    #[test]
    fn strategies_are_deterministic() {
        let (events, journal) = world();
        let plan = |strategy: &str| {
            let options = PlanOptions {
                strategy: strategy.to_string(),
                ..PlanOptions::new()
                    .with_paths(&["/work/**"])
                    .max(2)
                    .with_faults(&["errno", "short", "eintr"])
            };
            plan_chaos(&journal, &events, &options).unwrap()
        };
        assert_eq!(
            plan("first")
                .branches
                .iter()
                .map(|branch| branch.id.clone())
                .collect::<Vec<_>>(),
            vec!["001", "002"]
        );
        let a = plan("coverage");
        let b = plan("coverage");
        assert_eq!(
            a.branches
                .iter()
                .map(|branch| (branch.id.clone(), branch.target.trace_index))
                .collect::<Vec<_>>(),
            b.branches
                .iter()
                .map(|branch| (branch.id.clone(), branch.target.trace_index))
                .collect::<Vec<_>>()
        );
        let random = plan("random:7");
        assert!(random.branches.len() <= 2);
    }

    #[test]
    fn path_patterns_match_the_js() {
        let s = |values: &[&str]| {
            values
                .iter()
                .map(|value| (*value).to_string())
                .collect::<Vec<_>>()
        };
        assert!(path_wanted("/work/a", &s(&["/work/"])));
        assert!(!path_wanted("/workfile", &s(&["/work/"])));
        assert!(path_wanted("/work/a", &s(&["/work"])));
        assert!(path_wanted("/work/a/b", &s(&["/work"])));
        assert!(!path_wanted("/workshop/a", &s(&["/work"])));
        assert!(path_wanted("/work/a.tmp", &s(&["/work/*.tmp"])));
        assert!(!path_wanted("/work/a.db", &s(&["/work/*.tmp"])));
        assert!(path_wanted("/work/a", &s(&[])));
        assert!(!path_wanted("/proc/1/status", &s(&[])));
        assert!(!path_wanted("/etc/ld.so.cache", &s(&[])));
        assert!(path_wanted("/etc/passwd", &s(&[])));
        assert!(!path_wanted("/usr/lib/libc.so", &s(&[])));
    }
}
