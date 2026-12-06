//! The kernel gates and trace ring ABI (`src/fault.mjs`, `src/trace.mjs`,
//! `src/trap.mjs`).
//!
//! The kernel keeps `struct kw_trace`, `struct kw_trap` and `struct kw_fault`
//! in its linear memory and exports their addresses as wasm globals. The host
//! reads and writes them by offset, over the bytes of a live kernel's memory or
//! of a snapshot before it is restored. This module is the hand-written
//! `#[repr(C)]` description of those structs plus little-endian read/write
//! helpers over `&[u8]` guest memory.
//!
//! The offsets are ABI facts documented by the traced kernel and by the host JS
//! (`trace.mjs`, `trap.mjs`, `fault.mjs`). The GPL-2.0 `kernel/kwtrace.h`
//! header is **not** included or copied here; the struct layouts below are an
//! independent transcription of the ABI, and this crate stays MIT/Apache-2.0.
//!
//! A snapshot's guest memory is the kernel's linear memory, so
//! [`patch_fault`] writes a rule into a decoded snapshot before it is restored:
//! the resumed process sees the fault from its first instruction.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::journal::{Point, TraceEvent};
use crate::syscalls::{syscall_nr, syscall_table_name};

/// `KW_FAULT_VERSION`.
pub const FAULT_VERSION: u32 = 2;

/// `KW_FAULT_RULES`.
pub const FAULT_RULES: usize = 16;

/// `KW_FAULT_PATH` (the kernel's `KW_TRACE_PATH`).
pub const FAULT_PATH: usize = 128;

/// `KW_FAULT_COMM`.
pub const FAULT_COMM: usize = 16;

/// `KW_FAULT_PENDING`.
pub const FAULT_PENDING: usize = 8;

/// `sizeof(struct kw_fault_rule)`.
pub const FAULT_RULE_SIZE: usize = 208;

/// `offsetof(struct kw_fault, pending)` / `sizeof` the header before it.
pub const FAULT_PENDING_OFFSET: usize = 56;

/// `sizeof(struct kw_fault_pending)`.
pub const FAULT_PENDING_SIZE: usize = 16;

/// `offsetof(struct kw_fault, rules)`.
pub const FAULT_RULES_OFFSET: usize = 184;

/// Offsets inside `struct kw_fault`.
pub mod fault_header {
    /// `version`.
    pub const VERSION: usize = 0;
    /// `on`.
    pub const ON: usize = 4;
    /// `nr_rules`.
    pub const NR_RULES: usize = 8;
    /// `flags`.
    pub const FLAGS: usize = 12;
    /// `rule_size`.
    pub const RULE_SIZE: usize = 16;
    /// `rules_off`.
    pub const RULES_OFF: usize = 20;
    /// `pending_off`.
    pub const PENDING_OFF: usize = 24;
    /// `pending_count`.
    pub const PENDING_COUNT: usize = 28;
    /// `dropped`.
    pub const DROPPED: usize = 32;
}

/// Offsets inside `struct kw_fault_rule`.
pub mod fault_rule {
    /// `nr` (s32).
    pub const NR: usize = 0;
    /// `skip`.
    pub const SKIP: usize = 4;
    /// `count`.
    pub const COUNT: usize = 8;
    /// `when`.
    pub const WHEN: usize = 12;
    /// `action`.
    pub const ACTION: usize = 16;
    /// `value` (s32).
    pub const VALUE: usize = 20;
    /// `arg_index` (s32).
    pub const ARG_INDEX: usize = 24;
    /// `shrink`.
    pub const SHRINK: usize = 28;
    /// `match`.
    pub const MATCH: usize = 32;
    /// `flags`.
    pub const FLAGS: usize = 36;
    /// `class`.
    pub const CLASS: usize = 40;
    /// `seen`.
    pub const SEEN: usize = 44;
    /// `matched`.
    pub const MATCHED: usize = 48;
    /// `overflow`.
    pub const OVERFLOW: usize = 52;
    /// `arg_value` (u64).
    pub const ARG_VALUE: usize = 56;
    /// `comm` (`char[16]`).
    pub const COMM: usize = 64;
    /// `path` (`char[128]`).
    pub const PATH: usize = 80;
}

/// Which side of the syscall a rule acts on (`kw_fault_rule.when`).
pub mod when {
    /// Act before the call runs.
    pub const ENTER: u32 = 0;
    /// Act on the way out.
    pub const EXIT: u32 = 1;
}

/// What a fault rule does (`kw_fault_rule.action`).
pub mod action {
    /// Do nothing (the class/park rules use this).
    pub const NONE: u32 = 0;
    /// Enter: return `-value`, skipping the call.
    pub const ERR: u32 = 1;
    /// Enter: replace an argument, then run the call.
    pub const SET_ARG: u32 = 2;
    /// Exit: set the return value.
    pub const RET: u32 = 3;
    /// Exit: return 0.
    pub const ZERO: u32 = 4;
    /// Exit: return `-EINTR`.
    pub const EINTR: u32 = 5;
    /// Exit: `max(0, ret - shrink)`.
    pub const SHORT_RET: u32 = 6;
}

/// How a rule matches a path (`kw_fault_rule.match`).
pub mod match_kind {
    /// Byte-for-byte equality.
    pub const EXACT: u32 = 0;
    /// `path.starts_with(pattern)`.
    pub const PREFIX: u32 = 1;
    /// The kernel's `*`/`?` glob.
    pub const GLOB: u32 = 2;
}

/// `kw_fault_rule.flags`.
pub mod flags {
    /// Ask for a park cycle after the call.
    pub const PARK: u32 = 1;
    /// Send SIGKILL to the caller after the call.
    pub const KILL: u32 = 2;
}

/// The syscall classes a rule can watch (`kw_fault_rule.class`).
pub mod class {
    /// `openat`/`openat2`/...
    pub const OPEN: u32 = 1 << 0;
    /// `read`/`pread64`/...
    pub const READ: u32 = 1 << 1;
    /// `write`/`pwrite64`/...
    pub const WRITE: u32 = 1 << 2;
    /// `fsync`/`fdatasync`/`syncfs`.
    pub const SYNC: u32 = 1 << 3;
    /// Metadata calls.
    pub const META: u32 = 1 << 4;
    /// Directory calls.
    pub const DIR: u32 = 1 << 5;
    /// Network calls.
    pub const NET: u32 = 1 << 6;
    /// `mmap`/`mprotect`/...
    pub const MMAP: u32 = 1 << 7;
    /// Every I/O class (`KW_FAULT_IO_MASK`).
    pub const IO_MASK: u32 = (1 << 8) - 1;
}

/// `KW_TRAP_VERSION`.
pub const TRAP_VERSION: u32 = 4;

/// `KW_TRAP_RULES`.
pub const TRAP_RULES: usize = 16;

/// `KW_TRAP_PATH`.
pub const TRAP_PATH: usize = 128;

/// `sizeof(struct kw_trap_rule)`.
pub const TRAP_RULE_SIZE: usize = 272;

/// Offsets inside `struct kw_trap`.
pub mod trap_header {
    /// `version`.
    pub const VERSION: usize = 0;
    /// `on`.
    pub const ON: usize = 4;
    /// `nr_rules`.
    pub const NR_RULES: usize = 8;
    /// `flags`.
    pub const FLAGS: usize = 12;
    /// `rules` (the first rule's offset).
    pub const RULES: usize = 16;
}

/// Offsets inside `struct kw_trap_rule`.
pub mod trap_rule {
    /// `nr` (s32).
    pub const NR: usize = 0;
    /// `count`.
    pub const COUNT: usize = 4;
    /// `err` (s32).
    pub const ERR: usize = 8;
    /// `matched`.
    pub const MATCHED: usize = 12;
    /// `path` (`char[128]`).
    pub const PATH: usize = 16;
    /// `to` (`char[128]`).
    pub const TO: usize = 144;
}

/// `kw_trap.flags`: deny a call no rule allows.
pub const TRAP_FLAG_DENY_UNLISTED: u32 = 1;

/// `kw_trap.flags`: park the machine for the host's armed snapshot.
pub const TRAP_FLAG_PARK: u32 = 2;

/// `KW_TRACE_VERSION`.
pub const TRACE_VERSION: u32 = 1;

/// `KW_TRACE_RING`: records per CPU ring.
pub const TRACE_RING: u32 = 8192;

/// `KW_TRACE_PATH`.
pub const TRACE_PATH: usize = 128;

/// `sizeof(struct kw_trace_rec)` (the struct is padded to 8 bytes).
pub const TRACE_REC_SIZE: usize = 232;

/// `KW_TRACE_ON`.
pub const TRACE_FLAG_ON: u32 = 1;

/// `KW_TRACE_EXITS`.
pub const TRACE_FLAG_EXITS: u32 = 2;

/// `kw_trace_rec.flags`: the call ran.
pub const TRACE_REC_RAN: u8 = 1;

/// `kw_trace_rec.flags`: the gate replaced the path this call names.
pub const TRACE_REC_REWRITTEN: u8 = 2;

/// `kw_trace_rec.flags`: `name` holds the timespec a clock syscall wrote.
pub const TRACE_REC_TIMESPEC: u8 = 4;

/// `kw_trace_rec.flags`: the fault gate changed or skipped this call.
pub const TRACE_REC_FAULT: u8 = 8;

/// Offsets inside `struct kw_trace`.
pub mod trace_header {
    /// `version`.
    pub const VERSION: usize = 0;
    /// `flags`.
    pub const FLAGS: usize = 4;
    /// `only_nr` (s32).
    pub const ONLY_NR: usize = 8;
    /// `filter_tgid`.
    pub const FILTER_TGID: usize = 12;
    /// `nr_rings`.
    pub const NR_RINGS: usize = 16;
    /// `ring_size`.
    pub const RING_SIZE: usize = 20;
    /// `rec_size`.
    pub const REC_SIZE: usize = 24;
    /// `ring_stride`.
    pub const RING_STRIDE: usize = 28;
    /// `rings_off`.
    pub const RINGS_OFF: usize = 32;
}

/// Offsets inside `struct kw_trace_ring`.
pub mod trace_ring {
    /// `head`.
    pub const HEAD: usize = 0;
    /// `dropped`.
    pub const DROPPED: usize = 4;
    /// `tail` (after six padding words).
    pub const TAIL: usize = 32;
    /// `rec` (after seven padding words).
    pub const REC: usize = 64;
}

/// Offsets inside `struct kw_trace_rec`.
pub mod trace_rec {
    /// `ts`.
    pub const TS: usize = 0;
    /// `nr` (s64).
    pub const NR: usize = 8;
    /// `ret` (s64).
    pub const RET: usize = 16;
    /// `args` (`u64[6]`).
    pub const ARGS: usize = 24;
    /// `pid`.
    pub const PID: usize = 72;
    /// `tgid`.
    pub const TGID: usize = 76;
    /// `cpu`.
    pub const CPU: usize = 80;
    /// `kind`.
    pub const KIND: usize = 82;
    /// `flags`.
    pub const FLAGS: usize = 83;
    /// `comm` (`char[16]`).
    pub const COMM: usize = 84;
    /// `name` (`char[128]`, or the timespec when `flags` has TIMESPEC).
    pub const NAME: usize = 100;
}

// ---------------------------------------------------------------------------
// The errno table (`fault.mjs` `ERRNO`), in the JS declaration order (the
// "unknown errno" hint lists it in that order).
// ---------------------------------------------------------------------------

/// Every errno a rule can name, in the JS declaration order.
pub static ERRNO: &[(&str, i64)] = &[
    ("EPERM", 1),
    ("ENOENT", 2),
    ("ESRCH", 3),
    ("EINTR", 4),
    ("EIO", 5),
    ("ENXIO", 6),
    ("E2BIG", 7),
    ("ENOEXEC", 8),
    ("EBADF", 9),
    ("ECHILD", 10),
    ("EAGAIN", 11),
    ("ENOMEM", 12),
    ("EACCES", 13),
    ("EFAULT", 14),
    ("EBUSY", 16),
    ("EEXIST", 17),
    ("EXDEV", 18),
    ("ENODEV", 19),
    ("ENOTDIR", 20),
    ("EISDIR", 21),
    ("EINVAL", 22),
    ("ENFILE", 23),
    ("EMFILE", 24),
    ("ENOTTY", 25),
    ("EFBIG", 27),
    ("ENOSPC", 28),
    ("ESPIPE", 29),
    ("EROFS", 30),
    ("EMLINK", 31),
    ("EPIPE", 32),
    ("EDOM", 33),
    ("ERANGE", 34),
    ("ENAMETOOLONG", 36),
    ("ENOSYS", 38),
    ("ENOTEMPTY", 39),
    ("ELOOP", 40),
    ("ENOMSG", 42),
    ("EIDRM", 43),
    ("ECONNRESET", 104),
    ("ETIMEDOUT", 110),
    ("ECONNREFUSED", 111),
    ("EALREADY", 114),
    ("EINPROGRESS", 115),
    ("ESTALE", 116),
];

/// The errno a name maps to.
pub fn errno_value(name: &str) -> Option<i64> {
    ERRNO
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, number)| *number)
}

/// The name of an errno value (the JS `errnoName`, which takes the absolute
/// value and falls back to the number).
pub fn errno_name(value: i64) -> String {
    let absolute = value.unsigned_abs();
    for (name, number) in ERRNO {
        if *number as u64 == absolute {
            return (*name).to_string();
        }
    }
    value.to_string()
}

/// Parse an errno from a name or a number (the JS `parseErrno`).
pub fn parse_errno(value: &str) -> Result<i64> {
    let text = value.trim().to_uppercase();
    if let Ok(number) = text.parse::<i64>() {
        return Ok(number);
    }
    if let Some(number) = errno_value(&text) {
        return Ok(number);
    }
    let mut names = String::new();
    for (index, (name, _)) in ERRNO.iter().enumerate() {
        if index > 0 {
            names.push_str(", ");
        }
        names.push_str(name);
    }
    Err(Error::Fault(format!(
        "unknown errno {value} (try {names} or a number)"
    )))
}

// ---------------------------------------------------------------------------
// Rules and the parser/formatter (`fault.mjs`).
// ---------------------------------------------------------------------------

/// A fault rule: the exact shape the planner puts in a branch and the host
/// writes into `struct kw_fault`.
///
/// `status`, `class` and `point` are the planner's extras; the ABI writer
/// ignores them (`class` is written when set, 0 otherwise).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FaultRule {
    /// The syscall number, -1 for every syscall.
    pub nr: i64,
    /// The task's `comm`, "" for any.
    pub comm: String,
    /// The path the call names, "" for any.
    pub path: String,
    /// `match_kind::*`.
    #[serde(rename = "match")]
    pub match_kind: u32,
    /// Matching calls that pass before the first fault.
    pub skip: u32,
    /// Calls to fault; 0 means every match after `skip`.
    pub count: u32,
    /// `when::*`.
    pub when: u32,
    /// `action::*`.
    pub action: u32,
    /// Enter error: the positive errno; exit ret: the exact return.
    pub value: i32,
    /// `SET_ARG`: 0..5.
    #[serde(rename = "argIndex")]
    pub arg_index: i32,
    /// `SET_ARG`: the argument value.
    #[serde(rename = "argValue")]
    pub arg_value: u64,
    /// `SHORT_RET`: bytes to take off a positive return.
    pub shrink: u32,
    /// `flags::*`.
    pub flags: u32,
    /// The planner's name for the fault kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// A syscall class mask (`class::*`), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<u32>,
    /// The mid-run point a power-loss rule starts from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<Point>,
}

impl Default for FaultRule {
    fn default() -> Self {
        Self {
            nr: 0,
            comm: String::new(),
            path: String::new(),
            match_kind: match_kind::EXACT,
            skip: 0,
            count: 1,
            when: when::ENTER,
            action: action::ERR,
            value: 0,
            arg_index: -1,
            arg_value: 0,
            shrink: 0,
            flags: 0,
            status: None,
            class: None,
            point: None,
        }
    }
}

/// Options of [`parse_fault`] (the JS defaults: no comm, skip 0, count 1).
#[derive(Clone, Debug)]
pub struct FaultOptions {
    /// The task `comm` to match.
    pub comm: String,
    /// Matching calls to skip first.
    pub skip: u32,
    /// Calls to fault.
    pub count: u32,
    /// Extra `flags::*` bits.
    pub flags: u32,
}

impl Default for FaultOptions {
    fn default() -> Self {
        Self {
            comm: String::new(),
            skip: 0,
            count: 1,
            flags: 0,
        }
    }
}

impl FaultOptions {
    /// The JS defaults: count 1.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Parse a rule: `SYSCALL[:PATH][=ERRNO]`, or `SYSCALL@before=short:N[+crash]`,
/// `SYSCALL@after=EIO|eintr|zero|ret:N|short:N[+crash]`.
pub fn parse_fault(text: &str, options: &FaultOptions) -> Result<FaultRule> {
    if text.trim().is_empty() {
        return Err(Error::Fault(
            "a fault rule needs a syscall: write@before=short:2048+crash, openat:/work/*=EACCES"
                .to_string(),
        ));
    }
    let mut body = text.trim().to_string();
    let mut when_value = when::ENTER;
    if let Some(at) = body.find('@') {
        let at_part = body[at + 1..].to_string();
        let eq = at_part.find('=');
        let when_text = match eq {
            Some(eq) => at_part[..eq].trim().to_lowercase(),
            None => at_part.trim().to_lowercase(),
        };
        if when_text != "before" && when_text != "after" {
            return Err(Error::Fault(format!(
                "a fault rule's @ says before or after, not {}: {text}",
                if when_text.is_empty() {
                    "(nothing)"
                } else {
                    &when_text
                }
            )));
        }
        when_value = if when_text == "after" {
            when::EXIT
        } else {
            when::ENTER
        };
        body = format!(
            "{}{}",
            &body[..at],
            match eq {
                Some(eq) => &at_part[eq..],
                None => "",
            }
        );
    }
    let eq = body.rfind('=');
    let head = match eq {
        Some(eq) => &body[..eq],
        None => &body[..],
    };
    let rhs = match eq {
        Some(eq) => body[eq + 1..].trim(),
        None => "",
    };
    let colon = head.find(':');
    let nr = parse_call(match colon {
        Some(colon) => &head[..colon],
        None => head,
    })?;
    let (path, match_value) = parse_path(match colon {
        Some(colon) => &head[colon + 1..],
        None => "",
    })?;
    let mut rule = FaultRule {
        nr,
        path,
        match_kind: match_value,
        comm: options.comm.clone(),
        skip: options.skip,
        count: options.count,
        class: Some(0),
        flags: options.flags,
        ..FaultRule::default()
    };

    // The JS distinguishes "no @ at all" from "@" with an action.
    if !text.contains('@') {
        rule.when = when::ENTER;
        rule.action = action::ERR;
        rule.value = if rhs.is_empty() {
            13
        } else {
            parse_errno(rhs)? as i32
        };
        rule.arg_index = -1;
        rule.arg_value = 0;
        rule.shrink = 0;
        return Ok(rule);
    }
    let (action_text, crash_flags) = errno_flags(rhs);
    rule.flags |= crash_flags;
    if action_text.is_empty() {
        return Err(Error::Fault(format!(
            "a fault rule with @ needs an action after =: {text}"
        )));
    }
    let lower = action_text.to_lowercase();
    if when_value == when::EXIT {
        rule.when = when::EXIT;
        if lower == "eintr" {
            rule.action = action::EINTR;
            rule.value = 0;
        } else if lower == "zero" {
            rule.action = action::ZERO;
            rule.value = 0;
        } else if let Some(amount) = lower.strip_prefix("short:") {
            let shrink: u32 = short_amount(amount, text, "short amount", true)?;
            rule.action = action::SHORT_RET;
            rule.shrink = shrink;
            rule.value = 0;
        } else if let Some(value) = lower.strip_prefix("ret:") {
            rule.action = action::RET;
            rule.value = value.trim().parse::<i32>().map_err(|_| {
                Error::Fault(format!("the return value in {text} must be an integer"))
            })?;
        } else {
            rule.action = action::RET;
            rule.value = -parse_errno(action_text)? as i32;
        }
        rule.arg_index = -1;
        rule.arg_value = 0;
        return Ok(rule);
    }

    // before: only an error or a shrunk argument.
    rule.when = when::ENTER;
    if let Some(amount) = lower.strip_prefix("short:") {
        let arg: u64 = amount.trim().parse::<u64>().map_err(|_| {
            Error::Fault(format!(
                "the short amount in {text} must be a non-negative integer"
            ))
        })?;
        rule.action = action::SET_ARG;
        rule.arg_index = 2;
        rule.arg_value = arg;
        rule.value = 0;
        rule.shrink = 0;
        return Ok(rule);
    }
    if let Some(rest) = lower.strip_prefix("arg:") {
        let Some((index_text, value_text)) = rest.split_once('=') else {
            return Err(Error::Fault(format!(
                "the argument fault in {text} is arg:INDEX=VALUE"
            )));
        };
        if !index_text.bytes().all(|byte| byte.is_ascii_digit())
            || index_text.is_empty()
            || value_text.is_empty()
            || !value_text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(Error::Fault(format!(
                "the argument fault in {text} is arg:INDEX=VALUE"
            )));
        }
        let index: u32 = index_text
            .parse()
            .map_err(|_| Error::Fault(format!("the argument index in {text} must be 0..5")))?;
        if index > 5 {
            return Err(Error::Fault(format!(
                "the argument index in {text} must be 0..5"
            )));
        }
        let value: u64 = value_text.parse().map_err(|_| {
            Error::Fault(format!(
                "the argument value in {text} must be a non-negative integer"
            ))
        })?;
        rule.action = action::SET_ARG;
        rule.arg_index = index as i32;
        rule.arg_value = value;
        rule.value = 0;
        return Ok(rule);
    }
    rule.action = action::ERR;
    rule.value = parse_errno(action_text)? as i32;
    rule.arg_index = -1;
    rule.arg_value = 0;
    rule.shrink = 0;
    Ok(rule)
}

fn short_amount(amount: &str, text: &str, what: &str, positive: bool) -> Result<u32> {
    let value: i64 = amount.trim().parse().map_err(|_| {
        Error::Fault(format!(
            "the {what} in {text} must be a {} integer",
            if positive { "positive" } else { "non-negative" }
        ))
    })?;
    let minimum = if positive { 1 } else { 0 };
    if value < minimum || value > u32::MAX as i64 {
        return Err(Error::Fault(format!(
            "the {what} in {text} must be a {} integer",
            if positive { "positive" } else { "non-negative" }
        )));
    }
    Ok(value as u32)
}

/// The inverse of [`parse_fault`], for reports and finding notes.
pub fn format_fault(rule: &FaultRule) -> String {
    let call = if rule.nr == -1 {
        "*".to_string()
    } else {
        match syscall_table_name(rule.nr) {
            Some(name) => name.to_string(),
            None => rule.nr.to_string(),
        }
    };
    let path = if rule.path.is_empty() {
        String::new()
    } else {
        format!(
            ":{}{}",
            if rule.match_kind == match_kind::PREFIX {
                "prefix:"
            } else {
                ""
            },
            rule.path
        )
    };
    let crash = if rule.flags & (flags::PARK | flags::KILL) != 0 {
        "+crash"
    } else {
        ""
    };
    if rule.when == when::ENTER && rule.action == action::ERR {
        return format!("{call}{path}={}", errno_name(rule.value as i64));
    }
    if rule.when == when::ENTER && rule.action == action::SET_ARG {
        return format!(
            "{call}{path}@before={}{crash}",
            if rule.arg_index == 2 {
                format!("short:{}", rule.arg_value)
            } else {
                format!("arg:{}={}", rule.arg_index, rule.arg_value)
            }
        );
    }
    if rule.when == when::EXIT {
        let action = if rule.action == action::EINTR {
            "eintr".to_string()
        } else if rule.action == action::ZERO {
            "zero".to_string()
        } else if rule.action == action::SHORT_RET {
            format!("short:{}", rule.shrink)
        } else if rule.action == action::RET {
            if rule.value < 0 {
                errno_name(rule.value as i64)
            } else {
                format!("ret:{}", rule.value)
            }
        } else {
            rule.action.to_string()
        };
        return format!("{call}{path}@after={action}{crash}");
    }
    format!("{call}{path}")
}

/// The same matcher the kernel uses (`kwtrace.c kw_fault_glob`).
pub fn match_path(pattern: &str, path: &str, match_kind: u32) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if path.is_empty() {
        return false;
    }
    if match_kind == match_kind::PREFIX {
        return path.starts_with(pattern);
    }
    if match_kind == match_kind::GLOB {
        let pattern: Vec<char> = pattern.chars().collect();
        let path: Vec<char> = path.chars().collect();
        let mut p = 0usize;
        let mut s = 0usize;
        let mut star = usize::MAX;
        let mut mark = 0usize;
        while s < path.len() {
            if p < pattern.len() && (pattern[p] == '?' || pattern[p] == path[s]) {
                p += 1;
                s += 1;
            } else if p < pattern.len() && pattern[p] == '*' {
                star = p;
                p += 1;
                mark = s;
            } else if star != usize::MAX {
                p = star + 1;
                mark += 1;
                s = mark;
            } else {
                return false;
            }
        }
        while p < pattern.len() && pattern[p] == '*' {
            p += 1;
        }
        return p == pattern.len();
    }
    path == pattern
}

fn parse_call(text: &str) -> Result<i64> {
    let call = text.trim();
    if call.is_empty() {
        return Err(Error::Fault("a fault rule needs a syscall".to_string()));
    }
    if call == "*" {
        return Ok(-1);
    }
    let numeric = call
        .strip_prefix('-')
        .unwrap_or(call)
        .bytes()
        .all(|byte| byte.is_ascii_digit());
    if numeric {
        return call
            .parse()
            .map_err(|_| Error::Fault(format!("unknown syscall {call} (see src/syscalls.mjs)")));
    }
    if let Some(nr) = syscall_nr(call) {
        return Ok(nr);
    }
    Err(Error::Fault(format!(
        "unknown syscall {call} (see src/syscalls.mjs)"
    )))
}

fn parse_path(text: &str) -> Result<(String, u32)> {
    if text.is_empty() {
        return Ok((String::new(), match_kind::EXACT));
    }
    let mut value = text;
    let mut match_value = match_kind::EXACT;
    if let Some(rest) = value.strip_prefix("prefix:") {
        match_value = match_kind::PREFIX;
        value = rest;
    } else if value.contains('*') || value.contains('?') {
        match_value = match_kind::GLOB;
    }
    if value.len() > FAULT_PATH - 1 {
        return Err(Error::Fault(format!(
            "the path in {text} is longer than {} bytes",
            FAULT_PATH - 1
        )));
    }
    if match_value != match_kind::EXACT && !value.starts_with('/') {
        return Err(Error::Fault(format!(
            "a {} path must be absolute: {text}",
            if match_value == match_kind::PREFIX {
                "prefix"
            } else {
                "glob"
            }
        )));
    }
    Ok((value.to_string(), match_value))
}

fn errno_flags(text: &str) -> (&str, u32) {
    if let Some(value) = text.strip_suffix("+crash") {
        return (value, flags::PARK | flags::KILL);
    }
    (text, 0)
}

// ---------------------------------------------------------------------------
// The #[repr(C)] layouts. These describe the structs the kernel keeps in guest
// memory; the constants above and the assertions below pin the ABI.
// ---------------------------------------------------------------------------

/// `struct kw_fault` header (the part before the pending table).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KwFaultHeader {
    /// `u32 version`.
    pub version: u32,
    /// `u32 on`.
    pub on: u32,
    /// `u32 nr_rules`.
    pub nr_rules: u32,
    /// `u32 flags`.
    pub flags: u32,
    /// `u32 rule_size`.
    pub rule_size: u32,
    /// `u32 rules_off`.
    pub rules_off: u32,
    /// `u32 pending_off`.
    pub pending_off: u32,
    /// `u32 pending_count`.
    pub pending_count: u32,
    /// `u32 dropped`.
    pub dropped: u32,
    /// Padding to the pending table.
    pub pad: [u32; 3],
    /// Padding before the pending table.
    pub pad2: u64,
}

/// `struct kw_fault_pending`: one claimed exit-action slot.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KwFaultPending {
    /// The thread.
    pub pid: u32,
    /// The process.
    pub tgid: u32,
    /// The syscall number.
    pub nr: u32,
    /// The rule index.
    pub rule: u32,
}

/// `struct kw_fault_rule` (208 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KwFaultRule {
    /// The syscall number, -1 for every syscall.
    pub nr: i32,
    /// Matching calls that pass before the first fault.
    pub skip: u32,
    /// Calls to fault.
    pub count: u32,
    /// `when::*`.
    pub when: u32,
    /// `action::*`.
    pub action: u32,
    /// The errno or exact return.
    pub value: i32,
    /// `SET_ARG`: the argument index.
    pub arg_index: i32,
    /// `SHORT_RET`: bytes to take off.
    pub shrink: u32,
    /// `match_kind::*`.
    pub match_kind: u32,
    /// `flags::*`.
    pub flags: u32,
    /// The syscall class mask.
    pub class: u32,
    /// Kernel: matching calls.
    pub seen: u32,
    /// Kernel: calls faulted.
    pub matched: u32,
    /// Kernel: matches with no pending slot.
    pub overflow: u32,
    /// `SET_ARG`: the argument value.
    pub arg_value: u64,
    /// The task `comm`, NUL-padded.
    pub comm: [u8; FAULT_COMM],
    /// The path, NUL-padded.
    pub path: [u8; FAULT_PATH],
}

impl Default for KwFaultRule {
    fn default() -> Self {
        Self {
            nr: 0,
            skip: 0,
            count: 0,
            when: 0,
            action: 0,
            value: 0,
            arg_index: 0,
            shrink: 0,
            match_kind: 0,
            flags: 0,
            class: 0,
            seen: 0,
            matched: 0,
            overflow: 0,
            arg_value: 0,
            comm: [0; FAULT_COMM],
            path: [0; FAULT_PATH],
        }
    }
}

/// `struct kw_fault` (header, pending table, rules).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KwFault {
    /// The header.
    pub header: KwFaultHeader,
    /// The pending table.
    pub pending: [KwFaultPending; FAULT_PENDING],
    /// The rules.
    pub rules: [KwFaultRule; FAULT_RULES],
}

/// `struct kw_trap` header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KwTrapHeader {
    /// `u32 version`.
    pub version: u32,
    /// `u32 on`.
    pub on: u32,
    /// `u32 nr_rules`.
    pub nr_rules: u32,
    /// `u32 flags`.
    pub flags: u32,
}

/// `struct kw_trap_rule` (272 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KwTrapRule {
    /// The syscall number, -1 for every syscall.
    pub nr: i32,
    /// Calls to catch.
    pub count: u32,
    /// The errno a denied call returns.
    pub err: i32,
    /// Kernel: calls caught.
    pub matched: u32,
    /// The path, NUL-padded.
    pub path: [u8; TRAP_PATH],
    /// A redirect target, NUL-padded.
    pub to: [u8; TRAP_PATH],
}

impl Default for KwTrapRule {
    fn default() -> Self {
        Self {
            nr: 0,
            count: 0,
            err: 0,
            matched: 0,
            path: [0; TRAP_PATH],
            to: [0; TRAP_PATH],
        }
    }
}

/// `struct kw_trap`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KwTrap {
    /// The header.
    pub header: KwTrapHeader,
    /// The rules.
    pub rules: [KwTrapRule; TRAP_RULES],
}

/// `struct kw_trace` header (the rings follow at `rings_off`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KwTraceHeader {
    /// `u32 version`.
    pub version: u32,
    /// `u32 flags`.
    pub flags: u32,
    /// `s32 only_nr`.
    pub only_nr: i32,
    /// `u32 filter_tgid`.
    pub filter_tgid: u32,
    /// `u32 nr_rings`.
    pub nr_rings: u32,
    /// `u32 ring_size`.
    pub ring_size: u32,
    /// `u32 rec_size`.
    pub rec_size: u32,
    /// `u32 ring_stride`.
    pub ring_stride: u32,
    /// `u32 rings_off`.
    pub rings_off: u32,
}

/// `struct kw_trace_ring` header (the records follow at `rec`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KwTraceRingHeader {
    /// The CPU's next record.
    pub head: u32,
    /// Records that found the ring full.
    pub dropped: u32,
    /// Padding.
    pub pad0: [u32; 6],
    /// The host's next record to read.
    pub tail: u32,
    /// Padding.
    pub pad1: [u32; 7],
}

/// `struct kw_trace_rec` (232 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KwTraceRec {
    /// The kernel timestamp, in ns.
    pub ts: u64,
    /// The syscall number.
    pub nr: i64,
    /// The exit return value.
    pub ret: i64,
    /// The six arguments.
    pub args: [u64; 6],
    /// The thread id.
    pub pid: u32,
    /// The process id.
    pub tgid: u32,
    /// The CPU.
    pub cpu: u16,
    /// `1` enter, `2` exit.
    pub kind: u8,
    /// `KW_TRACE_REC_*`.
    pub flags: u8,
    /// The task `comm`, NUL-padded.
    pub comm: [u8; 16],
    /// The path, or the timespec.
    pub name: [u8; TRACE_PATH],
}

impl Default for KwTraceRec {
    fn default() -> Self {
        Self {
            ts: 0,
            nr: 0,
            ret: 0,
            args: [0; 6],
            pid: 0,
            tgid: 0,
            cpu: 0,
            kind: 0,
            flags: 0,
            comm: [0; 16],
            name: [0; TRACE_PATH],
        }
    }
}

// ---------------------------------------------------------------------------
// Little-endian accessors over guest memory.
// ---------------------------------------------------------------------------

fn bounds(memory: &[u8], at: usize, len: usize) -> Result<()> {
    match at.checked_add(len) {
        Some(end) if end <= memory.len() => Ok(()),
        _ => Err(Error::Fault(format!(
            "guest memory access {at}..{} is outside the {}-byte snapshot memory",
            at.saturating_add(len),
            memory.len()
        ))),
    }
}

fn read_u32(memory: &[u8], at: usize) -> Result<u32> {
    bounds(memory, at, 4)?;
    Ok(u32::from_le_bytes([
        memory[at],
        memory[at + 1],
        memory[at + 2],
        memory[at + 3],
    ]))
}

fn read_i32(memory: &[u8], at: usize) -> Result<i32> {
    Ok(read_u32(memory, at)? as i32)
}

fn read_u64(memory: &[u8], at: usize) -> Result<u64> {
    bounds(memory, at, 8)?;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&memory[at..at + 8]);
    Ok(u64::from_le_bytes(bytes))
}

fn write_u32(memory: &mut [u8], at: usize, value: u32) -> Result<()> {
    bounds(memory, at, 4)?;
    memory[at..at + 4].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn write_u64(memory: &mut [u8], at: usize, value: u64) -> Result<()> {
    bounds(memory, at, 8)?;
    memory[at..at + 8].copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// The `kw_fault` header fields, validated to this crate's ABI version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultLayout {
    /// The guest address of `struct kw_fault`.
    pub address: usize,
    /// `kw_fault.version`.
    pub version: u32,
    /// `kw_fault.on`.
    pub on: u32,
    /// `kw_fault.nr_rules`.
    pub nr_rules: u32,
    /// `kw_fault.flags`.
    pub flags: u32,
    /// `kw_fault.rule_size`.
    pub rule_size: u32,
    /// `kw_fault.rules_off`.
    pub rules_off: u32,
    /// `kw_fault.pending_off`.
    pub pending_off: u32,
    /// `kw_fault.pending_count`.
    pub pending_count: u32,
    /// `kw_fault.dropped`.
    pub dropped: u32,
}

impl FaultLayout {
    /// The guest offset of rule `index`.
    pub fn rule_offset(&self, index: usize) -> usize {
        self.address + self.rules_off as usize + index * self.rule_size as usize
    }

    /// The guest offset of pending slot `index`.
    pub fn pending_slot_offset(&self, index: usize) -> usize {
        self.address + self.pending_off as usize + index * FAULT_PENDING_SIZE
    }
}

/// One claimed `kw_fault_pending` slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FaultPending {
    /// The thread.
    pub pid: u32,
    /// The process.
    pub tgid: u32,
    /// The syscall number.
    pub nr: u32,
    /// The rule index.
    pub rule: u32,
}

/// The full state of one rule after it ran.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FaultRuleState {
    /// The rule's number.
    pub nr: i64,
    /// Matching calls to let pass first.
    pub skip: u32,
    /// Calls to fault.
    pub count: u32,
    /// `when::*`.
    pub when: u32,
    /// `action::*`.
    pub action: u32,
    /// The errno or exact return.
    pub value: i32,
    /// The argument index.
    pub arg_index: i32,
    /// `SHORT_RET`: bytes to take off.
    pub shrink: u32,
    /// `match_kind::*`.
    pub match_kind: u32,
    /// `flags::*`.
    pub flags: u32,
    /// The class mask.
    pub class: u32,
    /// Kernel: matching calls.
    pub seen: u32,
    /// Kernel: calls faulted.
    pub matched: u32,
    /// Kernel: matches with no pending slot.
    pub overflow: u32,
    /// The argument value.
    pub arg_value: u64,
    /// The task `comm`.
    pub comm: String,
    /// The path.
    pub path: String,
}

/// Read the `kw_fault` header and check its ABI version.
pub fn read_fault_layout(memory: &[u8], address: usize) -> Result<FaultLayout> {
    let version = read_u32_at(memory, address, fault_header::VERSION)?;
    if version != FAULT_VERSION {
        return Err(Error::Fault(format!(
            "fault: kernel ABI {version}, want {FAULT_VERSION}"
        )));
    }
    Ok(FaultLayout {
        address,
        version,
        on: read_u32_at(memory, address, fault_header::ON)?,
        nr_rules: read_u32_at(memory, address, fault_header::NR_RULES)?,
        flags: read_u32_at(memory, address, fault_header::FLAGS)?,
        rule_size: read_u32_at(memory, address, fault_header::RULE_SIZE)?,
        rules_off: read_u32_at(memory, address, fault_header::RULES_OFF)?,
        pending_off: read_u32_at(memory, address, fault_header::PENDING_OFF)?,
        pending_count: read_u32_at(memory, address, fault_header::PENDING_COUNT)?,
        dropped: read_u32_at(memory, address, fault_header::DROPPED)?,
    })
}

fn read_u32_at(memory: &[u8], base: usize, offset: usize) -> Result<u32> {
    let at = base
        .checked_add(offset)
        .ok_or_else(|| Error::Fault("fault: address overflows".to_string()))?;
    read_u32(memory, at)
}

/// Read the live state of rule `index`.
pub fn read_fault_rule(
    memory: &[u8],
    _address: usize,
    layout: FaultLayout,
    index: usize,
) -> Result<FaultRuleState> {
    let slot = index
        .checked_mul(layout.rule_size as usize)
        .ok_or_else(|| Error::Fault("fault: rule offset overflows".to_string()))?;
    let at = layout
        .address
        .checked_add(layout.rules_off as usize)
        .and_then(|base| base.checked_add(slot))
        .ok_or_else(|| Error::Fault("fault: rule offset overflows".to_string()))?;
    bounds(memory, at, layout.rule_size as usize)?;
    let comm = cstr(
        memory
            .get(at + fault_rule::COMM..at + fault_rule::COMM + FAULT_COMM)
            .ok_or_else(|| Error::Fault("fault: rule is outside guest memory".to_string()))?,
    );
    let path = cstr(
        memory
            .get(at + fault_rule::PATH..at + fault_rule::PATH + FAULT_PATH)
            .ok_or_else(|| Error::Fault("fault: rule is outside guest memory".to_string()))?,
    );
    Ok(FaultRuleState {
        nr: read_i32(memory, at + fault_rule::NR)? as i64,
        skip: read_u32(memory, at + fault_rule::SKIP)?,
        count: read_u32(memory, at + fault_rule::COUNT)?,
        when: read_u32(memory, at + fault_rule::WHEN)?,
        action: read_u32(memory, at + fault_rule::ACTION)?,
        value: read_i32(memory, at + fault_rule::VALUE)?,
        arg_index: read_i32(memory, at + fault_rule::ARG_INDEX)?,
        shrink: read_u32(memory, at + fault_rule::SHRINK)?,
        match_kind: read_u32(memory, at + fault_rule::MATCH)?,
        flags: read_u32(memory, at + fault_rule::FLAGS)?,
        class: read_u32(memory, at + fault_rule::CLASS)?,
        seen: read_u32(memory, at + fault_rule::SEEN)?,
        matched: read_u32(memory, at + fault_rule::MATCHED)?,
        overflow: read_u32(memory, at + fault_rule::OVERFLOW)?,
        arg_value: read_u64(memory, at + fault_rule::ARG_VALUE)?,
        comm,
        path,
    })
}

/// Read the counters the kernel updated for rule `index`.
pub fn read_fault_counters(
    memory: &[u8],
    address: usize,
    layout: FaultLayout,
    index: usize,
) -> Result<(u32, u32, u32)> {
    let state = read_fault_rule(memory, address, layout, index)?;
    Ok((state.seen, state.matched, state.overflow))
}

/// Read the pending table.
pub fn read_pending(
    memory: &[u8],
    _address: usize,
    layout: FaultLayout,
) -> Result<Vec<FaultPending>> {
    let mut pending = Vec::new();
    for index in 0..layout.pending_count as usize {
        let at = layout
            .address
            .checked_add(layout.pending_off as usize)
            .and_then(|base| base.checked_add(index * FAULT_PENDING_SIZE))
            .ok_or_else(|| Error::Fault("fault: pending offset overflows".to_string()))?;
        bounds(memory, at, FAULT_PENDING_SIZE)?;
        pending.push(FaultPending {
            pid: read_u32(memory, at)?,
            tgid: read_u32(memory, at + 4)?,
            nr: read_u32(memory, at + 8)?,
            rule: read_u32(memory, at + 12)?,
        });
    }
    Ok(pending)
}

/// Write fault rules into `struct kw_fault` at `address` (the JS
/// `writeFault`).
///
/// The gate is turned off while the rules are written and back on afterwards,
/// so a running guest never sees a half-written rule. The rule size and rules
/// offset are read from the kernel's header, not assumed.
pub fn write_fault(
    memory: &mut [u8],
    address: usize,
    rules: &[FaultRule],
    on: bool,
) -> Result<FaultLayout> {
    let layout = read_fault_layout(memory, address)?;
    if rules.len() > FAULT_RULES {
        return Err(Error::Fault(format!(
            "fault: {} rules, the kernel takes {FAULT_RULES}",
            rules.len()
        )));
    }
    if layout.rule_size < FAULT_RULE_SIZE as u32 {
        return Err(Error::Fault(format!(
            "fault: kernel rule {} bytes, want at least {FAULT_RULE_SIZE}",
            layout.rule_size
        )));
    }
    if layout.rules_off < fault_header::DROPPED as u32 + 4 {
        return Err(Error::Fault(format!(
            "fault: kernel rules offset {} is inside the header",
            layout.rules_off
        )));
    }
    // Validate the strings before touching guest memory, so an invalid rule
    // never leaves the gate half-written.
    for (index, rule) in rules.iter().enumerate() {
        if rule.comm.len() > FAULT_COMM - 1 {
            return Err(Error::Fault(format!(
                "fault: the comm of rule {index} is longer than {} bytes",
                FAULT_COMM - 1
            )));
        }
        if rule.path.len() > FAULT_PATH - 1 {
            return Err(Error::Fault(format!(
                "fault: the path of rule {index} is longer than {} bytes",
                FAULT_PATH - 1
            )));
        }
    }
    write_u32_at(memory, address, fault_header::ON, 0)?;
    write_u32_at(memory, address, fault_header::NR_RULES, rules.len() as u32)?;
    for (index, rule) in rules.iter().enumerate() {
        let slot = index
            .checked_mul(layout.rule_size as usize)
            .ok_or_else(|| Error::Fault("fault: rule offset overflows".to_string()))?;
        let at = layout
            .address
            .checked_add(layout.rules_off as usize)
            .and_then(|base| base.checked_add(slot))
            .ok_or_else(|| Error::Fault("fault: rule offset overflows".to_string()))?;
        bounds(memory, at, layout.rule_size as usize)?;
        write_u32(memory, at + fault_rule::NR, rule.nr as i32 as u32)?;
        write_u32(memory, at + fault_rule::SKIP, rule.skip)?;
        write_u32(memory, at + fault_rule::COUNT, rule.count)?;
        write_u32(memory, at + fault_rule::WHEN, rule.when)?;
        write_u32(memory, at + fault_rule::ACTION, rule.action)?;
        write_u32(memory, at + fault_rule::VALUE, rule.value as u32)?;
        write_u32(memory, at + fault_rule::ARG_INDEX, rule.arg_index as u32)?;
        write_u32(memory, at + fault_rule::SHRINK, rule.shrink)?;
        write_u32(memory, at + fault_rule::MATCH, rule.match_kind)?;
        write_u32(memory, at + fault_rule::FLAGS, rule.flags)?;
        write_u32(memory, at + fault_rule::CLASS, rule.class.unwrap_or(0))?;
        write_u32(memory, at + fault_rule::SEEN, 0)?;
        write_u32(memory, at + fault_rule::MATCHED, 0)?;
        write_u32(memory, at + fault_rule::OVERFLOW, 0)?;
        write_u64(memory, at + fault_rule::ARG_VALUE, rule.arg_value)?;
        memory[at + fault_rule::COMM..at + fault_rule::COMM + FAULT_COMM].fill(0);
        memory[at + fault_rule::COMM..at + fault_rule::COMM + rule.comm.len()]
            .copy_from_slice(rule.comm.as_bytes());
        memory[at + fault_rule::PATH..at + fault_rule::PATH + FAULT_PATH].fill(0);
        memory[at + fault_rule::PATH..at + fault_rule::PATH + rule.path.len()]
            .copy_from_slice(rule.path.as_bytes());
    }
    write_u32_at(memory, address, fault_header::ON, u32::from(on))?;
    Ok(FaultLayout {
        on: u32::from(on),
        nr_rules: rules.len() as u32,
        ..layout
    })
}

/// Install a fault rule into a decoded snapshot's guest memory before it is
/// restored (the JS `patchFault`).
pub fn patch_fault(
    snapshot: &mut crate::snapshot::Snapshot,
    address: usize,
    rules: &[FaultRule],
    on: bool,
) -> Result<FaultLayout> {
    write_fault(&mut snapshot.memory, address, rules, on)
}

/// Change one rule's `skip` (the JS `setSkip`).
pub fn set_fault_skip(
    memory: &mut [u8],
    _address: usize,
    layout: FaultLayout,
    index: usize,
    skip: u32,
) -> Result<()> {
    let slot = index
        .checked_mul(layout.rule_size as usize)
        .ok_or_else(|| Error::Fault("fault: rule offset overflows".to_string()))?;
    let at = layout
        .address
        .checked_add(layout.rules_off as usize)
        .and_then(|base| base.checked_add(slot))
        .ok_or_else(|| Error::Fault("fault: rule offset overflows".to_string()))?;
    write_u32(memory, at + fault_rule::SKIP, skip)
}

/// Turn the fault gate off (the JS `off()`).
pub fn fault_off(memory: &mut [u8], address: usize) -> Result<()> {
    read_fault_layout(memory, address)?;
    write_u32_at(memory, address, fault_header::ON, 0)
}

fn write_u32_at(memory: &mut [u8], base: usize, offset: usize, value: u32) -> Result<()> {
    let at = base
        .checked_add(offset)
        .ok_or_else(|| Error::Fault("fault: address overflows".to_string()))?;
    write_u32(memory, at, value)
}

// ---------------------------------------------------------------------------
// The trace ring (`trace.mjs`).
// ---------------------------------------------------------------------------

/// The `kw_trace` header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceLayout {
    /// The guest address of `struct kw_trace`.
    pub address: usize,
    /// `kw_trace.version`.
    pub version: u32,
    /// `kw_trace.flags`.
    pub flags: u32,
    /// `kw_trace.only_nr`.
    pub only_nr: i32,
    /// `kw_trace.filter_tgid`.
    pub filter_tgid: u32,
    /// `kw_trace.nr_rings`.
    pub nr_rings: u32,
    /// `kw_trace.ring_size`.
    pub ring_size: u32,
    /// `kw_trace.rec_size`.
    pub rec_size: u32,
    /// `kw_trace.ring_stride`.
    pub ring_stride: u32,
    /// `kw_trace.rings_off`.
    pub rings_off: u32,
}

/// Read the `kw_trace` header and check its ABI version and record size.
pub fn read_trace_layout(memory: &[u8], address: usize) -> Result<TraceLayout> {
    let version = trace_u32(memory, address, trace_header::VERSION)?;
    if version != TRACE_VERSION {
        return Err(Error::Trace(format!(
            "trace: kernel ABI {version}, want {TRACE_VERSION}"
        )));
    }
    let rec_size = trace_u32(memory, address, trace_header::REC_SIZE)?;
    if rec_size < TRACE_REC_SIZE as u32 {
        return Err(Error::Trace(format!(
            "trace: record {rec_size} bytes, want {TRACE_REC_SIZE}"
        )));
    }
    Ok(TraceLayout {
        address,
        version,
        flags: trace_u32(memory, address, trace_header::FLAGS)?,
        only_nr: trace_u32(memory, address, trace_header::ONLY_NR)? as i32,
        filter_tgid: trace_u32(memory, address, trace_header::FILTER_TGID)?,
        nr_rings: trace_u32(memory, address, trace_header::NR_RINGS)?,
        ring_size: trace_u32(memory, address, trace_header::RING_SIZE)?,
        rec_size,
        ring_stride: trace_u32(memory, address, trace_header::RING_STRIDE)?,
        rings_off: trace_u32(memory, address, trace_header::RINGS_OFF)?,
    })
}

fn trace_u32(memory: &[u8], base: usize, offset: usize) -> Result<u32> {
    let at = base
        .checked_add(offset)
        .ok_or_else(|| Error::Trace("trace: address overflows".to_string()))?;
    read_u32(memory, at).map_err(|error| Error::Trace(error.to_string()))
}

fn trace_write_u32(memory: &mut [u8], base: usize, offset: usize, value: u32) -> Result<()> {
    let at = base
        .checked_add(offset)
        .ok_or_else(|| Error::Trace("trace: address overflows".to_string()))?;
    write_u32(memory, at, value).map_err(|error| Error::Trace(error.to_string()))
}

impl TraceLayout {
    /// The guest address of ring header `cpu`.
    pub fn ring_offset(&self, cpu: usize) -> Result<usize> {
        self.address
            .checked_add(self.rings_off as usize)
            .and_then(|base| base.checked_add(cpu.checked_mul(self.ring_stride as usize)?))
            .ok_or_else(|| Error::Trace("trace: ring offset overflows".to_string()))
    }
}

/// One record read from a ring.
pub fn read_trace_record(memory: &[u8], at: usize, cpu: u32) -> Result<TraceEvent> {
    let flags = memory
        .get(at + trace_rec::FLAGS)
        .copied()
        .ok_or_else(|| Error::Trace("trace: record is outside guest memory".to_string()))?;
    let (name, timespec) = if flags & TRACE_REC_TIMESPEC != 0 {
        let sec = read_u64(memory, at + trace_rec::NAME)? as i64;
        let nsec = read_u64(memory, at + trace_rec::NAME + 8)? as i64;
        (String::new(), Some(crate::journal::Timespec { sec, nsec }))
    } else {
        (
            cstr(
                memory
                    .get(at + trace_rec::NAME..at + trace_rec::NAME + TRACE_PATH)
                    .ok_or_else(|| {
                        Error::Trace("trace: record is outside guest memory".to_string())
                    })?,
            ),
            None,
        )
    };
    let mut args = Vec::with_capacity(6);
    for index in 0..6 {
        args.push(
            read_u64(memory, at + trace_rec::ARGS + index * 8)
                .map_err(|error| Error::Trace(error.to_string()))? as i64,
        );
    }
    Ok(TraceEvent {
        cpu,
        kind: match memory.get(at + trace_rec::KIND).copied().unwrap_or(0) {
            1 => "enter".to_string(),
            2 => "exit".to_string(),
            _ => "?".to_string(),
        },
        flags,
        faulted: flags & TRACE_REC_FAULT != 0,
        pid: read_u32(memory, at + trace_rec::PID)
            .map_err(|error| Error::Trace(error.to_string()))?,
        tgid: read_u32(memory, at + trace_rec::TGID)
            .map_err(|error| Error::Trace(error.to_string()))?,
        comm: cstr(
            memory
                .get(at + trace_rec::COMM..at + trace_rec::COMM + 16)
                .ok_or_else(|| Error::Trace("trace: record is outside guest memory".to_string()))?,
        ),
        nr: read_u64(memory, at + trace_rec::NR).map_err(|error| Error::Trace(error.to_string()))?
            as i64,
        ret: read_u64(memory, at + trace_rec::RET)
            .map_err(|error| Error::Trace(error.to_string()))? as i64,
        name,
        timespec,
        args,
        ts: read_u64(memory, at + trace_rec::TS)
            .map_err(|error| Error::Trace(error.to_string()))?,
    })
}

/// A reader over the kernel's trace rings: the host owns each ring's `tail`,
/// the guest publishes `head` (the JS `TraceReader`).
#[derive(Clone, Debug)]
pub struct TraceCursor {
    /// The header fields.
    pub layout: TraceLayout,
    /// The per-CPU tails the host last read.
    pub tails: Vec<u32>,
    /// Records the rings reported dropped so far.
    pub dropped: u64,
}

impl TraceCursor {
    /// Attach: validate the header, reset the rings (unless `keep_tail`), and
    /// turn recording on. `only_nr` -1 records every syscall; `filter_tgid` 0
    /// records every process.
    pub fn new(
        memory: &mut [u8],
        address: usize,
        only_nr: i32,
        filter_tgid: u32,
        exits: bool,
        keep_tail: bool,
    ) -> Result<Self> {
        let layout = read_trace_layout(memory, address)?;
        if layout.ring_size == 0 {
            return Err(Error::Trace("trace: the ring size is zero".to_string()));
        }
        let mut tails = Vec::with_capacity(layout.nr_rings as usize);
        for cpu in 0..layout.nr_rings as usize {
            let ring = layout.ring_offset(cpu)?;
            let head = trace_u32(memory, ring, trace_ring::HEAD)?;
            tails.push(head);
            if !keep_tail {
                trace_write_u32(memory, ring, trace_ring::TAIL, head)?;
            }
        }
        trace_write_u32(memory, address, trace_header::ONLY_NR, only_nr as u32)?;
        trace_write_u32(memory, address, trace_header::FILTER_TGID, filter_tgid)?;
        trace_write_u32(
            memory,
            address,
            trace_header::FLAGS,
            TRACE_FLAG_ON | if exits { TRACE_FLAG_EXITS } else { 0 },
        )?;
        Ok(Self {
            layout,
            tails,
            dropped: 0,
        })
    }

    /// Read every record published since the last drain, oldest first per CPU.
    pub fn drain(&mut self, memory: &mut [u8]) -> Result<Vec<TraceEvent>> {
        let mut events = Vec::new();
        for cpu in 0..self.layout.nr_rings as usize {
            let ring = self.layout.ring_offset(cpu)?;
            let head = trace_u32(memory, ring, trace_ring::HEAD)?;
            let mut tail = trace_u32(memory, ring, trace_ring::TAIL)?;
            let dropped = trace_u32(memory, ring, trace_ring::DROPPED)?;
            self.dropped = self.dropped.max(dropped as u64);
            // The unsigned difference handles the u32 wrap the kernel relies on.
            while tail != head {
                let slot = (tail % self.layout.ring_size) as usize;
                let record = slot
                    .checked_mul(self.layout.rec_size as usize)
                    .and_then(|offset| offset.checked_add(trace_ring::REC))
                    .ok_or_else(|| Error::Trace("trace: record offset overflows".to_string()))?;
                let at = ring
                    .checked_add(record)
                    .ok_or_else(|| Error::Trace("trace: record offset overflows".to_string()))?;
                events.push(read_trace_record(memory, at, cpu as u32)?);
                tail = tail.wrapping_add(1);
            }
            trace_write_u32(memory, ring, trace_ring::TAIL, head)?;
            if let Some(slot) = self.tails.get_mut(cpu) {
                *slot = head;
            }
        }
        Ok(events)
    }

    /// Turn recording off.
    pub fn close(&self, memory: &mut [u8]) -> Result<()> {
        trace_write_u32(memory, self.layout.address, trace_header::FLAGS, 0)
    }
}

// ---------------------------------------------------------------------------
// The trap gate (`trap.mjs`).
// ---------------------------------------------------------------------------

/// A trap rule: `SYSCALL[:PATH][=ERRNO]` or `SYSCALL:PATH=TO`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrapRule {
    /// The syscall number, -1 for every syscall.
    pub nr: i64,
    /// Calls to catch; 0 every time.
    pub count: u32,
    /// The errno a denied call returns.
    pub err: i32,
    /// The path to match ("" = any).
    pub path: String,
    /// A redirect target ("" = deny with `err`).
    pub to: String,
}

/// The `kw_trap` header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrapLayout {
    /// The guest address of `struct kw_trap`.
    pub address: usize,
    /// `kw_trap.version`.
    pub version: u32,
    /// `kw_trap.on`.
    pub on: u32,
    /// `kw_trap.nr_rules`.
    pub nr_rules: u32,
    /// `kw_trap.flags`.
    pub flags: u32,
}

impl TrapLayout {
    /// The guest offset of rule `index`.
    pub fn rule_offset(&self, index: usize) -> usize {
        self.address + trap_header::RULES + index * TRAP_RULE_SIZE
    }
}

/// Read the `kw_trap` header and check its ABI version.
pub fn read_trap_layout(memory: &[u8], address: usize) -> Result<TrapLayout> {
    let at = address
        .checked_add(trap_header::VERSION)
        .ok_or_else(|| Error::Trap("trap: address overflows".to_string()))?;
    let version = read_u32(memory, at).map_err(|error| Error::Trap(error.to_string()))?;
    if version != TRAP_VERSION {
        return Err(Error::Trap(format!(
            "trap: kernel ABI {version}, want {TRAP_VERSION}"
        )));
    }
    let field = |offset: usize| -> Result<u32> {
        read_u32(memory, address + offset).map_err(|error| Error::Trap(error.to_string()))
    };
    Ok(TrapLayout {
        address,
        version,
        on: field(trap_header::ON)?,
        nr_rules: field(trap_header::NR_RULES)?,
        flags: field(trap_header::FLAGS)?,
    })
}

/// Write trap rules into `struct kw_trap` at `address` (the JS `attachTrap`).
pub fn write_trap(
    memory: &mut [u8],
    address: usize,
    rules: &[TrapRule],
    deny_unlisted: bool,
    park: bool,
) -> Result<TrapLayout> {
    let layout = read_trap_layout(memory, address)?;
    if rules.len() > TRAP_RULES {
        return Err(Error::Trap(format!(
            "trap: {} rules, the kernel takes {TRAP_RULES}",
            rules.len()
        )));
    }
    for (index, rule) in rules.iter().enumerate() {
        if rule.path.len() > TRAP_PATH - 1 {
            return Err(Error::Trap(format!(
                "trap: the path of rule {index} is longer than {} bytes",
                TRAP_PATH - 1
            )));
        }
        if rule.to.len() > TRAP_PATH - 1 {
            return Err(Error::Trap(format!(
                "trap: the redirect of rule {index} is longer than {} bytes",
                TRAP_PATH - 1
            )));
        }
    }
    let write_field = |memory: &mut [u8], offset: usize, value: u32| -> Result<()> {
        write_u32(memory, address + offset, value).map_err(|error| Error::Trap(error.to_string()))
    };
    let trap_flags = if deny_unlisted {
        TRAP_FLAG_DENY_UNLISTED
    } else {
        0
    } | if park { TRAP_FLAG_PARK } else { 0 };
    write_field(memory, trap_header::ON, 0)?;
    write_field(memory, trap_header::NR_RULES, rules.len() as u32)?;
    write_field(memory, trap_header::FLAGS, trap_flags)?;
    let write_rule_field =
        |memory: &mut [u8], at: usize, offset: usize, value: u32| -> Result<()> {
            write_u32(memory, at + offset, value).map_err(|error| Error::Trap(error.to_string()))
        };
    for (index, rule) in rules.iter().enumerate() {
        let at = layout.rule_offset(index);
        bounds(memory, at, TRAP_RULE_SIZE).map_err(|error| Error::Trap(error.to_string()))?;
        write_rule_field(memory, at, trap_rule::NR, rule.nr as i32 as u32)?;
        write_rule_field(memory, at, trap_rule::COUNT, rule.count)?;
        write_rule_field(memory, at, trap_rule::ERR, rule.err as u32)?;
        write_rule_field(memory, at, trap_rule::MATCHED, 0)?;
        memory[at + trap_rule::PATH..at + trap_rule::PATH + TRAP_PATH].fill(0);
        memory[at + trap_rule::PATH..at + trap_rule::PATH + rule.path.len()]
            .copy_from_slice(rule.path.as_bytes());
        memory[at + trap_rule::TO..at + trap_rule::TO + TRAP_PATH].fill(0);
        memory[at + trap_rule::TO..at + trap_rule::TO + rule.to.len()]
            .copy_from_slice(rule.to.as_bytes());
    }
    write_field(memory, trap_header::ON, 1)?;
    Ok(TrapLayout {
        on: 1,
        nr_rules: rules.len() as u32,
        flags: trap_flags,
        ..layout
    })
}

/// How many calls rule `index` caught.
pub fn read_trap_matched(
    memory: &[u8],
    _address: usize,
    layout: TrapLayout,
    index: usize,
) -> Result<u32> {
    let slot = index
        .checked_mul(TRAP_RULE_SIZE)
        .ok_or_else(|| Error::Trap("trap: rule offset overflows".to_string()))?;
    let at = layout
        .address
        .checked_add(trap_header::RULES)
        .and_then(|base| base.checked_add(slot))
        .ok_or_else(|| Error::Trap("trap: rule offset overflows".to_string()))?;
    read_u32(memory, at + trap_rule::MATCHED).map_err(|error| Error::Trap(error.to_string()))
}

/// Turn the trap gate off.
pub fn trap_off(memory: &mut [u8], address: usize) -> Result<()> {
    read_trap_layout(memory, address)?;
    write_u32(memory, address + trap_header::ON, 0).map_err(|error| Error::Trap(error.to_string()))
}

/// Format a rule for a report, mirroring `formatFault`.
impl std::fmt::Display for FaultRule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&format_fault(self))
    }
}

/// A convenience for building a header that a test kernel would initialize.
#[doc(hidden)]
pub fn init_fault_header(memory: &mut [u8], address: usize) -> Result<()> {
    write_u32(memory, address + fault_header::VERSION, FAULT_VERSION)?;
    write_u32(
        memory,
        address + fault_header::RULE_SIZE,
        FAULT_RULE_SIZE as u32,
    )?;
    write_u32(
        memory,
        address + fault_header::RULES_OFF,
        FAULT_RULES_OFFSET as u32,
    )?;
    write_u32(
        memory,
        address + fault_header::PENDING_OFF,
        FAULT_PENDING_OFFSET as u32,
    )?;
    write_u32(
        memory,
        address + fault_header::PENDING_COUNT,
        FAULT_PENDING as u32,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    use super::*;

    #[test]
    fn layouts_match_the_abi() {
        assert_eq!(size_of::<KwFaultHeader>(), FAULT_PENDING_OFFSET);
        assert_eq!(size_of::<KwFaultPending>(), FAULT_PENDING_SIZE);
        assert_eq!(size_of::<KwFaultRule>(), FAULT_RULE_SIZE);
        assert_eq!(
            size_of::<KwFault>(),
            FAULT_RULES_OFFSET + FAULT_RULES * FAULT_RULE_SIZE
        );
        assert_eq!(offset_of!(KwFault, pending), FAULT_PENDING_OFFSET);
        assert_eq!(offset_of!(KwFault, rules), FAULT_RULES_OFFSET);
        assert_eq!(offset_of!(KwFaultRule, nr), fault_rule::NR);
        assert_eq!(offset_of!(KwFaultRule, skip), fault_rule::SKIP);
        assert_eq!(offset_of!(KwFaultRule, count), fault_rule::COUNT);
        assert_eq!(offset_of!(KwFaultRule, when), fault_rule::WHEN);
        assert_eq!(offset_of!(KwFaultRule, action), fault_rule::ACTION);
        assert_eq!(offset_of!(KwFaultRule, value), fault_rule::VALUE);
        assert_eq!(offset_of!(KwFaultRule, arg_index), fault_rule::ARG_INDEX);
        assert_eq!(offset_of!(KwFaultRule, shrink), fault_rule::SHRINK);
        assert_eq!(offset_of!(KwFaultRule, match_kind), fault_rule::MATCH);
        assert_eq!(offset_of!(KwFaultRule, flags), fault_rule::FLAGS);
        assert_eq!(offset_of!(KwFaultRule, class), fault_rule::CLASS);
        assert_eq!(offset_of!(KwFaultRule, seen), fault_rule::SEEN);
        assert_eq!(offset_of!(KwFaultRule, matched), fault_rule::MATCHED);
        assert_eq!(offset_of!(KwFaultRule, overflow), fault_rule::OVERFLOW);
        assert_eq!(offset_of!(KwFaultRule, arg_value), fault_rule::ARG_VALUE);
        assert_eq!(offset_of!(KwFaultRule, comm), fault_rule::COMM);
        assert_eq!(offset_of!(KwFaultRule, path), fault_rule::PATH);
        assert_eq!(size_of::<KwTrapHeader>(), trap_header::RULES);
        assert_eq!(size_of::<KwTrapRule>(), TRAP_RULE_SIZE);
        assert_eq!(offset_of!(KwTrapRule, path), trap_rule::PATH);
        assert_eq!(offset_of!(KwTrapRule, to), trap_rule::TO);
        assert_eq!(size_of::<KwTraceHeader>(), trace_header::RINGS_OFF + 4);
        assert_eq!(size_of::<KwTraceRingHeader>(), trace_ring::REC);
        assert_eq!(size_of::<KwTraceRec>(), TRACE_REC_SIZE);
        assert_eq!(offset_of!(KwTraceRec, nr), trace_rec::NR);
        assert_eq!(offset_of!(KwTraceRec, ret), trace_rec::RET);
        assert_eq!(offset_of!(KwTraceRec, args), trace_rec::ARGS);
        assert_eq!(offset_of!(KwTraceRec, pid), trace_rec::PID);
        assert_eq!(offset_of!(KwTraceRec, tgid), trace_rec::TGID);
        assert_eq!(offset_of!(KwTraceRec, cpu), trace_rec::CPU);
        assert_eq!(offset_of!(KwTraceRec, kind), trace_rec::KIND);
        assert_eq!(offset_of!(KwTraceRec, flags), trace_rec::FLAGS);
        assert_eq!(offset_of!(KwTraceRec, comm), trace_rec::COMM);
        assert_eq!(offset_of!(KwTraceRec, name), trace_rec::NAME);
    }

    #[test]
    fn rules_parse_and_format_like_the_js() {
        let denied = parse_fault("openat:/work/*=EACCES", &FaultOptions::new()).unwrap();
        assert_eq!(denied.when, when::ENTER);
        assert_eq!(denied.action, action::ERR);
        assert_eq!(denied.value, 13);
        assert_eq!(denied.path, "/work/*");
        assert_eq!(denied.match_kind, match_kind::GLOB);
        assert_eq!(format_fault(&denied), "openat:/work/*=EACCES");

        let short = parse_fault("write@before=short:2048+crash", &FaultOptions::new()).unwrap();
        assert_eq!(short.when, when::ENTER);
        assert_eq!(short.action, action::SET_ARG);
        assert_eq!(short.arg_index, 2);
        assert_eq!(short.arg_value, 2048);
        assert_eq!(short.flags, flags::PARK | flags::KILL);
        assert_eq!(format_fault(&short), "write@before=short:2048+crash");

        let eio = parse_fault("fsync@after=EIO", &FaultOptions::new()).unwrap();
        assert_eq!(eio.when, when::EXIT);
        assert_eq!(eio.action, action::RET);
        assert_eq!(eio.value, -5);

        let interrupted = parse_fault("read@after=eintr", &FaultOptions::new()).unwrap();
        assert_eq!(interrupted.action, action::EINTR);

        let prefix = parse_fault("openat:prefix:/work/=ENOENT", &FaultOptions::new()).unwrap();
        assert_eq!(prefix.match_kind, match_kind::PREFIX);
        assert_eq!(prefix.path, "/work/");

        assert_eq!(
            parse_fault("write=ENOSPC", &FaultOptions::new())
                .unwrap()
                .value,
            28
        );
        assert_eq!(
            parse_fault("write=28", &FaultOptions::new()).unwrap().value,
            28
        );
        assert!(parse_fault("write=ENOPE", &FaultOptions::new())
            .unwrap_err()
            .to_string()
            .contains("unknown errno"));
        assert!(parse_fault("nope", &FaultOptions::new())
            .unwrap_err()
            .to_string()
            .contains("unknown syscall"));
        assert!(
            parse_fault("openat:prefix:relative=EACCES", &FaultOptions::new())
                .unwrap_err()
                .to_string()
                .contains("absolute")
        );
    }

    #[test]
    fn the_path_matcher_matches_the_kernel() {
        assert!(match_path("/work/a", "/work/a", match_kind::EXACT));
        assert!(!match_path("/work/a", "/work/ab", match_kind::EXACT));
        assert!(match_path("/work/", "/work/a/b", match_kind::PREFIX));
        assert!(!match_path("/work/", "/other/a", match_kind::PREFIX));
        assert!(match_path("/work/*", "/work/a", match_kind::GLOB));
        assert!(match_path("/work/*", "/work/a/b", match_kind::GLOB));
        assert!(match_path("/work/*.db", "/work/a.db", match_kind::GLOB));
        assert!(!match_path("/work/*.db", "/work/a.tmp", match_kind::GLOB));
        assert!(match_path("/work/?.tmp", "/work/a.tmp", match_kind::GLOB));
        assert!(!match_path("/work/?.tmp", "/work/ab.tmp", match_kind::GLOB));
    }

    fn fault_memory() -> Vec<u8> {
        let mut memory = vec![0u8; 4096];
        init_fault_header(&mut memory, 0).unwrap();
        memory
    }

    #[test]
    fn write_patch_read_through_guest_memory() {
        let mut memory = fault_memory();
        let rule = FaultRule {
            nr: 56,
            comm: "chaosdb".to_string(),
            path: "/work/a.tmp".to_string(),
            match_kind: match_kind::EXACT,
            skip: 2,
            count: 1,
            when: when::ENTER,
            action: action::ERR,
            value: 2,
            arg_index: -1,
            arg_value: 0,
            shrink: 0,
            flags: flags::PARK | flags::KILL,
            class: Some(class::IO_MASK),
            ..FaultRule::default()
        };
        let layout = write_fault(&mut memory, 0, std::slice::from_ref(&rule), true).unwrap();
        assert_eq!(layout.on, 1);
        assert_eq!(layout.nr_rules, 1);
        assert_eq!(layout.rule_size, FAULT_RULE_SIZE as u32);
        assert_eq!(layout.rules_off, FAULT_RULES_OFFSET as u32);

        let state = read_fault_rule(&memory, 0, layout, 0).unwrap();
        assert_eq!(state.nr, 56);
        assert_eq!(state.skip, 2);
        assert_eq!(state.count, 1);
        assert_eq!(state.when, when::ENTER);
        assert_eq!(state.action, action::ERR);
        assert_eq!(state.value, 2);
        assert_eq!(state.arg_index, -1);
        assert_eq!(state.flags, flags::PARK | flags::KILL);
        assert_eq!(state.class, class::IO_MASK);
        assert_eq!(state.comm, "chaosdb");
        assert_eq!(state.path, "/work/a.tmp");
        assert_eq!((state.seen, state.matched, state.overflow), (0, 0, 0));

        // The bytes are where the ABI says.
        let at = layout.rule_offset(0);
        assert_eq!(
            u32::from_le_bytes(
                memory[at + fault_rule::SKIP..at + fault_rule::SKIP + 4]
                    .try_into()
                    .unwrap()
            ),
            2
        );
        assert_eq!(
            u32::from_le_bytes(
                memory[at + fault_rule::FLAGS..at + fault_rule::FLAGS + 4]
                    .try_into()
                    .unwrap()
            ),
            flags::PARK | flags::KILL
        );
        assert_eq!(
            u64::from_le_bytes(
                memory[at + fault_rule::ARG_VALUE..at + fault_rule::ARG_VALUE + 8]
                    .try_into()
                    .unwrap()
            ),
            0
        );

        // The kernel's counters are read back.
        write_u32(&mut memory, at + fault_rule::SEEN, 5).unwrap();
        write_u32(&mut memory, at + fault_rule::MATCHED, 1).unwrap();
        write_u32(&mut memory, at + fault_rule::OVERFLOW, 0).unwrap();
        assert_eq!(
            read_fault_counters(&memory, 0, layout, 0).unwrap(),
            (5, 1, 0)
        );

        // skip/count are writable and the kill/park flags survive a rewrite.
        set_fault_skip(&mut memory, 0, layout, 0, 7).unwrap();
        assert_eq!(read_fault_state_skip(&memory, layout), 7);
        fault_off(&mut memory, 0).unwrap();
        assert_eq!(read_fault_layout(&memory, 0).unwrap().on, 0);
    }

    fn read_fault_state_skip(memory: &[u8], layout: FaultLayout) -> u32 {
        read_fault_rule(memory, 0, layout, 0).unwrap().skip
    }

    #[test]
    fn pending_table_and_bad_rules() {
        let mut memory = fault_memory();
        let layout = read_fault_layout(&memory, 0).unwrap();
        let pending = read_pending(&memory, 0, layout).unwrap();
        assert_eq!(pending.len(), FAULT_PENDING);
        assert_eq!(pending[0], FaultPending::default());
        write_u32(&mut memory, layout.pending_slot_offset(2), 42).unwrap();
        write_u32(&mut memory, layout.pending_slot_offset(2) + 4, 42).unwrap();
        write_u32(&mut memory, layout.pending_slot_offset(2) + 8, 56).unwrap();
        write_u32(&mut memory, layout.pending_slot_offset(2) + 12, 0).unwrap();
        let pending = read_pending(&memory, 0, layout).unwrap();
        assert_eq!(pending[2].pid, 42);
        assert_eq!(pending[2].nr, 56);

        let too_many: Vec<FaultRule> = (0..FAULT_RULES + 1).map(|_| FaultRule::default()).collect();
        assert!(write_fault(&mut memory, 0, &too_many, true)
            .unwrap_err()
            .to_string()
            .contains("17 rules"));
        let long_comm = FaultRule {
            comm: "x".repeat(FAULT_COMM),
            ..FaultRule::default()
        };
        assert!(write_fault(&mut memory, 0, &[long_comm], true)
            .unwrap_err()
            .to_string()
            .contains("longer than 15 bytes"));
        let long_path = FaultRule {
            path: "x".repeat(FAULT_PATH),
            ..FaultRule::default()
        };
        assert!(write_fault(&mut memory, 0, &[long_path], true)
            .unwrap_err()
            .to_string()
            .contains("longer than 127 bytes"));

        let mut wrong = fault_memory();
        write_u32(&mut wrong, fault_header::VERSION, 1).unwrap();
        assert!(read_fault_layout(&wrong, 0)
            .unwrap_err()
            .to_string()
            .contains("kernel ABI 1"));
        assert!(write_fault(&mut wrong, 0, &[], true).is_err());
    }

    #[test]
    fn patch_a_snapshot_before_restoring() {
        let mut snapshot =
            crate::snapshot::Snapshot::new("test", vec![0u8; crate::snapshot::SNAPSHOT_CHUNK]);
        init_fault_header(&mut snapshot.memory, 64).unwrap();
        let rule = FaultRule {
            nr: -1,
            flags: flags::KILL,
            value: 4,
            ..FaultRule::default()
        };
        let layout = patch_fault(&mut snapshot, 64, &[rule], true).unwrap();
        assert_eq!(read_fault_layout(&snapshot.memory, 64).unwrap().on, 1);
        assert_eq!(
            read_fault_rule(&snapshot.memory, 64, layout, 0).unwrap().nr,
            -1
        );
        let encoded = snapshot.encode().unwrap();
        let decoded = crate::snapshot::Snapshot::decode(&encoded).unwrap();
        assert_eq!(read_fault_layout(&decoded.memory, 64).unwrap().nr_rules, 1);
    }

    #[test]
    fn trace_ring_reads_records() {
        let ring_size = 2u32;
        let rec_size = TRACE_REC_SIZE as u32;
        let ring_stride = trace_ring::REC as u32 + ring_size * rec_size;
        let mut memory = vec![0u8; 1024];
        let address = 0usize;
        write_u32(&mut memory, address + trace_header::VERSION, TRACE_VERSION).unwrap();
        write_u32(&mut memory, address + trace_header::NR_RINGS, 1).unwrap();
        write_u32(&mut memory, address + trace_header::RING_SIZE, ring_size).unwrap();
        write_u32(&mut memory, address + trace_header::REC_SIZE, rec_size).unwrap();
        write_u32(
            &mut memory,
            address + trace_header::RING_STRIDE,
            ring_stride,
        )
        .unwrap();
        write_u32(&mut memory, address + trace_header::RINGS_OFF, 64).unwrap();
        let ring = 64usize;
        write_u32(&mut memory, ring + trace_ring::HEAD, 1).unwrap();
        write_u32(&mut memory, ring + trace_ring::TAIL, 0).unwrap();
        let rec = ring + trace_ring::REC;
        write_u64(&mut memory, rec + trace_rec::TS, 177_560_003).unwrap();
        write_u64(&mut memory, rec + trace_rec::NR, 64).unwrap();
        write_u64(&mut memory, rec + trace_rec::RET, 4096).unwrap();
        write_u32(&mut memory, rec + trace_rec::PID, 10).unwrap();
        write_u32(&mut memory, rec + trace_rec::TGID, 10).unwrap();
        memory[rec + trace_rec::KIND] = 1;
        memory[rec + trace_rec::FLAGS] = TRACE_REC_RAN;
        memory[rec + trace_rec::COMM..rec + trace_rec::COMM + 4].copy_from_slice(b"cat\0");
        memory[rec + trace_rec::NAME..rec + trace_rec::NAME + 5].copy_from_slice(b"/tmp\0");

        let mut cursor = TraceCursor::new(&mut memory, address, -1, 0, true, true).unwrap();
        assert_eq!(cursor.layout.nr_rings, 1);
        assert_eq!(
            u32::from_le_bytes(
                memory[address + trace_header::FLAGS..address + trace_header::FLAGS + 4]
                    .try_into()
                    .unwrap()
            ),
            TRACE_FLAG_ON | TRACE_FLAG_EXITS
        );
        let events = cursor.drain(&mut memory).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "enter");
        assert_eq!(events[0].nr, 64);
        assert_eq!(events[0].name, "/tmp");
        assert_eq!(events[0].comm, "cat");
        assert_eq!(events[0].args, vec![0, 0, 0, 0, 0, 0]);
        assert!(cursor.drain(&mut memory).unwrap().is_empty());
        cursor.close(&mut memory).unwrap();
        assert_eq!(
            u32::from_le_bytes(
                memory[address + trace_header::FLAGS..address + trace_header::FLAGS + 4]
                    .try_into()
                    .unwrap()
            ),
            0
        );
    }

    #[test]
    fn class_masks_match_the_abi() {
        assert_eq!(class::OPEN, 1);
        assert_eq!(class::READ, 2);
        assert_eq!(class::WRITE, 4);
        assert_eq!(class::SYNC, 8);
        assert_eq!(class::META, 16);
        assert_eq!(class::DIR, 32);
        assert_eq!(class::NET, 64);
        assert_eq!(class::MMAP, 128);
        assert_eq!(
            class::OPEN
                | class::READ
                | class::WRITE
                | class::SYNC
                | class::META
                | class::DIR
                | class::NET
                | class::MMAP,
            class::IO_MASK
        );
        assert_eq!(class::IO_MASK, 255);
    }

    #[test]
    fn trap_rules_round_trip() {
        let mut memory = vec![0u8; 8192];
        let address = 64usize;
        write_u32(&mut memory, address + trap_header::VERSION, TRAP_VERSION).unwrap();
        let rules = vec![TrapRule {
            nr: 56,
            count: 0,
            err: 13,
            path: "/work/a".to_string(),
            to: String::new(),
        }];
        let layout = write_trap(&mut memory, address, &rules, true, false).unwrap();
        assert_eq!(layout.nr_rules, 1);
        assert_eq!(layout.flags, TRAP_FLAG_DENY_UNLISTED);
        let at = layout.rule_offset(0);
        assert_eq!(
            memory[at + trap_rule::PATH..at + trap_rule::PATH + 7],
            *b"/work/a"
        );
        assert_eq!(read_trap_matched(&memory, address, layout, 0).unwrap(), 0);
        trap_off(&mut memory, address).unwrap();
        assert_eq!(read_trap_layout(&memory, address).unwrap().on, 0);
    }
}
