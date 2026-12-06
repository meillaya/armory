//! The pure armory core: the artifact, journal, snapshot, kernel-gate ABI,
//! chaos planner and report formats, ported byte-for-byte and
//! behavior-for-behavior from the Node reference in `src/`.
//!
//! No VMs, no Wasmtime, no network. Filesystem access only in
//! [`chunk::ChunkStore`] and the explicit artifact/journal/report read/write
//! helpers. The native Wasmtime host builds on these types.
//!
//! # Formats
//!
//! - [`artifact`]: `ARMORY2\n` + header + gzip snapshot / chunk store /
//!   base delta, and the legacy armory/1 reader.
//! - [`chunk`]: the content-addressed `<store>/chunks/<sha256>` store.
//! - [`snapshot`]: unkernel's `KWSNAP1\n` snapshot codec.
//! - [`journal`]: `armory/journal/1`, `journal.json` and `trace.jsonl`.
//! - [`abi`]: `struct kw_trace` / `kw_trap` / `kw_fault` v2 layouts and
//!   little-endian read/write/patch helpers over guest memory.
//! - [`planner`]: deterministic chaos branch planning (`chaos/1`).
//! - [`report`]: the chaos report and finding metadata.

pub mod abi;
pub mod artifact;
pub mod chunk;
pub mod error;
pub mod journal;
pub mod planner;
pub mod report;
pub mod snapshot;
pub mod syscalls;

mod util;

pub use crate::abi::{
    action, class, errno_name, errno_value, fault_header, fault_rule, flags, format_fault,
    match_kind, match_path, parse_errno, parse_fault, patch_fault, read_fault_layout,
    read_fault_rule, read_pending, read_trace_layout, read_trace_record, read_trap_layout, when,
    write_fault, write_trap, FaultLayout, FaultOptions, FaultPending, FaultRule, FaultRuleState,
    KwFault, KwFaultHeader, KwFaultPending, KwFaultRule, KwTraceHeader, KwTraceRec,
    KwTraceRingHeader, KwTrap, KwTrapHeader, KwTrapRule, TraceCursor, TraceLayout, TrapLayout,
    TrapRule, FAULT_COMM, FAULT_PATH, FAULT_PENDING, FAULT_PENDING_OFFSET, FAULT_RULES,
    FAULT_RULES_OFFSET, FAULT_RULE_SIZE, FAULT_VERSION, TRACE_REC_SIZE, TRACE_RING, TRACE_VERSION,
    TRAP_RULES, TRAP_RULE_SIZE, TRAP_VERSION,
};
pub use crate::artifact::{
    artifact_size, read_artifact, read_header, read_trace, snapshot_chunks, snapshot_facts,
    write_artifact, Artifact, ArtifactHeader, ArtifactWrite, BaseRef, SnapshotFacts,
    SnapshotHeader, Storage, TraceHeader, FORMAT, LEGACY_FORMAT, MAGIC, MAGIC1, MAX_BASE_DEPTH,
};
pub use crate::chunk::{
    default_store_location, sha256, ChunkRef, ChunkStore, StoreStats, CHUNK, GZIP_LEVEL,
};
pub use crate::error::{Error, Result};
pub use crate::journal::{
    clock_tape, Checkpoint, Journal, JournalDir, JournalTrace, KernelMeta, Point, Put, Ring,
    RunResult, Timespec, TraceEvent, Wrap, JOURNAL_FILE, JOURNAL_FORMAT, POINT_DIR, WRAP_DIR,
};
pub use crate::planner::{
    count_matches, pair_calls, path_wanted, plan_chaos, Branch, BranchCheckpoint, BranchFault,
    BranchPoint, BranchTarget, FaultKind, FaultSpec, MatrixEntry, PairedCall, Plan, PlanOptions,
    Skipped, DEFAULT_MAX, DEFAULT_MAX_REPLAY, FAULT_NAMES, MATRIX,
};
pub use crate::report::{
    check_matches, render_markdown, BaselineCheck, BranchResult, BranchRow, ChaosReport,
    CheckResult, Finding, FindingHeader, PlanSummary, ReportBaseline, ReportJournal, Summary,
    CHAOS_DIR, CHAOS_FORMAT, FINDINGS_DIR, REPORT_FILE, REPORT_MD,
};
pub use crate::snapshot::{Snapshot, SNAPSHOT_CHUNK, SNAPSHOT_MAGIC, SNAPSHOT_VERSION};
pub use crate::syscalls::{
    is_sync_syscall, syscall_name, syscall_nr, syscall_table_name, SYSCALLS,
};
