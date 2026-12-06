//! Wasmtime host for the Asyncify armory kernel: boot, snapshot, restore.
//!
//! The binary `armory` is a thin CLI over [`host::run`]. The host is split
//! out so the native CLI (`fire`, and later `record`/`chaos`/`serve`) can
//! drive it without spawning a process.

pub mod host;
pub mod memory;

pub use host::{run, BranchOutcome, BranchSpec, FaultPatch, HostOptions, Session, SnapshotCapture};
pub use memory::SnapshotImage;
