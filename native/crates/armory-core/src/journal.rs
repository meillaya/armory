//! The journal format (`src/journal.mjs`): one run of a command on a traced
//! machine, recorded as a chain of checkpoint artifacts plus the syscall trace
//! that indexes them.
//!
//! ```text
//! run/
//!   journal.json          the header (this module's [`Journal`])
//!   trace.jsonl           every syscall record ([`TraceEvent`], one per line)
//!   snapshots/000.armory  checkpoint 0 (an armory/2 artifact)
//!   snapshots/001.armory  checkpoint 1 (a delta against 000)
//!   points/000.armory     a mid-run park (`--points`)
//! ```
//!
//! Fields are serialized with the exact names `journal.mjs` writes; a journal
//! recorded by the Node tool reads cleanly here and vice versa.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::syscalls::syscall_name;

/// The journal format string (`armory/journal/1`).
pub const JOURNAL_FORMAT: &str = "armory/journal/1";

/// The header file inside a journal directory.
pub const JOURNAL_FILE: &str = "journal.json";

/// The mid-run snapshot directory (`record --points`).
pub const POINT_DIR: &str = "points";

/// Where a wrapped (`--points`) command keeps its status and output.
pub const WRAP_DIR: &str = "/run/armory";

/// A journal header: one recorded run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Journal {
    /// Always `armory/journal/1`.
    pub format: String,
    /// `new Date().toISOString()` at the end of the run.
    pub created: String,
    /// The command that was run.
    pub command: String,
    /// The setup command run before it, if any.
    #[serde(default)]
    pub setup: Option<String>,
    /// The host files copied into the guest before the run.
    #[serde(default)]
    pub puts: Vec<Put>,
    /// The kernel the run booted.
    pub kernel: KernelMeta,
    /// The distro image name (`none` for the SDK's bundled distro).
    #[serde(default = "none_string")]
    pub distro: String,
    /// CPUs the machine had.
    #[serde(default = "one_u32")]
    pub cpus: u32,
    /// Guest memory, in MiB.
    #[serde(default)]
    pub memory: u64,
    /// Checkpoint interval, in trace records.
    #[serde(default)]
    pub every: u64,
    /// The rings the trace was read from.
    #[serde(default)]
    pub ring: Ring,
    /// Syscall records the run produced.
    #[serde(default)]
    pub events: u64,
    /// Records the rings dropped.
    #[serde(default)]
    pub dropped: u64,
    /// The checkpoint artifacts, in order.
    #[serde(default)]
    pub checkpoints: Vec<Checkpoint>,
    /// The mid-run parks, when the run was recorded with `--points`.
    #[serde(default)]
    pub points: Vec<Point>,
    /// The guest address of the kernel's `kw_fault` global, when known.
    #[serde(default, rename = "faultAddr")]
    pub fault_addr: Option<u64>,
    /// The park interval used by `--points`.
    #[serde(default, rename = "pointEvery")]
    pub point_every: Option<u64>,
    /// The wrapper a `--points` run used to keep the command's stdio in files.
    #[serde(default)]
    pub wrap: Option<Wrap>,
    /// The stat of `trace.jsonl`.
    #[serde(default)]
    pub trace: Option<JournalTrace>,
    /// The command's exit status and output.
    #[serde(default)]
    pub result: Option<RunResult>,
    /// A failure that stopped the run before it produced a result.
    #[serde(default)]
    pub error: Option<String>,
    /// Checkpoint/point writes that failed after the run.
    #[serde(default)]
    pub failures: Vec<String>,
    /// Non-fatal warnings (`--every` larger than the ring, dropped records).
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// A host file copied to a guest path (`record --put`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Put {
    /// The host path.
    pub host: String,
    /// The guest path.
    pub guest: String,
    /// The guest mode, octal text (`755`, `0644`).
    pub mode: String,
    /// The SHA-256 of the host file.
    #[serde(default)]
    pub sha256: String,
}

/// The kernel a journal was recorded on.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct KernelMeta {
    /// `uname -r`.
    #[serde(default)]
    pub release: String,
    /// `file` or `bundled`.
    #[serde(default = "bundled_source")]
    pub source: String,
    /// The kernel file, when `source` is `file`.
    #[serde(default)]
    pub path: Option<String>,
    /// The SHA-256 of the kernel file.
    #[serde(default)]
    pub sha256: Option<String>,
}

fn bundled_source() -> String {
    "bundled".to_string()
}

impl Default for KernelMeta {
    fn default() -> Self {
        Self {
            release: String::new(),
            source: bundled_source(),
            path: None,
            sha256: None,
        }
    }
}

/// The syscall rings the run was read from.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ring {
    /// Records per CPU ring.
    #[serde(default)]
    pub size: u64,
    /// Number of rings (CPUs).
    #[serde(default)]
    pub rings: u32,
}

/// One checkpoint: an artifact plus where in the trace it was taken.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Checkpoint {
    /// The checkpoint number (also the artifact file name).
    pub index: u64,
    /// Trace records produced before the checkpoint.
    pub events: u64,
    /// The break rule that took it, when `--break` did.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "break")]
    pub break_name: Option<String>,
    /// The guest's monotonic clock at the checkpoint, in ms.
    #[serde(default, rename = "guestMs")]
    pub guest_ms: u64,
    /// The artifact path, relative to the journal directory.
    #[serde(default)]
    pub artifact: String,
    /// The snapshot length in bytes.
    #[serde(default)]
    pub bytes: u64,
    /// The snapshot's chunk count.
    #[serde(default)]
    pub chunks: u64,
    /// The snapshot's SHA-256.
    #[serde(default)]
    pub sha256: String,
    /// The artifact's size on disk.
    #[serde(default, rename = "artifactBytes")]
    pub artifact_bytes: u64,
}

/// One mid-run park (`record --points`), an ordinary chunked artifact.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Point {
    /// The point number (also the artifact file name).
    pub index: u64,
    /// Trace records produced before the park.
    pub events: u64,
    /// The guest's monotonic clock at the park, in ms.
    #[serde(default, rename = "guestMs")]
    pub guest_ms: u64,
    /// Whether the park came after an `fsync`/`fdatasync`/`syncfs`.
    #[serde(default)]
    pub sync: bool,
    /// The artifact path, relative to the journal directory.
    #[serde(default)]
    pub artifact: String,
    /// The snapshot length in bytes.
    #[serde(default)]
    pub bytes: u64,
    /// The snapshot's chunk count.
    #[serde(default)]
    pub chunks: u64,
    /// The snapshot's SHA-256.
    #[serde(default)]
    pub sha256: String,
    /// The artifact's size on disk.
    #[serde(default, rename = "artifactBytes")]
    pub artifact_bytes: u64,
}

/// The wrapper a `--points` run used: the command's stdio went to files so a
/// restored mid-run process keeps working stdout.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Wrap {
    /// The done marker path.
    pub done: String,
    /// The status file path.
    pub status: String,
    /// The stdout file path.
    pub out: String,
    /// The stderr file path.
    pub err: String,
    /// The wrapped command text.
    pub wrapped: String,
}

/// The stat of `trace.jsonl`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct JournalTrace {
    /// Records in the file.
    pub records: u64,
    /// The file name, relative to the journal directory (`trace.jsonl`).
    pub file: String,
    /// Uncompressed bytes.
    pub bytes: u64,
    /// The SHA-256 of the file bytes.
    pub sha256: String,
}

/// The command's result.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct RunResult {
    /// The exit code, or `null` when the command was killed.
    #[serde(default, rename = "exitCode")]
    pub exit_code: Option<i64>,
    /// The signal that ended it, if any.
    #[serde(default)]
    pub signal: Option<i64>,
    /// Captured stdout.
    #[serde(default)]
    pub stdout: String,
    /// Captured stderr.
    #[serde(default)]
    pub stderr: String,
    /// Wall time, in milliseconds.
    #[serde(default, rename = "durationMs")]
    pub duration_ms: Option<f64>,
}

fn none_string() -> String {
    "none".to_string()
}

fn one_u32() -> u32 {
    1
}

impl Journal {
    /// Parse a journal from JSON bytes, without the format check.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes).map_err(Error::Json)
    }

    /// Serialize as `JSON.stringify(journal, null, 2) + "\n"`.
    pub fn to_json_pretty(&self) -> Result<String> {
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        Ok(text)
    }

    /// Read and validate `<dir>/journal.json` (the JS `readJournal`).
    pub fn read(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        let path = dir.join(JOURNAL_FILE);
        let bytes = fs::read(&path).map_err(|source| Error::Journal {
            path: path.clone(),
            detail: source.to_string(),
        })?;
        let journal: Journal = serde_json::from_slice(&bytes).map_err(|error| Error::Journal {
            path: path.clone(),
            detail: error.to_string(),
        })?;
        journal.validate(&path)?;
        Ok(journal)
    }

    /// Fail unless the header is a journal this crate implements.
    pub fn validate(&self, path: &Path) -> Result<()> {
        if self.format != JOURNAL_FORMAT {
            return Err(Error::NotJournal {
                path: path.to_path_buf(),
                format: self.format.clone(),
            });
        }
        Ok(())
    }

    /// Write `<dir>/journal.json` (creating the directory) in the JS layout.
    pub fn write(&self, dir: impl AsRef<Path>) -> Result<()> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(|source| Error::io(dir, source))?;
        let path = dir.join(JOURNAL_FILE);
        let text = self.to_json_pretty()?;
        fs::write(&path, text).map_err(|source| Error::io(path, source))
    }

    /// The checkpoint at or before `at` records; the last one when `at` is
    /// `None` (the JS `checkpointAt`).
    pub fn checkpoint_at(&self, at: Option<u64>) -> Option<&Checkpoint> {
        let list = &self.checkpoints;
        if list.is_empty() {
            return None;
        }
        let Some(at) = at else {
            return list.last();
        };
        let mut found = &list[0];
        for entry in list {
            if entry.events <= at {
                found = entry;
            }
        }
        Some(found)
    }

    /// Read `journal.json`'s `trace.file` as records.
    pub fn read_trace(&self, dir: impl AsRef<Path>) -> Result<Option<Vec<TraceEvent>>> {
        let Some(trace) = &self.trace else {
            return Ok(None);
        };
        let path = dir.as_ref().join(&trace.file);
        let bytes = fs::read(&path).map_err(|source| Error::Journal {
            path: path.clone(),
            detail: source.to_string(),
        })?;
        let events = TraceEvent::from_jsonl(&bytes).map_err(|error| Error::Journal {
            path,
            detail: error.to_string(),
        })?;
        Ok(Some(events))
    }

    /// Write `<dir>/trace.jsonl` in the JS layout.
    pub fn write_trace(&self, dir: impl AsRef<Path>, events: &[TraceEvent]) -> Result<()> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(|source| Error::io(dir, source))?;
        let path = dir.join(
            self.trace
                .as_ref()
                .map(|trace| trace.file.as_str())
                .unwrap_or("trace.jsonl"),
        );
        let bytes = TraceEvent::to_jsonl(events)?;
        fs::write(&path, bytes).map_err(|source| Error::io(path, source))
    }
}

/// One syscall record of `trace.jsonl` (`src/trace.mjs` `TraceReader#record`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct TraceEvent {
    /// The CPU ring the record came from.
    #[serde(default)]
    pub cpu: u32,
    /// `enter`, `exit`, or `?`.
    #[serde(default)]
    pub kind: String,
    /// `KW_TRACE_REC_*` bits.
    #[serde(default)]
    pub flags: u8,
    /// Whether the fault gate changed or skipped this call.
    #[serde(default)]
    pub faulted: bool,
    /// The thread id.
    #[serde(default)]
    pub pid: u32,
    /// The process id.
    #[serde(default)]
    pub tgid: u32,
    /// The task's `comm`.
    #[serde(default)]
    pub comm: String,
    /// The syscall number.
    #[serde(default)]
    pub nr: i64,
    /// The (exit) return value.
    #[serde(default)]
    pub ret: i64,
    /// The path the call names, or "" (the timespec when `flags` has bit 4).
    #[serde(default)]
    pub name: String,
    /// The timespec a clock syscall wrote, when `flags` has bit 4.
    #[serde(default)]
    pub timespec: Option<Timespec>,
    /// The six arguments.
    #[serde(default)]
    pub args: Vec<i64>,
    /// The kernel timestamp, in ns.
    #[serde(default)]
    pub ts: u64,
}

impl TraceEvent {
    /// Whether this is a syscall entry record.
    pub fn is_enter(&self) -> bool {
        self.kind == "enter"
    }

    /// Whether this is a syscall exit record.
    pub fn is_exit(&self) -> bool {
        self.kind == "exit"
    }

    /// The syscall name, or `syscall<nr>`.
    pub fn syscall_name(&self) -> String {
        syscall_name(self.nr)
    }

    /// Parse `trace.jsonl`: one JSON record per non-empty line.
    pub fn from_jsonl(bytes: &[u8]) -> Result<Vec<Self>> {
        let mut events = Vec::new();
        for line in bytes.split(|&byte| byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            events.push(serde_json::from_slice(line)?);
        }
        Ok(events)
    }

    /// The journal's `trace.jsonl` bytes: lines joined by `\n`, with a final
    /// newline only when there is at least one record.
    pub fn to_jsonl(events: &[Self]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (index, event) in events.iter().enumerate() {
            if index > 0 {
                out.push(b'\n');
            }
            serde_json::to_writer(&mut out, event)?;
        }
        if !events.is_empty() {
            out.push(b'\n');
        }
        Ok(out)
    }

    /// The artifact trace payload bytes: every line, then a final newline even
    /// when the list is empty (`artifact.mjs` `writeArtifact`).
    pub fn to_jsonl_trailing(events: &[Self]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for event in events {
            serde_json::to_writer(&mut out, event)?;
            out.push(b'\n');
        }
        if events.is_empty() {
            out.push(b'\n');
        }
        Ok(out)
    }
}

/// A timespec a clock syscall wrote.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Timespec {
    /// Seconds.
    pub sec: i64,
    /// Nanoseconds.
    pub nsec: i64,
}

/// The wall-clock timespecs a recorded run saw, in order (the JS `clockTape`).
pub fn clock_tape(events: &[TraceEvent]) -> Vec<Timespec> {
    let mut pending: HashMap<u32, Vec<i64>> = HashMap::new();
    let mut tape = Vec::new();
    for event in events {
        if event.is_enter() && (event.nr == 113 || event.nr == 169) {
            let stack = pending.entry(event.pid).or_default();
            stack.push(if event.nr == 113 {
                event.args.first().copied().unwrap_or_default()
            } else {
                -1
            });
        } else if event.is_exit() && (event.nr == 113 || event.nr == 169) {
            let Some(timespec) = event.timespec else {
                continue;
            };
            let clockid = pending.get_mut(&event.pid).and_then(Vec::pop);
            // CLOCK_REALTIME is 0; gettimeofday has no clockid (-1).
            if clockid == Some(0) || clockid == Some(-1) || event.nr == 169 {
                tape.push(timespec);
            }
        }
    }
    tape
}

/// A journal directory's path and header, for callers that want both.
#[derive(Clone, Debug)]
pub struct JournalDir {
    /// The resolved directory.
    pub dir: PathBuf,
    /// The header.
    pub journal: Journal,
}

impl JournalDir {
    /// Read a journal and remember the directory (the JS `readJournal` shape).
    pub fn read(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let journal = Journal::read(&dir)?;
        Ok(Self { dir, journal })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"{
		"format": "armory/journal/1",
		"created": "2026-12-06T17:29:25.118Z",
		"command": "/work/bin/chaosdb write /work",
		"setup": "mkdir -p /work",
		"puts": [{"host": "/h", "guest": "/g", "mode": "755", "sha256": "aa"}],
		"kernel": {"release": "7.3.4+", "source": "file", "path": "/k.wasm", "sha256": "bb"},
		"distro": "none",
		"cpus": 1,
		"memory": 256,
		"every": 100000,
		"ring": {"size": 8192, "rings": 1},
		"events": 476,
		"dropped": 0,
		"checkpoints": [
			{"index": 0, "events": 4, "guestMs": 327, "artifact": "snapshots/000.armory", "bytes": 1, "chunks": 2, "sha256": "cc", "artifactBytes": 3}
		],
		"points": [],
		"faultAddr": null,
		"pointEvery": null,
		"wrap": null,
		"trace": {"records": 476, "file": "trace.jsonl", "bytes": 10, "sha256": "dd"},
		"result": {"exitCode": 0, "signal": null, "stdout": "ok\n", "stderr": "", "durationMs": null},
		"error": null,
		"failures": [],
		"warnings": ["w"]
	}"#;

    #[test]
    fn reads_the_node_shape() {
        let journal = Journal::from_json_slice(MINIMAL.as_bytes()).unwrap();
        journal.validate(Path::new("run/journal.json")).unwrap();
        assert_eq!(journal.format, JOURNAL_FORMAT);
        assert_eq!(journal.command, "/work/bin/chaosdb write /work");
        assert_eq!(journal.checkpoints[0].artifact, "snapshots/000.armory");
        assert_eq!(journal.ring.size, 8192);
        assert_eq!(journal.result.as_ref().unwrap().exit_code, Some(0));
        assert_eq!(journal.trace.as_ref().unwrap().file, "trace.jsonl");
        assert_eq!(journal.fault_addr, None);
        // Round trip preserves field names and shape.
        let value = serde_json::to_value(&journal).unwrap();
        assert_eq!(value["format"], "armory/journal/1");
        assert!(value["faultAddr"].is_null());
        assert_eq!(value["checkpoints"][0]["guestMs"], 327);
        let back: Journal = serde_json::from_value(value).unwrap();
        assert_eq!(back.command, journal.command);
    }

    #[test]
    fn checkpoint_selection_matches_the_js() {
        let mut journal = Journal::from_json_slice(MINIMAL.as_bytes()).unwrap();
        journal.checkpoints = vec![
            Checkpoint {
                index: 0,
                events: 0,
                ..Checkpoint::default()
            },
            Checkpoint {
                index: 1,
                events: 100,
                ..Checkpoint::default()
            },
            Checkpoint {
                index: 2,
                events: 250,
                ..Checkpoint::default()
            },
        ];
        assert_eq!(journal.checkpoint_at(Some(0)).unwrap().index, 0);
        assert_eq!(journal.checkpoint_at(Some(120)).unwrap().index, 1);
        assert_eq!(journal.checkpoint_at(Some(249)).unwrap().index, 1);
        assert_eq!(journal.checkpoint_at(Some(250)).unwrap().index, 2);
        assert_eq!(journal.checkpoint_at(Some(9999)).unwrap().index, 2);
        assert_eq!(journal.checkpoint_at(None).unwrap().index, 2);
        journal.checkpoints.clear();
        assert!(journal.checkpoint_at(Some(10)).is_none());
    }

    #[test]
    fn trace_jsonl_round_trips_and_matches_js_field_order() {
        let event = TraceEvent {
            cpu: 0,
            kind: "exit".to_string(),
            flags: 1,
            faulted: false,
            pid: 61,
            tgid: 61,
            comm: "kwtty".to_string(),
            nr: 242,
            ret: -512,
            name: String::new(),
            timespec: None,
            args: vec![0, 0, 0, 0, 0, 0],
            ts: 177_560_003,
        };
        let jsonl = TraceEvent::to_jsonl(std::slice::from_ref(&event)).unwrap();
        let text = String::from_utf8(jsonl.clone()).unwrap();
        assert!(text.starts_with(
			r#"{"cpu":0,"kind":"exit","flags":1,"faulted":false,"pid":61,"tgid":61,"comm":"kwtty","nr":242,"ret":-512,"name":"","timespec":null,"args":[0,0,0,0,0,0],"ts":177560003}"#
		));
        assert!(text.ends_with('\n'));
        assert_eq!(TraceEvent::from_jsonl(&jsonl).unwrap(), vec![event.clone()]);
        // The artifact payload has a trailing newline even for no records.
        assert_eq!(TraceEvent::to_jsonl_trailing(&[]).unwrap(), b"\n");
    }

    #[test]
    fn clock_tape_follows_realtime_calls() {
        let enter = |nr: i64, args: Vec<i64>| TraceEvent {
            kind: "enter".to_string(),
            nr,
            args,
            ..TraceEvent::default()
        };
        let exit = |nr: i64, timespec: Timespec| TraceEvent {
            kind: "exit".to_string(),
            nr,
            timespec: Some(timespec),
            ..TraceEvent::default()
        };
        let events = vec![
            enter(113, vec![0]),
            exit(113, Timespec { sec: 5, nsec: 6 }),
            enter(113, vec![1]),
            exit(113, Timespec { sec: 7, nsec: 8 }),
            enter(169, vec![]),
            exit(169, Timespec { sec: 9, nsec: 10 }),
        ];
        let tape = clock_tape(&events);
        assert_eq!(tape.len(), 2);
        assert_eq!(tape[0].sec, 5);
        assert_eq!(tape[1].sec, 9);
    }

    #[test]
    fn a_wrong_format_is_refused() {
        let journal = Journal {
            format: "armory/journal/2".to_string(),
            ..serde_json::from_str(MINIMAL).unwrap()
        };
        assert!(matches!(
            journal.validate(Path::new("x")),
            Err(Error::NotJournal { .. })
        ));
    }
}
