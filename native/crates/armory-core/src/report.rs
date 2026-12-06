//! The chaos report and finding schema (`src/chaos.mjs`, `chaos/1`).
//!
//! ```text
//! run/chaos/report.json   the report (this module's [`ChaosReport`])
//! run/chaos/report.md     the same report as Markdown
//! run/chaos/findings/001.armory  a finding artifact; its header carries
//!                                [`FindingHeader`] under the "chaos" key
//! ```
//!
//! The types mirror `JSON.stringify(report, null, 2)` field for field, and
//! read reports written by the Node tool.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifact::ArtifactHeader;
use crate::error::{Error, Result};
use crate::journal::KernelMeta;
use crate::planner::{Branch, BranchCheckpoint, BranchFault, BranchTarget, Skipped};

/// The chaos report format.
pub const CHAOS_FORMAT: &str = "armory/chaos/1";

/// The directory a run's chaos output lives in.
pub const CHAOS_DIR: &str = "chaos";

/// The report file, relative to the journal directory.
pub const REPORT_FILE: &str = "chaos/report.json";

/// The Markdown report, relative to the journal directory.
pub const REPORT_MD: &str = "chaos/report.md";

/// The findings directory, relative to the journal directory.
pub const FINDINGS_DIR: &str = "chaos/findings";

/// A command result normalized the way the JS `normalizeCheck` does: trailing
/// whitespace is stripped from stdout and stderr.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckResult {
    /// The exit code, or `null` when the command was killed.
    #[serde(rename = "exitCode")]
    pub exit_code: Option<i64>,
    /// The signal that ended it, if any.
    pub signal: Option<i64>,
    /// Captured stdout, trailing whitespace stripped.
    pub stdout: String,
    /// Captured stderr, trailing whitespace stripped.
    pub stderr: String,
}

impl CheckResult {
    /// Normalize a command result.
    pub fn normalize(
        exit_code: Option<i64>,
        signal: Option<i64>,
        stdout: impl AsRef<str>,
        stderr: impl AsRef<str>,
    ) -> Self {
        Self {
            exit_code,
            signal,
            stdout: stdout.as_ref().trim_end().to_string(),
            stderr: stderr.as_ref().trim_end().to_string(),
        }
    }
}

/// A baseline check: the checker command and its normalized result.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineCheck {
    /// The checker command.
    pub command: String,
    /// The normalized result.
    #[serde(flatten)]
    pub check: CheckResult,
}

impl BaselineCheck {
    /// Build a baseline from its command and result.
    pub fn new(command: impl Into<String>, check: CheckResult) -> Self {
        Self {
            command: command.into(),
            check,
        }
    }
}

/// Whether a check result matches a baseline (the JS `checkMatches`): exit
/// code, stdout and stderr; the signal is not compared.
pub fn check_matches(baseline: Option<&BaselineCheck>, result: &CheckResult) -> bool {
    let Some(baseline) = baseline else {
        return true;
    };
    baseline.check.exit_code == result.exit_code
        && baseline.check.stdout == result.stdout
        && baseline.check.stderr == result.stderr
}

/// A branch's command result, as the report records it.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchResult {
    /// The exit code.
    #[serde(rename = "exitCode")]
    pub exit_code: Option<i64>,
    /// The signal.
    pub signal: Option<i64>,
    /// Captured stdout, truncated to 4096 bytes.
    pub stdout: String,
    /// Captured stderr, truncated to 4096 bytes.
    pub stderr: String,
    /// The run's wall time, in milliseconds.
    pub ms: Option<u64>,
}

/// The chaos summary.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Summary {
    /// Branches in the report.
    pub branches: u64,
    /// Branches that completed.
    pub completed: u64,
    /// Findings (crash, corrupt, error, hang).
    pub findings: u64,
    /// Crashed branches.
    pub crash: u64,
    /// Corrupt-state branches.
    pub corrupt: u64,
    /// Error branches.
    pub error: u64,
    /// Hung branches.
    pub hang: u64,
    /// Branches whose fault never applied.
    pub missed: u64,
    /// Branches that survived with the same result.
    pub survived: u64,
    /// Distinct finding snapshot hashes.
    #[serde(rename = "uniqueStates")]
    pub unique_states: u64,
    /// Wall time, in milliseconds.
    #[serde(rename = "wallMs")]
    pub wall_ms: u64,
    /// Workers used.
    pub parallel: u64,
}

impl Summary {
    /// Count a report's branches the way `runChaos` does.
    pub fn from_branches(branches: &[BranchRow], wall_ms: u64, parallel: u64) -> Self {
        let mut unique = std::collections::HashSet::new();
        let mut summary = Self {
            branches: branches.len() as u64,
            completed: branches.len() as u64,
            wall_ms,
            parallel,
            ..Self::default()
        };
        for branch in branches {
            match branch.outcome.as_str() {
                "crash" => summary.crash += 1,
                "corrupt" => summary.corrupt += 1,
                "error" => summary.error += 1,
                "hang" => summary.hang += 1,
                "missed" => summary.missed += 1,
                "survived" => summary.survived += 1,
                _ => {}
            }
            if let Some(finding) = &branch.finding {
                unique.insert(finding.sha256.clone());
            }
        }
        summary.findings = summary.crash + summary.corrupt + summary.error + summary.hang;
        summary.unique_states = unique.len() as u64;
        summary
    }
}

/// The plan section of a report.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct PlanSummary {
    /// Calls in the trace.
    pub calls: u64,
    /// Eligible calls.
    pub eligible: u64,
    /// Branches planned (and run).
    pub branches: u64,
    /// Branch counts by fault kind.
    pub faults: BTreeMap<String, u64>,
    /// Branches the planner skipped.
    pub skipped: Vec<Skipped>,
}

/// The journal section of a report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReportJournal {
    /// The journal directory.
    pub dir: String,
    /// The recorded command.
    pub command: String,
    /// The kernel.
    pub kernel: KernelMeta,
    /// Guest memory, in MiB.
    pub memory: u64,
    /// CPUs.
    pub cpus: u32,
    /// Syscall records.
    pub events: u64,
}

/// The baseline section of a report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReportBaseline {
    /// The checkpoint index the branches restore.
    pub checkpoint: u64,
    /// The recorded command's exit code.
    #[serde(rename = "exitCode")]
    pub exit_code: Option<i64>,
    /// The checker's baseline, when a checker was used.
    pub check: Option<BaselineCheck>,
}

/// A finding artifact's metadata.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    /// The artifact path, relative to the journal directory.
    pub artifact: String,
    /// The finding snapshot's SHA-256.
    pub sha256: String,
    /// The artifact's size on disk.
    pub bytes: u64,
    /// Chunks that differ from the checkpoint.
    #[serde(rename = "changedChunks")]
    pub changed_chunks: u64,
    /// The command that restores and checks it.
    pub repro: String,
}

/// The `chaos` metadata a finding artifact's header carries.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FindingHeader {
    /// Always `armory/chaos/1`.
    pub format: String,
    /// The branch id.
    pub finding: String,
    /// `crash`, `corrupt`, `error`, `hang`, `missed` or `survived`.
    pub outcome: String,
    /// The fault that was injected.
    pub fault: BranchFault,
    /// The call it targeted.
    pub target: BranchTarget,
    /// The checkpoint the branch started from.
    pub checkpoint: BranchCheckpoint,
    /// Matching calls the gate let pass.
    pub skip: u64,
    /// The journal's command.
    pub command: String,
    /// The checker's result on the finding, when a checker was used.
    pub check: Option<BaselineCheck>,
    /// The checker's baseline, when a checker was used.
    pub baseline: Option<BaselineCheck>,
    /// The `armory fire` command that restores the finding.
    pub repro: String,
}

impl FindingHeader {
    /// Extract the `chaos` metadata from an artifact header, if present.
    pub fn from_artifact_header(header: &ArtifactHeader) -> Result<Option<Self>> {
        match header.meta_value("chaos") {
            Some(value) => Ok(Some(serde_json::from_value(value.clone())?)),
            None => Ok(None),
        }
    }

    /// The header shape `runChaos` puts under the artifact's `chaos` key.
    pub fn to_value(&self) -> Result<Value> {
        Ok(serde_json::to_value(self)?)
    }
}

/// One row of the report: the planned branch plus what running it did.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BranchRow {
    /// The planned branch (flattened into the row).
    #[serde(flatten)]
    pub branch: Branch,
    /// `crash`, `corrupt`, `error`, `hang`, `missed` or `survived`.
    pub outcome: String,
    /// Whether the outcome was a crash.
    pub crashed: bool,
    /// Whether the branch was a power-loss branch.
    pub powered: bool,
    /// Whether the machine parked on the crash.
    #[serde(rename = "crashParked")]
    pub crash_parked: bool,
    /// The command's result, when the branch ran it.
    pub result: Option<BranchResult>,
    /// The checker's result, when a checker was used.
    pub check: Option<BaselineCheck>,
    /// The kernel's applied count (`matched`), as the worker reported it.
    pub applied: Value,
    /// Distinct syscall shapes the branch added.
    #[serde(rename = "novelCalls")]
    pub novel_calls: u64,
    /// The branch this one duplicated, if any.
    #[serde(rename = "duplicateOf")]
    pub duplicate_of: Option<String>,
    /// The written finding, if any.
    pub finding: Option<Finding>,
    /// A runner error.
    pub error: Option<String>,
}

/// The chaos report (`chaos/report.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChaosReport {
    /// Always `armory/chaos/1`.
    pub format: String,
    /// `new Date().toISOString()`.
    pub created: String,
    /// The journal the branches came from.
    pub journal: ReportJournal,
    /// The baseline the plan started from.
    pub baseline: ReportBaseline,
    /// The plan's counts.
    pub plan: PlanSummary,
    /// The summary counts.
    pub summary: Summary,
    /// Every branch row.
    pub branches: Vec<BranchRow>,
}

impl ChaosReport {
    /// Read and validate `<dir>/chaos/report.json` (the JS `readChaosReport`).
    pub fn read(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        let path = dir.join(REPORT_FILE);
        let bytes = fs::read(&path).map_err(|source| Error::io(&path, source))?;
        let report: Self = serde_json::from_slice(&bytes)?;
        if report.format != CHAOS_FORMAT {
            return Err(Error::Invalid(format!(
                "{}: report is {:?}, want {CHAOS_FORMAT:?}",
                path.display(),
                report.format
            )));
        }
        Ok(report)
    }

    /// Write `chaos/report.json` (creating the directory) and its Markdown.
    pub fn write(&self, dir: impl AsRef<Path>) -> Result<()> {
        let dir = dir.as_ref();
        let chaos = dir.join(CHAOS_DIR);
        fs::create_dir_all(&chaos).map_err(|source| Error::io(&chaos, source))?;
        let json_path = dir.join(REPORT_FILE);
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        fs::write(&json_path, text).map_err(|source| Error::io(&json_path, source))?;
        let md_path = dir.join(REPORT_MD);
        fs::write(&md_path, self.render_markdown()).map_err(|source| Error::io(&md_path, source))
    }

    /// The Markdown report (`reportMarkdown` in `chaos.mjs`).
    pub fn render_markdown(&self) -> String {
        render_markdown(self)
    }
}

/// Render the Markdown report, field for field as `chaos.mjs` does.
pub fn render_markdown(report: &ChaosReport) -> String {
    let check_text = match &report.baseline.check {
        Some(check) => match check.check.exit_code {
            Some(0) => " · check ok".to_string(),
            Some(code) => format!(" · check exit {code}"),
            None => " · check exit null".to_string(),
        },
        None => String::new(),
    };
    let exit = match report.baseline.exit_code {
        Some(code) => code.to_string(),
        None => "null".to_string(),
    };
    let mut lines = vec![
        format!("# armory chaos: {}", report.journal.command),
        String::new(),
        format!("- created: {}", report.created),
        format!("- baseline: exit {exit}{check_text}"),
        format!(
            "- plan: {} branches from {} eligible calls",
            report.plan.branches, report.plan.eligible
        ),
        format!(
            "- result: {} finding{} ({} crash, {} corrupt, {} error), {} survived, {} missed",
            report.summary.findings,
            if report.summary.findings == 1 {
                ""
            } else {
                "s"
            },
            report.summary.crash,
            report.summary.corrupt,
            report.summary.error,
            report.summary.survived,
            report.summary.missed
        ),
        String::new(),
    ];
    let findings: Vec<&BranchRow> = report
        .branches
        .iter()
        .filter(|branch| branch.finding.is_some() && branch.duplicate_of.is_none())
        .collect();
    if !findings.is_empty() {
        lines.push("## Findings".to_string());
        lines.push(String::new());
        lines.push("| # | call | path | fault | outcome | exit | check |".to_string());
        lines.push("|---|---|---|---|---|---|---|".to_string());
        for branch in &findings {
            let check = match &branch.check {
                Some(check) => {
                    if check.check.exit_code == Some(0) {
                        "ok".to_string()
                    } else {
                        "fail".to_string()
                    }
                }
                None => "—".to_string(),
            };
            let result = match &branch.result {
                Some(result) if result.signal.is_some_and(|signal| signal != 0) => {
                    format!("signal {}", result.signal.unwrap_or_default())
                }
                Some(result) => match result.exit_code {
                    Some(code) => code.to_string(),
                    None => "null".to_string(),
                },
                None => "undefined".to_string(),
            };
            lines.push(format!(
                "| {} | {} | {} | {} | {} | {} | {} |",
                branch.branch.id,
                branch.branch.target.name,
                branch.branch.target.path_or_fd(),
                branch.branch.fault.text,
                branch.outcome,
                result,
                check
            ));
        }
        lines.push(String::new());
        lines.push("```sh".to_string());
        lines.push(
            findings[0]
                .finding
                .as_ref()
                .map(|finding| finding.repro.clone())
                .unwrap_or_default(),
        );
        lines.push("```".to_string());
        lines.push(String::new());
    }
    format!("{}\n", lines.join("\n"))
}

trait TargetPath {
    fn path_or_fd(&self) -> String;
}

impl TargetPath for BranchTarget {
    fn path_or_fd(&self) -> String {
        if !self.path.is_empty() {
            self.path.clone()
        } else {
            self.fd_path.clone().unwrap_or_default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"{
		"format": "armory/chaos/1",
		"created": "2026-12-06T17:29:26.000Z",
		"journal": {
			"dir": "/run",
			"command": "/work/bin/chaosdb write /work",
			"kernel": {"release": "7.3.4+", "source": "file", "path": "/k.wasm", "sha256": "aa"},
			"memory": 256,
			"cpus": 1,
			"events": 476
		},
		"baseline": {
			"checkpoint": 0,
			"exitCode": 0,
			"check": {"command": "/work/bin/chaosdb check /work", "exitCode": 0, "signal": null, "stdout": "ok", "stderr": ""}
		},
		"plan": {"calls": 237, "eligible": 9, "branches": 1, "faults": {"errno": 1}, "skipped": []},
		"summary": {"branches": 1, "completed": 1, "findings": 1, "crash": 0, "corrupt": 1, "error": 0, "hang": 0, "missed": 0, "survived": 0, "uniqueStates": 1, "wallMs": 10, "parallel": 1},
		"branches": [{
			"id": "001",
			"kind": "errno",
			"status": "errno",
			"mode": "replay",
			"artifact": "snapshots/000.armory",
			"point": null,
			"target": {"traceIndex": 371, "nr": 56, "name": "openat", "comm": "chaosdb", "path": "/work/a.tmp", "fdPath": null, "baselineRet": 3},
			"fault": {"kind": "errno", "text": "openat:/work/a.tmp=ENOENT", "when": "enter", "action": 1, "errno": "ENOENT", "shrink": 0, "flags": []},
			"rule": {"nr": 56, "comm": "chaosdb", "path": "/work/a.tmp", "match": 0, "skip": 0, "count": 1, "when": 0, "action": 1, "value": 2, "argIndex": -1, "argValue": 0, "shrink": 0, "flags": 0, "status": "errno"},
			"checkpoint": {"index": 0, "events": 4, "point": false},
			"skip": 0,
			"replayEvents": 367,
			"expectedRet": -2,
			"outcome": "corrupt",
			"crashed": false,
			"powered": false,
			"crashParked": false,
			"result": {"exitCode": 1, "signal": null, "stdout": "", "stderr": "chaosdb: open /work/a.tmp: No such file or directory\n", "ms": 85},
			"check": {"command": "/work/bin/chaosdb check /work", "exitCode": 1, "signal": null, "stdout": "CORRUPT a.db (missing)", "stderr": ""},
			"applied": true,
			"novelCalls": 2,
			"duplicateOf": null,
			"finding": {"artifact": "chaos/findings/001.armory", "sha256": "bb", "bytes": 19072, "changedChunks": 82, "repro": "armory fire 'chaos/findings/001.armory' -- 'true'"},
			"error": null
		}]
	}"#;

    #[test]
    fn reads_a_node_report_and_renders_markdown() {
        let report: ChaosReport = serde_json::from_str(REPORT).unwrap();
        assert_eq!(report.format, CHAOS_FORMAT);
        assert_eq!(report.branches.len(), 1);
        let branch = &report.branches[0];
        assert_eq!(branch.branch.target.name, "openat");
        assert_eq!(branch.branch.rule.skip, 0);
        assert_eq!(branch.outcome, "corrupt");
        assert!(branch.finding.is_some());
        let summary = Summary::from_branches(&report.branches, 10, 1);
        assert_eq!(summary.findings, 1);
        assert_eq!(summary.corrupt, 1);
        assert_eq!(summary.unique_states, 1);
        assert_eq!(summary.completed, 1);

        let markdown = report.render_markdown();
        assert!(markdown.starts_with("# armory chaos: /work/bin/chaosdb write /work\n"));
        assert!(markdown.contains("- plan: 1 branches from 9 eligible calls"));
        assert!(markdown
            .contains("- result: 1 finding (0 crash, 1 corrupt, 0 error), 0 survived, 0 missed"));
        assert!(markdown.contains(
            "| 001 | openat | /work/a.tmp | openat:/work/a.tmp=ENOENT | corrupt | 1 | fail |"
        ));
        assert!(markdown.contains("armory fire 'chaos/findings/001.armory' -- 'true'"));
        assert!(markdown.ends_with('\n'));
    }

    #[test]
    fn report_round_trips_through_a_directory() {
        let home = tempfile::tempdir().unwrap();
        let report: ChaosReport = serde_json::from_str(REPORT).unwrap();
        report.write(home.path()).unwrap();
        assert!(home.path().join(REPORT_FILE).is_file());
        assert!(home.path().join(REPORT_MD).is_file());
        let back = ChaosReport::read(home.path()).unwrap();
        assert_eq!(back.branches[0].branch.target.name, "openat");
        let text = fs::read_to_string(home.path().join(REPORT_FILE)).unwrap();
        assert!(text.contains("\"uniqueStates\": 1"));

        // A report of another format is refused.
        let mut value: Value = serde_json::from_str(REPORT).unwrap();
        value["format"] = Value::String("armory/chaos/2".to_string());
        fs::write(
            home.path().join(REPORT_FILE),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        assert!(ChaosReport::read(home.path()).is_err());
    }

    #[test]
    fn check_matches_ignores_the_signal() {
        let baseline = BaselineCheck::new(
            "true",
            CheckResult::normalize(Some(0), Some(9), "ok\n", "err\n"),
        );
        let same = CheckResult::normalize(Some(0), None, "ok", "err");
        assert!(check_matches(Some(&baseline), &same));
        let other = CheckResult::normalize(Some(1), None, "ok", "err");
        assert!(!check_matches(Some(&baseline), &other));
        assert!(check_matches(None, &other));
    }

    #[test]
    fn finding_header_reads_from_artifact_meta() {
        let report: ChaosReport = serde_json::from_str(REPORT).unwrap();
        let branch = &report.branches[0];
        let finding = FindingHeader {
            format: CHAOS_FORMAT.to_string(),
            finding: branch.branch.id.clone(),
            outcome: branch.outcome.clone(),
            fault: branch.branch.fault.clone(),
            target: branch.branch.target.clone(),
            checkpoint: branch.branch.checkpoint.clone(),
            skip: branch.branch.skip,
            command: report.journal.command.clone(),
            check: branch.check.clone(),
            baseline: report.baseline.check.clone(),
            repro: branch.finding.as_ref().unwrap().repro.clone(),
        };
        let mut meta = serde_json::Map::new();
        meta.insert("chaos".to_string(), finding.to_value().unwrap());
        let header = ArtifactHeader {
            format: "armory/2".to_string(),
            created: "now".to_string(),
            meta,
            snapshot: None,
            trace: None,
            packed_bytes: None,
            sha256: None,
        };
        let back = FindingHeader::from_artifact_header(&header)
            .unwrap()
            .unwrap();
        assert_eq!(back, finding);
        assert_eq!(back.finding, "001");
        assert_eq!(back.fault.text, "openat:/work/a.tmp=ENOENT");
    }
}
