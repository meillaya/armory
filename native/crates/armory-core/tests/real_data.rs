//! Optional acceptance checks against data the Node tool produced on this
//! machine. Every test skips unless its environment variables name real files.
//!
//! ```text
//! ARMORY_REAL_ARTIFACT=/tmp/armory-chaos-*/run/snapshots/000.armory
//! ARMORY_REAL_STORE=/tmp/armory-chaos-*/store
//! ARMORY_REAL_JOURNAL=/tmp/armory-chaos-*/run
//! ```
//!
//! These are not committed fixtures; they prove interoperability with a real
//! journal, chunk store and artifact from a prior `armory` run.

use std::path::Path;

use armory_core::{
    plan_chaos, read_artifact, read_header, read_trace, sha256, snapshot_chunks, snapshot_facts,
    ChunkStore, Journal, PlanOptions, Snapshot,
};

#[test]
fn a_real_node_artifact_reads() {
    let (Ok(artifact), Ok(store)) = (
        std::env::var("ARMORY_REAL_ARTIFACT"),
        std::env::var("ARMORY_REAL_STORE"),
    ) else {
        eprintln!("skipped: set ARMORY_REAL_ARTIFACT and ARMORY_REAL_STORE");
        return;
    };
    let store = ChunkStore::new(&store);
    let header = read_header(&artifact).unwrap();
    assert_eq!(header.format, "armory/2");
    assert!(header.kernel().unwrap().is_some());
    let read = read_artifact(&artifact, &store).unwrap();
    let snapshot_header = header.snapshot.as_ref().unwrap();
    assert_eq!(read.snapshot.len() as u64, snapshot_header.bytes);
    assert_eq!(sha256(&read.snapshot), snapshot_header.sha256);
    let chunks = snapshot_chunks(&artifact).unwrap().unwrap();
    assert!(!chunks.is_empty());
    let facts = snapshot_facts(&artifact, &store).unwrap();
    let decoded = Snapshot::decode(&read.snapshot).unwrap();
    assert_eq!(facts.memory_bytes, decoded.memory.len() as u64);
    assert_eq!(facts.cpus, decoded.cpus);
    eprintln!(
        "artifact {}: {} chunks, {} bytes snapshot, {} MiB memory, cpus {}, trace {:?}",
        Path::new(&artifact).display(),
        chunks.len(),
        read.snapshot.len(),
        facts.memory_bytes / (1024 * 1024),
        facts.cpus,
        read_trace(&artifact).map(|trace| trace.map(|events| events.len()))
    );
}

#[test]
fn a_real_node_journal_reads_and_plans() {
    let Ok(dir) = std::env::var("ARMORY_REAL_JOURNAL") else {
        eprintln!("skipped: set ARMORY_REAL_JOURNAL");
        return;
    };
    let journal = Journal::read(&dir).unwrap();
    assert_eq!(journal.format, "armory/journal/1");
    let events = journal.read_trace(&dir).unwrap().unwrap_or_default();
    assert_eq!(events.len() as u64, journal.trace.as_ref().unwrap().records);
    let reports = journal
        .checkpoints
        .iter()
        .map(|checkpoint| checkpoint.artifact.clone())
        .collect::<Vec<_>>();
    assert!(!reports.is_empty());
    let plan = plan_chaos(
        &journal,
        &events,
        &PlanOptions::new()
            .with_paths(&["/work/**"])
            .max(8)
            .with_faults(&["errno", "short", "crash"]),
    )
    .unwrap();
    assert!(!plan.branches.is_empty());
    eprintln!(
        "journal {}: {} events, {} checkpoints, {} eligible calls, {} branches: {:?}",
        Path::new(&dir).display(),
        events.len(),
        journal.checkpoints.len(),
        plan.eligible.len(),
        plan.branches.len(),
        plan.branches
            .iter()
            .map(|branch| format!(
                "{} {} {} skip={} mode={} expected={}",
                branch.id,
                branch.kind,
                branch.target.name,
                branch.skip,
                branch.mode,
                branch.expected_ret
            ))
            .collect::<Vec<_>>()
    );
}
