//! Planner acceptance: the Rust plan must equal the JS `planChaos` plan for
//! the same synthetic journal and trace.
//!
//! Runs the actual `src/chaos.mjs` through Node; skipped gracefully when Node,
//! `src/chaos.mjs` or `node_modules/unkernel` is not available.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

use armory_core::{
    plan_chaos, Checkpoint, Journal, JournalTrace, KernelMeta, PlanOptions, Point, Ring, TraceEvent,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
}

fn node_available(repo: &Path) -> bool {
    if !repo.join("node_modules/unkernel/package.json").is_file()
        || !repo.join("src/chaos.mjs").is_file()
    {
        eprintln!("skipped: node_modules/unkernel or src/chaos.mjs is not available");
        return false;
    }
    match Command::new("node").arg("--version").output() {
        Ok(output) if output.status.success() => true,
        _ => {
            eprintln!("skipped: node is not available");
            false
        }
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
        self.events.push(TraceEvent {
            cpu: 0,
            kind: "enter".to_string(),
            flags: 0,
            faulted: false,
            pid: 10,
            tgid: 10,
            comm: comm.to_string(),
            nr,
            args: args.to_vec(),
            name: name.to_string(),
            ts: self.ts,
            ..TraceEvent::default()
        });
        self.ts += 1;
    }

    fn exit(&mut self, nr: i64, comm: &str, ret: i64) {
        self.events.push(TraceEvent {
            cpu: 0,
            kind: "exit".to_string(),
            flags: 1,
            faulted: false,
            pid: 10,
            tgid: 10,
            comm: comm.to_string(),
            nr,
            ret,
            args: vec![0; 6],
            ts: self.ts,
            ..TraceEvent::default()
        });
        self.ts += 1;
    }
}

/// The world of `test/chaos-plan.test.mjs`, plus a second write and an fsync.
fn world() -> (Vec<TraceEvent>, Journal) {
    let mut world = World::new();
    world.enter(56, "chaosdb", &[-100, 0, 0, 0, 0, 0], "/work/a.tmp");
    world.exit(56, "chaosdb", 3);
    world.enter(63, "chaosdb", &[3, 0, 16, 0, 0, 0], "");
    world.exit(63, "chaosdb", 16);
    world.enter(64, "chaosdb", &[3, 0, 4096, 0, 0, 0], "");
    world.exit(64, "chaosdb", 4096);
    world.enter(64, "chaosdb", &[3, 0, 4096, 0, 0, 0], "");
    world.exit(64, "chaosdb", 4096);
    world.enter(82, "chaosdb", &[3, 0, 0, 0, 0, 0], "");
    world.exit(82, "chaosdb", 0);
    world.enter(38, "chaosdb", &[-100, 0, -100, 0, 0, 0], "/work/a.tmp");
    world.exit(38, "chaosdb", 0);
    // The shell's write to stdout, which the comm filter must ignore.
    world.events.push(TraceEvent {
        cpu: 0,
        kind: "enter".to_string(),
        pid: 20,
        tgid: 20,
        comm: "busybox".to_string(),
        nr: 64,
        args: vec![1, 0, 10, 0, 0, 0],
        ts: world.ts,
        ..TraceEvent::default()
    });
    world.ts += 1;
    world.events.push(TraceEvent {
        cpu: 0,
        kind: "exit".to_string(),
        flags: 1,
        pid: 20,
        tgid: 20,
        comm: "busybox".to_string(),
        nr: 64,
        ret: 10,
        args: vec![0; 6],
        ts: world.ts,
        ..TraceEvent::default()
    });
    let checkpoint = Checkpoint {
        index: 0,
        events: 0,
        guest_ms: 327,
        artifact: "snapshots/000.armory".to_string(),
        bytes: 1,
        chunks: 2,
        sha256: "cc".to_string(),
        artifact_bytes: 3,
        ..Checkpoint::default()
    };
    let journal = Journal {
        format: "armory/journal/1".to_string(),
        created: "2026-12-06T17:29:25.118Z".to_string(),
        command: "/work/bin/chaosdb write /work".to_string(),
        setup: Some("mkdir -p /work".to_string()),
        puts: Vec::new(),
        kernel: KernelMeta {
            release: "7.3.4+".to_string(),
            source: "file".to_string(),
            path: Some("/kernels/kwtrace.wasm".to_string()),
            sha256: Some("aa".to_string()),
        },
        distro: "none".to_string(),
        cpus: 1,
        memory: 256,
        every: 100_000,
        ring: Ring {
            size: 8192,
            rings: 1,
        },
        events: world.events.len() as u64,
        dropped: 0,
        checkpoints: vec![checkpoint],
        points: Vec::new(),
        fault_addr: None,
        point_every: None,
        wrap: None,
        trace: Some(JournalTrace {
            records: world.events.len() as u64,
            file: "trace.jsonl".to_string(),
            bytes: 1,
            sha256: "dd".to_string(),
        }),
        result: None,
        error: None,
        failures: Vec::new(),
        warnings: Vec::new(),
    };
    (world.events, journal)
}

fn options_json(options: &PlanOptions) -> Value {
    json!({
        "at": options.at,
        "max": options.max,
        "faults": options.faults,
        "paths": options.paths,
        "comm": options.comm,
        "allIo": options.all_io,
        "strategy": options.strategy,
        "maxReplay": options.max_replay,
    })
}

fn project_plan(plan: &armory_core::Plan) -> Value {
    let calls: Vec<Value> = plan
        .calls
        .iter()
        .map(|call| {
            json!({
                "traceIndex": call.trace_index,
                "name": call.name,
                "comm": call.comm,
                "path": call.path,
                "fdPath": call.fd_path,
                "ret": call.ret,
            })
        })
        .collect();
    let eligible: Vec<Value> = plan
        .eligible
        .iter()
        .map(|call| {
            json!({
                "traceIndex": call.trace_index,
                "name": call.name,
                "comm": call.comm,
                "path": call.path,
                "fdPath": call.fd_path,
                "ret": call.ret,
            })
        })
        .collect();
    json!({
        "comm": plan.comm,
        "faults": plan.faults,
        "warnings": plan.warnings,
        "checkpoint": serde_json::to_value(&plan.checkpoint).unwrap(),
        "skipped": serde_json::to_value(&plan.skipped).unwrap(),
        "branches": serde_json::to_value(&plan.branches).unwrap(),
        "calls": calls,
        "eligible": eligible,
    })
}

/// The same comparison against a journal a real `armory record` wrote, when
/// `ARMORY_REAL_JOURNAL` names one.
#[test]
fn a_real_journal_plan_equals_the_js_plan() {
    let Ok(dir) = std::env::var("ARMORY_REAL_JOURNAL") else {
        eprintln!("skipped: set ARMORY_REAL_JOURNAL to a recorded run directory");
        return;
    };
    let repo = repo_root();
    if !node_available(&repo) {
        return;
    }
    let journal = Journal::read(&dir).expect("the real journal reads");
    let events = journal
        .read_trace(&dir)
        .unwrap()
        .expect("the real trace reads");
    let options = PlanOptions {
        faults: Some(vec![
            "errno".to_string(),
            "short".to_string(),
            "crash".to_string(),
        ]),
        ..PlanOptions::new().with_paths(&["/work/**"]).max(8)
    };
    let jobs = json!([
        {"name": "real", "journal": serde_json::to_value(&journal).unwrap(), "events": serde_json::to_value(&events).unwrap(), "options": options_json(&options)},
    ]);
    let home = tempfile::tempdir().unwrap();
    let input_path = home.path().join("jobs.json");
    let output_path = home.path().join("plans.json");
    fs::write(&input_path, serde_json::to_vec(&jobs).unwrap()).unwrap();
    let chaos_url = format!(
        "file://{}",
        repo.join("src/chaos.mjs")
            .to_string_lossy()
            .replace(' ', "%20")
    );
    let script = format!(
        r#"
import fs from 'node:fs';
import {{ planChaos }} from '{chaos_url}';
const jobs = JSON.parse(fs.readFileSync(process.env.ARMORY_PLAN_IN, 'utf8'));
const out = {{}};
for (const job of jobs) {{
  try {{
    const plan = planChaos({{ journal: job.journal, events: job.events, ...job.options }});
    out[job.name] = plan;
  }} catch (error) {{
    out[job.name] = {{ error: String(error && error.message ? error.message : error) }};
  }}
}}
fs.writeFileSync(process.env.ARMORY_PLAN_OUT, JSON.stringify(out));
"#
    );
    let output = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&script)
        .env("ARMORY_PLAN_IN", &input_path)
        .env("ARMORY_PLAN_OUT", &output_path)
        .current_dir(&repo)
        .output()
        .expect("node runs");
    assert!(
        output.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let plans: Value = serde_json::from_slice(&fs::read(&output_path).unwrap()).unwrap();
    let js = &plans["real"];
    assert!(js.get("error").is_none(), "{}", js);
    let plan = plan_chaos(&journal, &events, &options).unwrap();
    let ours = project_plan(&plan);
    // The real journal's points are present in its own JSON; compare the
    // fields the plan derives from it.
    assert_eq!(
        serde_json::to_value(&plan.branches).unwrap(),
        js["branches"],
        "branches differ\nours: {}\njs: {}",
        serde_json::to_string(&plan.branches).unwrap(),
        serde_json::to_string(&js["branches"]).unwrap()
    );
    assert_eq!(ours["skipped"], js["skipped"]);
    assert_eq!(ours["comm"], js["comm"]);
    assert_eq!(ours["faults"], js["faults"]);
    assert_eq!(ours["checkpoint"], js["checkpoint"]);
    assert!(!plan.branches.is_empty());
}

#[test]
fn the_rust_plan_equals_the_js_plan() {
    let repo = repo_root();
    if !node_available(&repo) {
        return;
    }
    let (events, journal) = world();

    // A world with mid-run points, so powerloss has a sync point to roll to.
    let mut points_journal = journal.clone();
    points_journal.points = vec![
        Point {
            index: 0,
            events: 0,
            guest_ms: 0,
            sync: false,
            artifact: "points/000.armory".to_string(),
            ..Point::default()
        },
        Point {
            index: 1,
            events: 2,
            guest_ms: 10,
            sync: true,
            artifact: "points/001.armory".to_string(),
            ..Point::default()
        },
    ];

    let basic = PlanOptions {
        faults: Some(vec![
            "errno".to_string(),
            "short".to_string(),
            "crash".to_string(),
        ]),
        ..PlanOptions::new().with_paths(&["/work/**"]).max(100)
    };
    let points = PlanOptions {
        faults: Some(vec!["powerloss".to_string(), "crash".to_string()]),
        ..PlanOptions::new().with_paths(&["/work/**"]).max(100)
    };
    let random = PlanOptions {
        strategy: "random:7".to_string(),
        max: 3,
        faults: Some(vec!["errno".to_string(), "short".to_string()]),
        ..PlanOptions::new().with_paths(&["/work/**"])
    };
    let first = PlanOptions {
        strategy: "first".to_string(),
        max: 2,
        faults: Some(vec!["eintr".to_string(), "errno".to_string()]),
        ..PlanOptions::new().with_paths(&["/work/**"])
    };

    let jobs = json!([
        {"name": "basic", "journal": serde_json::to_value(&journal).unwrap(), "events": serde_json::to_value(&events).unwrap(), "options": options_json(&basic)},
        {"name": "points", "journal": serde_json::to_value(&points_journal).unwrap(), "events": serde_json::to_value(&events).unwrap(), "options": options_json(&points)},
        {"name": "random", "journal": serde_json::to_value(&journal).unwrap(), "events": serde_json::to_value(&events).unwrap(), "options": options_json(&random)},
        {"name": "first", "journal": serde_json::to_value(&journal).unwrap(), "events": serde_json::to_value(&events).unwrap(), "options": options_json(&first)},
    ]);

    let home = tempfile::tempdir().unwrap();
    let input_path = home.path().join("jobs.json");
    let output_path = home.path().join("plans.json");
    fs::write(&input_path, serde_json::to_vec(&jobs).unwrap()).unwrap();
    let chaos_url = format!(
        "file://{}",
        repo.join("src/chaos.mjs")
            .to_string_lossy()
            .replace(' ', "%20")
    );
    let script = format!(
        r#"
import fs from 'node:fs';
import {{ planChaos }} from '{chaos_url}';
const jobs = JSON.parse(fs.readFileSync(process.env.ARMORY_PLAN_IN, 'utf8'));
const out = {{}};
for (const job of jobs) {{
  try {{
    const plan = planChaos({{ journal: job.journal, events: job.events, ...job.options }});
    const project = (call) => ({{
      traceIndex: call.traceIndex,
      name: call.name,
      comm: call.comm,
      path: call.path,
      fdPath: call.fdPath,
      ret: call.ret,
    }});
    out[job.name] = {{
      comm: plan.comm,
      faults: plan.faults,
      warnings: plan.warnings,
      checkpoint: plan.checkpoint,
      skipped: plan.skipped,
      branches: plan.branches,
      calls: plan.calls.map(project),
      eligible: plan.eligible.map(project),
    }};
  }} catch (error) {{
    out[job.name] = {{ error: String(error && error.message ? error.message : error) }};
  }}
}}
fs.writeFileSync(process.env.ARMORY_PLAN_OUT, JSON.stringify(out));
"#
    );
    let output = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&script)
        .env("ARMORY_PLAN_IN", &input_path)
        .env("ARMORY_PLAN_OUT", &output_path)
        .current_dir(&repo)
        .output()
        .expect("node runs");
    assert!(
        output.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let plans: Value = serde_json::from_slice(&fs::read(&output_path).unwrap()).unwrap();

    let compare = |name: &str, journal: &Journal, options: &PlanOptions| {
        let js = &plans[name];
        assert!(
            js.get("error").is_none(),
            "the JS planner failed for {name}: {}",
            js.get("error").map(Value::to_string).unwrap_or_default()
        );
        let plan = plan_chaos(journal, &events, options).unwrap();
        let ours = project_plan(&plan);
        for field in [
            "comm",
            "faults",
            "warnings",
            "checkpoint",
            "skipped",
            "branches",
            "calls",
            "eligible",
        ] {
            // arrays compare in order; objects ignore key order
            assert_eq!(
                ours[field],
                js[field],
                "planner field {field} differs for {name}\nours: {}\njs:   {}",
                serde_json::to_string(&ours[field]).unwrap(),
                serde_json::to_string(&js[field]).unwrap()
            );
        }
        assert!(!plan.branches.is_empty(), "no branches for {name}");
    };

    compare("basic", &journal, &basic);
    compare("points", &points_journal, &points);
    compare("random", &journal, &random);
    compare("first", &journal, &first);
}
