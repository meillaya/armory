//! The live cross-check against unkernel's JS codec: a Rust snapshot must be
//! what `decodeSnapshot`/`encodeSnapshot` read and emit, and a Node snapshot
//! must decode and re-encode here byte-for-byte.
//!
//! Skipped gracefully when Node or `node_modules/unkernel` is not available.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use armory_core::{Snapshot, SNAPSHOT_CHUNK};

mod base64_lite {
    // A tiny base64 codec so the test needs no extra dependency.
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(bytes: &[u8]) -> String {
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(ALPHABET[(n >> 18) as usize & 63] as char);
            out.push(ALPHABET[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                ALPHABET[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                ALPHABET[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    pub fn decode(text: &str) -> Vec<u8> {
        let mut values = Vec::new();
        for byte in text.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => continue,
                _ => continue,
            };
            values.push(value);
        }
        let mut out = Vec::new();
        for chunk in values.chunks(4) {
            if chunk.len() < 2 {
                break;
            }
            let mut n = 0u32;
            for (index, value) in chunk.iter().enumerate() {
                n |= u32::from(*value) << (18 - index * 6);
            }
            out.push((n >> 16) as u8);
            if chunk.len() > 2 {
                out.push((n >> 8) as u8);
            }
            if chunk.len() > 3 {
                out.push(n as u8);
            }
        }
        out
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
}

fn node_available(repo: &Path) -> bool {
    if !repo.join("node_modules/unkernel/package.json").is_file() {
        eprintln!("skipped: node_modules/unkernel is not installed");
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

#[test]
fn node_and_rust_agree_on_the_snapshot_bytes() {
    let repo = repo_root();
    if !node_available(&repo) {
        return;
    }
    let unkernel = repo.join("node_modules/unkernel/dist/node.mjs");
    let unkernel_url = format!("file://{}", unkernel.to_string_lossy().replace(' ', "%20"));

    let mut memory = vec![0u8; 2 * SNAPSHOT_CHUNK];
    for (index, byte) in memory[..SNAPSHOT_CHUNK].iter_mut().enumerate() {
        *byte = (index * 13 + 5) as u8;
    }
    memory[2 * SNAPSHOT_CHUNK - 3] = 0xcc;
    let mut snapshot = Snapshot::new("Linux node-cross-check", memory.clone());
    snapshot.cpus = 2;
    snapshot.free_bytes = 12_345;
    snapshot.monotonic_ms = 987.654321;
    snapshot.console_size = (30 << 16) | 100;
    snapshot.input = b"echo hi\n".to_vec();
    snapshot
        .set_devices_json(r#"{"vsock":{"guestCid":4,"rxMax":32448}}"#)
        .unwrap();
    snapshot
        .set_ttys_json(Some(r#"[{"id":"tty9","cols":80,"rows":24}]"#))
        .unwrap();
    let rust_bytes = snapshot.encode().unwrap();

    let home = tempfile::tempdir().unwrap();
    let input_path = home.path().join("in.json");
    let output_path = home.path().join("out.json");
    let input = serde_json::json!({
        "rust": base64_lite::encode(&rust_bytes),
        "memory": base64_lite::encode(&memory),
        "input": base64_lite::encode(b"echo hi\n"),
    });
    fs::write(&input_path, serde_json::to_vec(&input).unwrap()).unwrap();

    let script = format!(
        r#"
import fs from 'node:fs';
import {{ encodeSnapshot, decodeSnapshot }} from '{unkernel_url}';
const input = JSON.parse(fs.readFileSync(process.env.ARMORY_NODE_IN, 'utf8'));
const bytes = (text) => new Uint8Array(Buffer.from(text, 'base64'));
const rust = bytes(input.rust);
const decoded = decodeSnapshot(rust);
const again = encodeSnapshot(decoded);
const fresh = encodeSnapshot({{
  version: 1,
  fingerprint: 'Linux node-cross-check',
  cpus: 2,
  memory64: false,
  memory: bytes(input.memory),
  freeBytes: 12345,
  monotonicMs: 987.654321,
  consoleSize: (30 << 16) | 100,
  input: bytes(input.input),
  disks: [],
  devices: {{ vsock: {{ guestCid: 4, rxMax: 32448 }} }},
  ttys: [{{ id: 'tty9', cols: 80, rows: 24 }}],
}});
const freshAgain = encodeSnapshot(decodeSnapshot(fresh));
fs.writeFileSync(process.env.ARMORY_NODE_OUT, JSON.stringify({{
  again: Buffer.from(again).toString('base64'),
  fresh: Buffer.from(fresh).toString('base64'),
  freshAgain: Buffer.from(freshAgain).toString('base64'),
  decoded: {{
    fingerprint: decoded.fingerprint,
    cpus: decoded.cpus,
    memoryBytes: decoded.memory.length,
    monotonicMs: decoded.monotonicMs,
    consoleSize: decoded.consoleSize,
    devices: decoded.devices,
    ttys: decoded.ttys,
  }},
}}));
"#
    );
    let output = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&script)
        .env("ARMORY_NODE_IN", &input_path)
        .env("ARMORY_NODE_OUT", &output_path)
        .current_dir(&repo)
        .output()
        .expect("node runs");
    assert!(
        output.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(&output_path).unwrap()).unwrap();

    // 1. Node decodes the Rust snapshot and re-encodes the same bytes.
    let again = base64_lite::decode(result["again"].as_str().unwrap());
    assert_eq!(
        again, rust_bytes,
        "the JS codec did not reproduce the Rust snapshot"
    );
    // 2. Node's summary of what it decoded matches what Rust wrote.
    assert_eq!(result["decoded"]["fingerprint"], "Linux node-cross-check");
    assert_eq!(result["decoded"]["cpus"], 2);
    assert_eq!(result["decoded"]["memoryBytes"], 2 * SNAPSHOT_CHUNK);
    assert_eq!(result["decoded"]["consoleSize"], (30 << 16) | 100);
    assert_eq!(result["decoded"]["devices"]["vsock"]["guestCid"], 4);
    assert_eq!(result["decoded"]["ttys"][0]["id"], "tty9");
    // 3. A Node-encoded snapshot decodes here and re-encodes byte-for-byte.
    let fresh = base64_lite::decode(result["fresh"].as_str().unwrap());
    let decoded = Snapshot::decode(&fresh).expect("the Node snapshot decodes in Rust");
    assert_eq!(decoded.memory, memory);
    assert_eq!(decoded.input, b"echo hi\n");
    assert_eq!(decoded.cpus, 2);
    assert_eq!(decoded.free_bytes, 12_345);
    assert_eq!(decoded.console_size, (30 << 16) | 100);
    assert_eq!(decoded.encode().unwrap(), fresh);
    assert_eq!(
        base64_lite::decode(result["freshAgain"].as_str().unwrap()),
        fresh
    );
}
