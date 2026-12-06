//! Artifact acceptance through the public API: armory/2 inline and chunked
//! storage, base deltas with inherited chunks, gzip, SHA-256 verification, the
//! chunk-store paths, and the error paths for missing/corrupt chunks.

use std::fs;
use std::io::Write;
use std::path::Path;

use armory_core::{
    artifact_size, read_artifact, read_header, read_trace, sha256, snapshot_chunks, snapshot_facts,
    write_artifact, Artifact, ArtifactWrite, ChunkStore, Error, Snapshot, Storage, TraceEvent,
    CHUNK, MAGIC, SNAPSHOT_CHUNK,
};

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len)
        .map(|index| {
            (((index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 24) as u8) ^ (seed as u8)
        })
        .collect()
}

fn store_at(home: &Path) -> ChunkStore {
    ChunkStore::new(home.join("store"))
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn inline_storage_is_gzip_and_checksummed() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("x.armory");
    let payload = pattern(1000, 1);
    let events = vec![TraceEvent {
        kind: "enter".to_string(),
        nr: 56,
        name: "/etc/passwd".to_string(),
        comm: "cat".to_string(),
        ..TraceEvent::default()
    }];
    let header = write_artifact(
        &file,
        &mut store_at(home.path()),
        ArtifactWrite::new(&payload)
            .inline()
            .with_trace(&events)
            .meta(
                "kernel",
                serde_json::json!({"release": "test", "source": "file"}),
            ),
    )
    .unwrap();
    let snapshot = header.snapshot.as_ref().unwrap();
    assert_eq!(snapshot.storage, Storage::Inline);
    assert!(snapshot.packed_bytes > 0);
    assert_eq!(header.trace.as_ref().unwrap().records, 1);

    // The payload after the header line is gzip (starts 1f 8b) and shorter.
    let bytes = fs::read(&file).unwrap();
    assert!(bytes.starts_with(MAGIC));
    let newline = MAGIC.len()
        + bytes[MAGIC.len()..]
            .iter()
            .position(|&byte| byte == b'\n')
            .unwrap();
    assert_eq!(&bytes[newline + 1..newline + 3], &[0x1f, 0x8b]);
    assert_eq!(header.snapshot.as_ref().unwrap().sha256, sha256(&payload));

    let read = read_artifact(&file, &store_at(home.path())).unwrap();
    assert_eq!(read.snapshot, payload);
    assert_eq!(read.trace.as_ref().unwrap(), &events);
    assert_eq!(read.header.kernel().unwrap().unwrap().release, "test");
    assert_eq!(read_trace(&file).unwrap().unwrap(), events);
    assert_eq!(artifact_size(&file).unwrap(), bytes.len() as u64);

    // The header alone is readable and the payload corruption is caught.
    assert_eq!(read_header(&file).unwrap().format, "armory/2");
    let mut corrupt = bytes.clone();
    corrupt[newline + 3] ^= 0xff;
    fs::write(&file, corrupt).unwrap();
    assert!(matches!(
        read_artifact(&file, &store_at(home.path())),
        Err(Error::CorruptSnapshotPayload { .. }) | Err(Error::SnapshotChecksum { .. })
    ));
    // An inline base is refused.
    assert!(matches!(
        write_artifact(
            home.path().join("y.armory"),
            &mut store_at(home.path()),
            ArtifactWrite::new(b"x")
                .inline()
                .with_base(Path::new("base.armory"))
        ),
        Err(Error::BaseNeedsChunks)
    ));
}

#[test]
fn chunk_store_paths_and_delta_inheritance() {
    let home = tempfile::tempdir().unwrap();
    let store_dir = home.path().join("store");
    let base_bytes = pattern(3 * CHUNK, 7);
    let base_file = home.path().join("base.armory");
    let mut store = ChunkStore::new(&store_dir);
    let header = write_artifact(&base_file, &mut store, ArtifactWrite::new(&base_bytes)).unwrap();
    let chunks = header.snapshot.as_ref().unwrap().chunks.clone().unwrap();
    assert_eq!(chunks.len(), 3);
    for chunk in chunks.iter().flatten() {
        let expected = store_dir.join("chunks").join(&chunk.sha256);
        assert!(expected.is_file(), "chunk path {}", expected.display());
        assert_eq!(
            expected.file_name().unwrap().to_string_lossy(),
            chunk.sha256
        );
    }
    assert_eq!(store.stats().written, 3);
    assert_eq!(store.stats().new_bytes, base_bytes.len() as u64);
    // The stored bytes are gzip, not raw.
    let packed = store.packed(&chunks[0].as_ref().unwrap().sha256).unwrap();
    assert_eq!(&packed[..2], &[0x1f, 0x8b]);
    assert_eq!(
        store.get(&chunks[0].as_ref().unwrap().sha256).unwrap(),
        &base_bytes[..CHUNK]
    );

    let mut changed = base_bytes.clone();
    changed[CHUNK + 7] ^= 0xff;
    let delta_file = home.path().join("delta.armory");
    let mut store = ChunkStore::new(&store_dir);
    let delta = write_artifact(
        &delta_file,
        &mut store,
        ArtifactWrite::new(&changed).with_base(Path::new("base.armory")),
    )
    .unwrap();
    let snapshot = delta.snapshot.as_ref().unwrap();
    assert_eq!(snapshot.inherited, Some(2));
    assert_eq!(
        snapshot
            .chunks
            .as_ref()
            .unwrap()
            .iter()
            .filter(|slot| slot.is_some())
            .count(),
        1
    );
    assert_eq!(snapshot.base.as_ref().unwrap().path, "base.armory");
    assert_eq!(snapshot.base.as_ref().unwrap().chunks, 3);
    assert!(fs::metadata(&delta_file).unwrap().len() < 4096);
    assert_eq!(
        read_artifact(&delta_file, &store_at(home.path()))
            .unwrap()
            .snapshot,
        changed
    );
    let resolved = snapshot_chunks(&delta_file).unwrap().unwrap();
    assert_eq!(resolved.len(), 3);
    assert_eq!(
        resolved[0].as_ref().unwrap().sha256,
        chunks[0].as_ref().unwrap().sha256
    );

    // A delta against a changed base is refused.
    let original = fs::read(&base_file).unwrap();
    let mut other = original.clone();
    other.push(b'\n');
    fs::write(&base_file, &other).unwrap();
    assert!(matches!(
        read_artifact(&delta_file, &store_at(home.path())),
        Err(Error::BaseChanged { .. })
    ));
    fs::write(&base_file, &original).unwrap();

    // A missing chunk is a chunk IO error. Slot 0 of the delta is inherited
    // from the base, so its bytes still come from the store.
    let missing = store_dir
        .join("chunks")
        .join(&chunks[0].as_ref().unwrap().sha256);
    fs::remove_file(&missing).unwrap();
    assert!(matches!(
        read_artifact(&delta_file, &store_at(home.path())),
        Err(Error::ChunkIo { .. })
    ));

    // The other base chunk, overwritten with valid gzip of the wrong bytes,
    // fails the snapshot checksum.
    let mut store = ChunkStore::new(&store_dir);
    let other_bytes = pattern(2 * CHUNK, 9);
    let other_file = home.path().join("other.armory");
    let other_header =
        write_artifact(&other_file, &mut store, ArtifactWrite::new(&other_bytes)).unwrap();
    let first = other_header.snapshot.unwrap().chunks.unwrap()[0]
        .clone()
        .unwrap();
    fs::write(
        store.chunk_path(&first.sha256).unwrap(),
        gzip(&pattern(CHUNK, 99)),
    )
    .unwrap();
    assert!(matches!(
        read_artifact(&other_file, &store_at(home.path())),
        Err(Error::SnapshotChecksum { .. })
    ));

    // A non-gzip chunk file.
    let mut store = ChunkStore::new(&store_dir);
    let bad_bytes = pattern(CHUNK, 4);
    let bad_file = home.path().join("bad.armory");
    write_artifact(&bad_file, &mut store, ArtifactWrite::new(&bad_bytes)).unwrap();
    let bad_hash = store.put_all(&bad_bytes).unwrap()[0].sha256.clone();
    fs::write(store.chunk_path(&bad_hash).unwrap(), b"not gzip").unwrap();
    assert!(matches!(
        read_artifact(&bad_file, &store_at(home.path())),
        Err(Error::CorruptChunk { .. })
    ));
}

#[test]
fn snapshot_facts_come_from_the_first_chunk() {
    let home = tempfile::tempdir().unwrap();
    let file = home.path().join("base.armory");
    let mut snapshot = Snapshot::new("Linux version facts", vec![0u8; SNAPSHOT_CHUNK]);
    snapshot.memory[0] = 1;
    snapshot.cpus = 4;
    snapshot.memory64 = false;
    let encoded = snapshot.encode().unwrap();
    write_artifact(
        &file,
        &mut store_at(home.path()),
        ArtifactWrite::new(&encoded),
    )
    .unwrap();
    let facts = snapshot_facts(&file, &store_at(home.path())).unwrap();
    assert_eq!(facts.memory_bytes, SNAPSHOT_CHUNK as u64);
    assert_eq!(facts.cpus, 4);
    assert_eq!(facts.fingerprint.as_deref(), Some("Linux version facts"));
    assert_eq!(facts.memory64, Some(false));

    // The trace is readable without reassembling the snapshot.
    let traced = home.path().join("traced.armory");
    let events = vec![TraceEvent {
        kind: "exit".to_string(),
        nr: 82,
        ret: 0,
        comm: "sync".to_string(),
        ..TraceEvent::default()
    }];
    write_artifact(
        &traced,
        &mut store_at(home.path()),
        ArtifactWrite::new(&encoded).with_trace(&events),
    )
    .unwrap();
    let read: Artifact = read_artifact(&traced, &store_at(home.path())).unwrap();
    assert_eq!(read.trace.unwrap(), events);
    assert_eq!(read_trace(&traced).unwrap().unwrap().len(), 1);
}
