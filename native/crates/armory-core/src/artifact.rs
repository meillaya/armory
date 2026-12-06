//! The armory artifact (`src/artifact.mjs`): a frozen Linux machine, and
//! optionally the syscalls it made, in one file.
//!
//! ```text
//! ARMORY2\n
//! {"format":"armory/2", ...header}\n
//! <snapshot payload: gzip bytes when storage is "inline", nothing when "chunks">
//! <trace payload: gzip of newline-delimited JSON events, when the header has a trace>
//! ```
//!
//! A chunked snapshot keeps its bytes in the content-addressed store
//! ([`crate::chunk::ChunkStore`]), or in the artifact named as its base: a
//! delta artifact lists only the chunk slots that differ from the base, by
//! position, so two machines that booted the same base share everything they
//! did not change. `armory/1` (magic `ARMORY1`, one gzip snapshot after the
//! header) is still read.

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::chunk::{gunzip, gzip, sha256, ChunkRef, ChunkStore};
use crate::error::{Error, Result};
use crate::journal::{KernelMeta, TraceEvent};
use crate::snapshot::SNAPSHOT_MAGIC;
use crate::util::iso8601_now;

/// The artifact format this crate writes.
pub const FORMAT: &str = "armory/2";

/// The legacy artifact format this crate can read.
pub const LEGACY_FORMAT: &str = "armory/1";

/// The armory/2 magic.
pub const MAGIC: &[u8] = b"ARMORY2\n";

/// The armory/1 magic.
pub const MAGIC1: &[u8] = b"ARMORY1\n";

/// How deep a base chain may be before it is treated as a cycle.
pub const MAX_BASE_DEPTH: usize = 64;

/// Where a snapshot's bytes live.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Storage {
    /// Inside the artifact, gzipped.
    #[serde(rename = "inline")]
    Inline,
    /// In the content-addressed store, or inherited from a base artifact.
    #[serde(rename = "chunks")]
    Chunks,
}

/// The `snapshot` section of an armory/2 header.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SnapshotHeader {
    /// The snapshot length in bytes.
    pub bytes: u64,
    /// The SHA-256 of the snapshot bytes.
    pub sha256: String,
    /// `inline` or `chunks`.
    pub storage: Storage,
    /// The gzip length of the inline payload (0 for chunks).
    #[serde(rename = "packedBytes")]
    pub packed_bytes: u64,
    /// The base artifact, for a delta.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<BaseRef>,
    /// How many chunk slots came from the base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited: Option<u64>,
    /// The chunk slots, `null` where the base supplies the slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunks: Option<Vec<Option<ChunkRef>>>,
}

/// A delta's pointer at its base artifact.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct BaseRef {
    /// The base path, relative to the delta artifact.
    pub path: String,
    /// The SHA-256 of the whole base artifact file.
    pub sha256: String,
    /// The base's resolved chunk count.
    pub chunks: u64,
}

/// The `trace` section of an artifact header.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TraceHeader {
    /// Records in the payload.
    pub records: u64,
    /// Uncompressed JSONL bytes.
    pub bytes: u64,
    /// Gzip length of the payload.
    #[serde(rename = "packedBytes")]
    pub packed_bytes: u64,
    /// The SHA-256 of the uncompressed JSONL bytes.
    pub sha256: String,
}

/// An artifact header, armory/2 or armory/1.
///
/// Unknown top-level keys (`kernel`, `distro`, `cpus`, `memory`, `setup`,
/// `note`, `point`, `chaos`, ...) are kept in [`ArtifactHeader::meta`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArtifactHeader {
    /// `armory/2` or `armory/1`.
    pub format: String,
    /// `new Date().toISOString()` at write time.
    pub created: String,
    /// The caller's metadata, spread into the header.
    #[serde(default, flatten)]
    pub meta: Map<String, Value>,
    /// The snapshot section (armory/2 only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotHeader>,
    /// The trace section, or `null`.
    #[serde(default)]
    pub trace: Option<TraceHeader>,
    /// armory/1: the gzip snapshot length.
    #[serde(
        default,
        rename = "packedBytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub packed_bytes: Option<u64>,
    /// armory/1: the snapshot SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl ArtifactHeader {
    /// Whether this is the legacy armory/1 format.
    pub fn is_v1(&self) -> bool {
        self.format == LEGACY_FORMAT
    }

    /// Whether this is the armory/2 format.
    pub fn is_v2(&self) -> bool {
        self.format == FORMAT
    }

    /// One metadata value.
    pub fn meta_value(&self, key: &str) -> Option<&Value> {
        self.meta.get(key)
    }

    /// The `kernel` metadata, decoded.
    pub fn kernel(&self) -> Result<Option<KernelMeta>> {
        match self.meta.get("kernel") {
            Some(value) => Ok(Some(serde_json::from_value(value.clone())?)),
            None => Ok(None),
        }
    }
}

/// A written or read artifact.
#[derive(Clone, Debug)]
pub struct Artifact {
    /// The header.
    pub header: ArtifactHeader,
    /// The snapshot bytes.
    pub snapshot: Vec<u8>,
    /// The recorded syscalls, if the artifact carries a trace.
    pub trace: Option<Vec<TraceEvent>>,
}

/// What to write (`writeArtifact` options).
pub struct ArtifactWrite<'a> {
    /// The snapshot bytes (the output of the unkernel encoder).
    pub snapshot: &'a [u8],
    /// The trace records to pack, if any.
    pub trace: Option<&'a [TraceEvent]>,
    /// Metadata spread into the header after `format`/`created`.
    pub meta: Map<String, Value>,
    /// Store the snapshot gzipped inside the artifact instead of as chunks.
    pub inline: bool,
    /// Write a delta against this artifact (chunked storage only).
    pub base: Option<&'a Path>,
}

impl<'a> ArtifactWrite<'a> {
    /// A chunked artifact for `snapshot`.
    pub fn new(snapshot: &'a [u8]) -> Self {
        Self {
            snapshot,
            trace: None,
            meta: Map::new(),
            inline: false,
            base: None,
        }
    }

    /// Pack the syscall records into the artifact.
    pub fn with_trace(mut self, trace: &'a [TraceEvent]) -> Self {
        self.trace = Some(trace);
        self
    }

    /// Use inline (gzip) storage.
    pub fn inline(mut self) -> Self {
        self.inline = true;
        self
    }

    /// Make this a delta against `base`.
    pub fn with_base(mut self, base: &'a Path) -> Self {
        self.base = Some(base);
        self
    }

    /// Add one metadata key.
    pub fn meta(mut self, key: impl Into<String>, value: Value) -> Self {
        self.meta.insert(key.into(), value);
        self
    }
}

/// Write a snapshot (and optionally its trace) as one artifact.
///
/// Returns the header that was written. The base path is resolved like the JS
/// `resolve(dirname(resolve(path)), base)` and stored relative to the artifact.
pub fn write_artifact(
    path: impl AsRef<Path>,
    store: &mut ChunkStore,
    options: ArtifactWrite<'_>,
) -> Result<ArtifactHeader> {
    let path = path.as_ref();
    if options.inline {
        if options.base.is_some() {
            return Err(Error::BaseNeedsChunks);
        }
        return write_inline(path, options);
    }
    write_chunked(path, store, options)
}

fn write_inline(path: &Path, options: ArtifactWrite<'_>) -> Result<ArtifactHeader> {
    let packed = gzip(options.snapshot).map_err(|source| Error::io(path, source))?;
    let header = ArtifactHeader {
        format: FORMAT.to_string(),
        created: iso8601_now(),
        meta: options.meta,
        snapshot: Some(SnapshotHeader {
            bytes: options.snapshot.len() as u64,
            sha256: sha256(options.snapshot),
            storage: Storage::Inline,
            packed_bytes: packed.len() as u64,
            base: None,
            inherited: None,
            chunks: None,
        }),
        trace: None,
        packed_bytes: None,
        sha256: None,
    };
    finish_write(path, header, packed, options.trace)
}

fn write_chunked(
    path: &Path,
    store: &mut ChunkStore,
    options: ArtifactWrite<'_>,
) -> Result<ArtifactHeader> {
    let mut snapshot = SnapshotHeader {
        bytes: options.snapshot.len() as u64,
        sha256: sha256(options.snapshot),
        storage: Storage::Chunks,
        packed_bytes: 0,
        base: None,
        inherited: None,
        chunks: None,
    };
    let chunks = store.put_all(options.snapshot)?;
    match options.base {
        None => snapshot.chunks = Some(chunks.into_iter().map(Some).collect()),
        Some(base) => {
            let base_abs = resolve_base(path, base);
            let base_file = fs::read(&base_abs).map_err(|source| Error::io(&base_abs, source))?;
            let (base_header, _) = split_header(&base_file, &base_abs, MAGIC)?;
            let base_dir = base_abs.parent().unwrap_or_else(|| Path::new(""));
            let base_list = chunk_list(&base_header, base_dir, 0)?;
            let Some(base_list) = base_list else {
                return Err(Error::UnsupportedFormat(
                    "a base must be an armory/2 artifact".to_string(),
                ));
            };
            if base_list.len() != chunks.len() {
                return Err(Error::BaseChunkCount {
                    base: base.to_string_lossy().into_owned(),
                    base_chunks: base_list.len(),
                    chunks: chunks.len(),
                });
            }
            let inherited = chunks
                .iter()
                .zip(base_list.iter())
                .filter(|(chunk, base_chunk)| {
                    base_chunk.as_ref().map(|base| &base.sha256) == Some(&chunk.sha256)
                })
                .count() as u64;
            snapshot.base = Some(BaseRef {
                path: relative_path(path.parent().unwrap_or_else(|| Path::new("")), &base_abs)
                    .to_string_lossy()
                    .into_owned(),
                sha256: sha256(&base_file),
                chunks: base_list.len() as u64,
            });
            snapshot.inherited = Some(inherited);
            snapshot.chunks = Some(
                chunks
                    .into_iter()
                    .zip(base_list.iter())
                    .map(|(chunk, base_chunk)| {
                        if base_chunk.as_ref().map(|base| &base.sha256) == Some(&chunk.sha256) {
                            None
                        } else {
                            Some(chunk)
                        }
                    })
                    .collect(),
            );
        }
    }
    let header = ArtifactHeader {
        format: FORMAT.to_string(),
        created: iso8601_now(),
        meta: options.meta,
        snapshot: Some(snapshot),
        trace: None,
        packed_bytes: None,
        sha256: None,
    };
    finish_write(path, header, Vec::new(), options.trace)
}

fn finish_write(
    path: &Path,
    mut header: ArtifactHeader,
    inline_packed: Vec<u8>,
    trace: Option<&[TraceEvent]>,
) -> Result<ArtifactHeader> {
    let mut payload = inline_packed;
    if let Some(events) = trace {
        let jsonl = TraceEvent::to_jsonl_trailing(events)?;
        let packed = gzip(&jsonl).map_err(|source| Error::io(path, source))?;
        header.trace = Some(TraceHeader {
            records: events.len() as u64,
            bytes: jsonl.len() as u64,
            packed_bytes: packed.len() as u64,
            sha256: sha256(&jsonl),
        });
        payload.extend_from_slice(&packed);
    }
    let mut file = Vec::with_capacity(MAGIC.len() + 1024 + payload.len());
    file.extend_from_slice(MAGIC);
    file.extend_from_slice(&serde_json::to_vec(&header)?);
    file.push(b'\n');
    file.extend_from_slice(&payload);
    fs::write(path, file).map_err(|source| Error::io(path, source))?;
    Ok(header)
}

/// Read just an artifact's header (no chunks, no trace).
pub fn read_header(path: impl AsRef<Path>) -> Result<ArtifactHeader> {
    let path = path.as_ref();
    let file = fs::read(path).map_err(|source| Error::io(path, source))?;
    if file.starts_with(MAGIC) {
        Ok(split_header(&file, path, MAGIC)?.0)
    } else {
        Ok(split_header(&file, path, MAGIC1)?.0)
    }
}

/// Read an artifact: its header, the snapshot bytes, and the trace (if any).
pub fn read_artifact(path: impl AsRef<Path>, store: &ChunkStore) -> Result<Artifact> {
    let path = path.as_ref();
    let file = fs::read(path).map_err(|source| Error::io(path, source))?;
    let (header, mut offset) = if file.starts_with(MAGIC) {
        split_header(&file, path, MAGIC)?
    } else {
        split_header(&file, path, MAGIC1)?
    };

    let snapshot = if header.is_v1() {
        let packed = header.packed_bytes.ok_or_else(|| Error::UnreadableHeader {
            path: path.to_path_buf(),
            detail: "armory/1 header has no packedBytes".to_string(),
        })? as usize;
        let end = offset.checked_add(packed).ok_or(Error::TruncatedSnapshot {
            path: path.to_path_buf(),
        })?;
        if end > file.len() {
            return Err(Error::TruncatedSnapshot {
                path: path.to_path_buf(),
            });
        }
        let snapshot =
            gunzip(&file[offset..end]).map_err(|error| Error::CorruptSnapshotPayload {
                path: path.to_path_buf(),
                detail: error.to_string(),
            })?;
        offset = end;
        let expected = header
            .sha256
            .as_deref()
            .ok_or_else(|| Error::UnreadableHeader {
                path: path.to_path_buf(),
                detail: "armory/1 header has no sha256".to_string(),
            })?;
        if sha256(&snapshot) != expected {
            return Err(Error::SnapshotChecksum {
                path: path.to_path_buf(),
            });
        }
        snapshot
    } else if header.is_v2() {
        let snapshot_header = header
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::UnreadableHeader {
                path: path.to_path_buf(),
                detail: "armory/2 header has no snapshot section".to_string(),
            })?;
        let snapshot = if snapshot_header.storage == Storage::Inline {
            let packed = usize::try_from(snapshot_header.packed_bytes).map_err(|_| {
                Error::TruncatedSnapshot {
                    path: path.to_path_buf(),
                }
            })?;
            let end = offset.checked_add(packed).ok_or(Error::TruncatedSnapshot {
                path: path.to_path_buf(),
            })?;
            if end > file.len() {
                return Err(Error::TruncatedSnapshot {
                    path: path.to_path_buf(),
                });
            }
            let snapshot =
                gunzip(&file[offset..end]).map_err(|error| Error::CorruptSnapshotPayload {
                    path: path.to_path_buf(),
                    detail: error.to_string(),
                })?;
            offset = end;
            snapshot
        } else {
            let list = chunk_list(&header, path.parent().unwrap_or_else(|| Path::new("")), 0)?
                .ok_or_else(|| Error::UnsupportedFormat("not an armory/2 artifact".to_string()))?;
            let mut parts = Vec::new();
            for chunk in &list {
                let Some(chunk) = chunk else {
                    return Err(Error::EmptyChunkSlot {
                        path: path.to_path_buf(),
                    });
                };
                parts.push(store.get(&chunk.sha256)?);
            }
            let snapshot: Vec<u8> = parts.concat();
            if snapshot.len() as u64 != snapshot_header.bytes {
                return Err(Error::TruncatedSnapshot {
                    path: path.to_path_buf(),
                });
            }
            snapshot
        };
        if sha256(&snapshot) != snapshot_header.sha256 {
            return Err(Error::SnapshotChecksum {
                path: path.to_path_buf(),
            });
        }
        snapshot
    } else {
        return Err(Error::UnsupportedFormat(header.format.clone()));
    };

    let trace = if let Some(trace_header) = &header.trace {
        let packed =
            usize::try_from(trace_header.packed_bytes).map_err(|_| Error::CorruptTracePayload {
                path: path.to_path_buf(),
                detail: "packedBytes is too large".to_string(),
            })?;
        let end = offset
            .checked_add(packed)
            .ok_or_else(|| Error::CorruptTracePayload {
                path: path.to_path_buf(),
                detail: "trace offset overflows".to_string(),
            })?;
        if end > file.len() {
            return Err(Error::CorruptTracePayload {
                path: path.to_path_buf(),
                detail: "truncated trace payload".to_string(),
            });
        }
        let jsonl = gunzip(&file[offset..end]).map_err(|error| Error::CorruptTracePayload {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
        Some(
            TraceEvent::from_jsonl(&jsonl).map_err(|error| Error::CorruptTracePayload {
                path: path.to_path_buf(),
                detail: error.to_string(),
            })?,
        )
    } else {
        None
    };
    Ok(Artifact {
        header,
        snapshot,
        trace,
    })
}

/// Read an artifact's recorded syscall trace without resolving the snapshot.
pub fn read_trace(path: impl AsRef<Path>) -> Result<Option<Vec<TraceEvent>>> {
    let path = path.as_ref();
    let file = fs::read(path).map_err(|source| Error::io(path, source))?;
    let (header, offset) = if file.starts_with(MAGIC) {
        split_header(&file, path, MAGIC)?
    } else {
        split_header(&file, path, MAGIC1)?
    };
    let Some(trace) = &header.trace else {
        return Ok(None);
    };
    let mut at = offset;
    if header.is_v1() {
        at += usize::try_from(header.packed_bytes.unwrap_or(0)).unwrap_or(usize::MAX);
    } else if let Some(snapshot) = &header.snapshot {
        if snapshot.storage == Storage::Inline {
            at += usize::try_from(snapshot.packed_bytes).unwrap_or(usize::MAX);
        }
    }
    let packed = usize::try_from(trace.packed_bytes).map_err(|_| Error::CorruptTracePayload {
        path: path.to_path_buf(),
        detail: "packedBytes is too large".to_string(),
    })?;
    let end = at
        .checked_add(packed)
        .ok_or_else(|| Error::CorruptTracePayload {
            path: path.to_path_buf(),
            detail: "trace offset overflows".to_string(),
        })?;
    if end > file.len() {
        return Err(Error::CorruptTracePayload {
            path: path.to_path_buf(),
            detail: "truncated trace payload".to_string(),
        });
    }
    let jsonl = gunzip(&file[at..end]).map_err(|error| Error::CorruptTracePayload {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })?;
    Ok(Some(TraceEvent::from_jsonl(&jsonl).map_err(|error| {
        Error::CorruptTracePayload {
            path: path.to_path_buf(),
            detail: error.to_string(),
        }
    })?))
}

/// The chunks an artifact's snapshot is made of, resolved through its base
/// chain: `Some([{sha256,size}, ...])` in snapshot order. `None` when the
/// snapshot bytes are inside the artifact itself (armory/1, or `inline`).
pub fn snapshot_chunks(path: impl AsRef<Path>) -> Result<Option<Vec<Option<ChunkRef>>>> {
    let path = path.as_ref();
    let file = fs::read(path).map_err(|source| Error::io(path, source))?;
    if !file.starts_with(MAGIC) {
        return Ok(None);
    }
    let (header, _) = split_header(&file, path, MAGIC)?;
    let Some(snapshot) = &header.snapshot else {
        return Ok(None);
    };
    if snapshot.storage == Storage::Inline {
        return Ok(None);
    }
    chunk_list(&header, path.parent().unwrap_or_else(|| Path::new("")), 0)
}

/// Facts from the snapshot's own header, without restoring it (the JS
/// `snapshotFacts`): the first 256 KiB chunk holds them.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotFacts {
    /// Guest memory size, in bytes.
    pub memory_bytes: u64,
    /// CPUs the machine had (1 when the header omits them).
    pub cpus: u32,
    /// The kernel fingerprint.
    pub fingerprint: Option<String>,
    /// Whether the guest memory is 64-bit.
    pub memory64: Option<bool>,
}

/// Read the guest memory size, cpus and fingerprint from an artifact's
/// snapshot header.
pub fn snapshot_facts(path: impl AsRef<Path>, store: &ChunkStore) -> Result<SnapshotFacts> {
    let path = path.as_ref();
    let file = fs::read(path).map_err(|source| Error::io(path, source))?;
    let head = if file.starts_with(MAGIC) {
        let (header, offset) = split_header(&file, path, MAGIC)?;
        let snapshot = header
            .snapshot
            .as_ref()
            .ok_or_else(|| Error::UnreadableHeader {
                path: path.to_path_buf(),
                detail: "armory/2 header has no snapshot section".to_string(),
            })?;
        if snapshot.storage == Storage::Inline {
            let packed = usize::try_from(snapshot.packed_bytes).unwrap_or(usize::MAX);
            let end = offset.saturating_add(packed).min(file.len());
            let bytes =
                gunzip(&file[offset..end]).map_err(|error| Error::CorruptSnapshotPayload {
                    path: path.to_path_buf(),
                    detail: error.to_string(),
                })?;
            truncate_head(bytes)
        } else {
            let list = chunk_list(&header, path.parent().unwrap_or_else(|| Path::new("")), 0)?
                .ok_or_else(|| Error::UnsupportedFormat("not an armory/2 artifact".to_string()))?;
            let first =
                list.first()
                    .cloned()
                    .flatten()
                    .ok_or_else(|| Error::TruncatedSnapshot {
                        path: path.to_path_buf(),
                    })?;
            let packed = store.packed(&first.sha256)?;
            let bytes = gunzip(&packed).map_err(|error| Error::CorruptChunk {
                path: store.dir().join("chunks").join(&first.sha256),
                detail: error.to_string(),
            })?;
            truncate_head(bytes)
        }
    } else {
        let (header, offset) = split_header(&file, path, MAGIC1)?;
        let packed = usize::try_from(header.packed_bytes.unwrap_or(0)).unwrap_or(usize::MAX);
        let end = offset.saturating_add(packed).min(file.len());
        let bytes = gunzip(&file[offset..end]).map_err(|error| Error::CorruptSnapshotPayload {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
        truncate_head(bytes)
    };
    if head.len() < 12 || !head.starts_with(SNAPSHOT_MAGIC) {
        return Err(Error::NotSnapshot {
            path: path.to_path_buf(),
        });
    }
    let length = u32::from_le_bytes([head[8], head[9], head[10], head[11]]) as usize;
    let end = 12usize
        .checked_add(length)
        .ok_or_else(|| Error::SnapshotMalformed("header length overflows".to_string()))?;
    if end > head.len() {
        return Err(Error::SnapshotMalformed(format!(
            "snapshot header is {length} bytes, only {} are available",
            head.len().saturating_sub(12)
        )));
    }
    let parsed: SnapshotFactsHeader = serde_json::from_slice(&head[12..end])?;
    Ok(SnapshotFacts {
        memory_bytes: parsed.memory_bytes,
        cpus: parsed.cpus.unwrap_or(1),
        fingerprint: parsed.fingerprint,
        memory64: parsed.memory64,
    })
}

fn truncate_head(bytes: Vec<u8>) -> Vec<u8> {
    let mut bytes = bytes;
    bytes.truncate(4096);
    bytes
}

#[derive(Deserialize)]
struct SnapshotFactsHeader {
    #[serde(rename = "memoryBytes")]
    memory_bytes: u64,
    #[serde(default)]
    cpus: Option<u32>,
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default)]
    memory64: Option<bool>,
}

/// Size of an artifact file on disk.
pub fn artifact_size(path: impl AsRef<Path>) -> Result<u64> {
    Ok(fs::metadata(path.as_ref())
        .map_err(|source| Error::io(path.as_ref(), source))?
        .len())
}

fn split_header(file: &[u8], path: &Path, magic: &[u8]) -> Result<(ArtifactHeader, usize)> {
    if !file.starts_with(magic) {
        return Err(Error::NotArtifact {
            path: path.to_path_buf(),
        });
    }
    let newline = file[magic.len()..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map(|position| magic.len() + position)
        .ok_or_else(|| Error::TruncatedHeader {
            path: path.to_path_buf(),
        })?;
    let header: ArtifactHeader =
        serde_json::from_slice(&file[magic.len()..newline]).map_err(|error| {
            Error::UnreadableHeader {
                path: path.to_path_buf(),
                detail: error.to_string(),
            }
        })?;
    Ok((header, newline + 1))
}

/// Resolve an artifact's chunk slots through its base chain.
fn chunk_list(
    header: &ArtifactHeader,
    dir: &Path,
    depth: usize,
) -> Result<Option<Vec<Option<ChunkRef>>>> {
    if header.is_v1() {
        return Ok(None);
    }
    let Some(snapshot) = &header.snapshot else {
        return Ok(Some(Vec::new()));
    };
    let own = snapshot.chunks.clone().unwrap_or_default();
    let Some(base) = &snapshot.base else {
        return Ok(Some(own));
    };
    if depth >= MAX_BASE_DEPTH {
        let path = resolve_lexical(&dir.join(&base.path));
        return Err(Error::BaseChainTooDeep { path });
    }
    let base_path = resolve_lexical(&if Path::new(&base.path).is_absolute() {
        PathBuf::from(&base.path)
    } else {
        dir.join(&base.path)
    });
    let base_file = fs::read(&base_path).map_err(|source| Error::io(&base_path, source))?;
    if sha256(&base_file) != base.sha256 {
        return Err(Error::BaseChanged { path: base_path });
    }
    let (base_header, _) = split_header(&base_file, &base_path, MAGIC)?;
    let base_dir = base_path.parent().unwrap_or_else(|| Path::new(""));
    let base_list = chunk_list(&base_header, base_dir, depth + 1)?.ok_or_else(|| {
        Error::UnsupportedFormat(format!(
            "{}: a base must be an armory/2 artifact",
            base_path.display()
        ))
    })?;
    let mut resolved = Vec::with_capacity(own.len());
    for (index, chunk) in own.into_iter().enumerate() {
        resolved.push(chunk.or_else(|| base_list.get(index).cloned().flatten()));
    }
    Ok(Some(resolved))
}

fn resolve_base(artifact: &Path, base: &Path) -> PathBuf {
    if base.is_absolute() {
        return resolve_lexical(base);
    }
    let dir = artifact.parent().unwrap_or_else(|| Path::new(""));
    resolve_lexical(&dir.join(base))
}

/// Lexically normalize `.` and `..` without touching the filesystem.
fn resolve_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The path of `to` relative to directory `from`, lexically.
fn relative_path(from: &Path, to: &Path) -> PathBuf {
    let from = resolve_lexical(from);
    let to = resolve_lexical(to);
    let from_components: Vec<_> = from.components().collect();
    let to_components: Vec<_> = to.components().collect();
    let absolute = |components: &[Component<'_>]| {
        matches!(
            components.first(),
            Some(Component::RootDir | Component::Prefix(_))
        )
    };
    if absolute(&from_components) != absolute(&to_components) {
        return to;
    }
    let mut common = 0;
    while common < from_components.len()
        && common < to_components.len()
        && from_components[common] == to_components[common]
    {
        common += 1;
    }
    let mut out = PathBuf::new();
    for _ in common..from_components.len() {
        out.push("..");
    }
    for component in &to_components[common..] {
        out.push(component.as_os_str());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::TraceEvent;

    fn pattern(len: usize, seed: u32) -> Vec<u8> {
        (0..len)
            .map(|index| ((index as u32).wrapping_mul(31).wrapping_add(seed) & 0xff) as u8)
            .collect()
    }

    #[test]
    fn inline_round_trip_and_corruption() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("x.armory");
        let payload = b"not really a kernel snapshot";
        let mut store = ChunkStore::new(home.path().join("store"));
        let header = write_artifact(
            &file,
            &mut store,
            ArtifactWrite::new(payload)
                .inline()
                .meta("kernel", serde_json::json!({"release": "test"})),
        )
        .unwrap();
        assert_eq!(
            header.snapshot.as_ref().unwrap().bytes,
            payload.len() as u64
        );
        assert_eq!(header.snapshot.as_ref().unwrap().storage, Storage::Inline);

        let read = read_artifact(&file, &ChunkStore::new(home.path().join("store"))).unwrap();
        assert_eq!(read.snapshot, payload);
        assert_eq!(read.header.kernel().unwrap().unwrap().release, "test");
        assert!(read.header.trace.is_none());

        let mut bytes = fs::read(&file).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&file, bytes).unwrap();
        assert!(read_artifact(&file, &store).is_err());
    }

    #[test]
    fn chunked_and_delta_round_trip() {
        let home = tempfile::tempdir().unwrap();
        let store_dir = home.path().join("store");
        let base_bytes = pattern(3 * crate::chunk::CHUNK, 7);
        let base_file = home.path().join("base.armory");
        let mut store = ChunkStore::new(&store_dir);
        let base_header =
            write_artifact(&base_file, &mut store, ArtifactWrite::new(&base_bytes)).unwrap();
        assert_eq!(
            base_header.snapshot.as_ref().unwrap().storage,
            Storage::Chunks
        );
        assert_eq!(
            base_header
                .snapshot
                .as_ref()
                .unwrap()
                .chunks
                .as_ref()
                .unwrap()
                .len(),
            3
        );
        {
            let store = ChunkStore::new(&store_dir);
            let read = read_artifact(&base_file, &store).unwrap();
            assert_eq!(read.snapshot, base_bytes);
        }

        let mut changed = base_bytes.clone();
        changed[crate::chunk::CHUNK + 7] ^= 0xff;
        let delta_file = home.path().join("delta.armory");
        let delta_header = write_artifact(
            &delta_file,
            &mut store,
            ArtifactWrite::new(&changed).with_base(Path::new("base.armory")),
        )
        .unwrap();
        let snapshot = delta_header.snapshot.as_ref().unwrap();
        assert_eq!(snapshot.inherited, Some(2));
        assert_eq!(
            snapshot
                .chunks
                .as_ref()
                .unwrap()
                .iter()
                .filter(|chunk| chunk.is_some())
                .count(),
            1
        );
        assert_eq!(snapshot.base.as_ref().unwrap().path, "base.armory");
        assert!(fs::metadata(&delta_file).unwrap().len() < 4096);

        let store = ChunkStore::new(&store_dir);
        let read = read_artifact(&delta_file, &store).unwrap();
        assert_eq!(read.snapshot, changed);
        let chunks = snapshot_chunks(&delta_file).unwrap().unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(
            chunks[0].as_ref().unwrap().sha256,
            header_chunks(&base_file)[0]
        );
    }

    #[test]
    fn base_change_missing_and_corrupt_chunks_fail() {
        let home = tempfile::tempdir().unwrap();
        let store_dir = home.path().join("store");
        let base_bytes = pattern(2 * crate::chunk::CHUNK, 3);
        let base_file = home.path().join("base.armory");
        let mut store = ChunkStore::new(&store_dir);
        write_artifact(&base_file, &mut store, ArtifactWrite::new(&base_bytes)).unwrap();
        let mut changed = base_bytes.clone();
        changed[5] ^= 0xff;
        let delta_file = home.path().join("delta.armory");
        write_artifact(
            &delta_file,
            &mut store,
            ArtifactWrite::new(&changed).with_base(Path::new("base.armory")),
        )
        .unwrap();

        // A base that changed after the delta was written is refused.
        let original_base = fs::read(&base_file).unwrap();
        let mut base = original_base.clone();
        base.push(b'\n');
        fs::write(&base_file, &base).unwrap();
        assert!(matches!(
            read_artifact(&delta_file, &ChunkStore::new(&store_dir)),
            Err(Error::BaseChanged { .. })
        ));
        // Restore the exact base, then lose a chunk.
        fs::write(&base_file, &original_base).unwrap();
        let mut store = ChunkStore::new(&store_dir);
        let chunks = base_header_chunks(&base_file);
        let missing = store.chunk_path(&chunks[1]).unwrap();
        fs::remove_file(&missing).unwrap();
        let error = read_artifact(&delta_file, &ChunkStore::new(&store_dir)).unwrap_err();
        assert!(matches!(error, Error::ChunkIo { .. }), "{error}");

        // A chunk that decompresses to the wrong bytes is a checksum mismatch.
        let other_bytes = pattern(2 * crate::chunk::CHUNK, 9);
        let other_file = home.path().join("other.armory");
        write_artifact(&other_file, &mut store, ArtifactWrite::new(&other_bytes)).unwrap();
        let first_hash = header_chunks(&other_file)[0].clone();
        let first_path = store.chunk_path(&first_hash).unwrap();
        fs::write(
            &first_path,
            gzip(&pattern(crate::chunk::CHUNK, 99)).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            read_artifact(&other_file, &ChunkStore::new(&store_dir)),
            Err(Error::SnapshotChecksum { .. })
        ));
    }

    fn header_chunks(path: &Path) -> Vec<String> {
        read_header(path)
            .unwrap()
            .snapshot
            .unwrap()
            .chunks
            .unwrap()
            .into_iter()
            .flatten()
            .map(|chunk| chunk.sha256)
            .collect()
    }

    fn base_header_chunks(path: &Path) -> Vec<String> {
        let header = read_header(path).unwrap();
        header
            .snapshot
            .unwrap()
            .chunks
            .unwrap()
            .into_iter()
            .flatten()
            .map(|chunk| chunk.sha256)
            .collect()
    }

    #[test]
    fn trace_round_trip_and_read_trace() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("traced.armory");
        let mut store = ChunkStore::new(home.path().join("store"));
        let events = vec![TraceEvent {
            kind: "enter".to_string(),
            nr: 56,
            name: "/etc/passwd".to_string(),
            comm: "cat".to_string(),
            args: vec![-100, 0, 0, 0, 0, 0],
            ..TraceEvent::default()
        }];
        let header = write_artifact(
            &file,
            &mut store,
            ArtifactWrite::new(b"snapshot").with_trace(&events),
        )
        .unwrap();
        let trace_header = header.trace.as_ref().unwrap();
        assert_eq!(trace_header.records, 1);
        assert_eq!(
            trace_header.bytes,
            1 + serde_json::to_vec(&events[0]).unwrap().len() as u64
        );
        let read = read_artifact(&file, &store).unwrap();
        assert_eq!(read.trace.as_ref().unwrap(), &events);
        assert_eq!(read_trace(&file).unwrap().unwrap(), events);
        assert_eq!(
            artifact_size(&file).unwrap(),
            fs::metadata(&file).unwrap().len()
        );
    }

    #[test]
    fn header_only_reads() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("x.armory");
        let mut store = ChunkStore::new(home.path().join("store"));
        write_artifact(
            &file,
            &mut store,
            ArtifactWrite::new(b"hello").meta("note", serde_json::json!("hi")),
        )
        .unwrap();
        let header = read_header(&file).unwrap();
        assert_eq!(header.format, FORMAT);
        assert_eq!(header.meta_value("note").unwrap(), "hi");
        assert!(read_header(home.path().join("missing.armory")).is_err());
        fs::write(home.path().join("junk"), b"JUNK").unwrap();
        assert!(matches!(
            read_header(home.path().join("junk")),
            Err(Error::NotArtifact { .. })
        ));
    }

    #[test]
    fn snapshot_facts_are_read_without_restoring() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("base.armory");
        let mut store = ChunkStore::new(home.path().join("store"));
        let mut snapshot = crate::snapshot::Snapshot::new(
            "Linux version test",
            vec![0u8; crate::snapshot::SNAPSHOT_CHUNK],
        );
        snapshot.memory[0] = 1;
        snapshot.cpus = 2;
        snapshot.memory64 = false;
        let encoded = snapshot.encode().unwrap();
        write_artifact(&file, &mut store, ArtifactWrite::new(&encoded)).unwrap();
        let facts = snapshot_facts(&file, &store).unwrap();
        assert_eq!(facts.memory_bytes, crate::snapshot::SNAPSHOT_CHUNK as u64);
        assert_eq!(facts.cpus, 2);
        assert_eq!(facts.fingerprint.as_deref(), Some("Linux version test"));
        assert_eq!(facts.memory64, Some(false));
    }

    #[test]
    fn base_paths_are_relative_to_the_artifact() {
        assert_eq!(
            relative_path(Path::new(""), Path::new("base.armory")),
            PathBuf::from("base.armory")
        );
        assert_eq!(
            relative_path(
                Path::new("run/snapshots"),
                Path::new("run/snapshots/base.armory")
            ),
            PathBuf::from("base.armory")
        );
        assert_eq!(
            relative_path(Path::new("run/snapshots"), Path::new("run/base.armory")),
            PathBuf::from("../base.armory")
        );
        assert_eq!(
            resolve_base(
                Path::new("run/snapshots/delta.armory"),
                Path::new("base.armory")
            ),
            PathBuf::from("run/snapshots/base.armory")
        );
        assert_eq!(
            resolve_base(Path::new("delta.armory"), Path::new("base.armory")),
            PathBuf::from("base.armory")
        );
    }
}
