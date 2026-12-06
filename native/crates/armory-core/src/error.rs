//! The crate's error type.
//!
//! Every fallible operation returns [`Result`]. The messages mirror the JS
//! reference where an error is user-visible (`armory` prints them), and carry
//! the file path when one is involved. Nothing in this crate panics on
//! malformed input: every slice is bounds-checked and every JSON decode is
//! fallible.

use std::path::PathBuf;

/// The armory-core error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A filesystem operation failed.
    #[error("{path}: {source}")]
    Io {
        /// The path the operation named.
        path: PathBuf,
        /// The underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// The file does not start with an armory magic.
    #[error("{path}: not an armory artifact")]
    NotArtifact {
        /// The file that was read.
        path: PathBuf,
    },

    /// The magic was found but the header line was not terminated.
    #[error("{path}: truncated header")]
    TruncatedHeader {
        /// The file that was read.
        path: PathBuf,
    },

    /// The header line is not valid JSON.
    #[error("{path}: unreadable header ({detail})")]
    UnreadableHeader {
        /// The file that was read.
        path: PathBuf,
        /// The JSON error.
        detail: String,
    },

    /// The header names a format this crate does not implement.
    #[error("unsupported artifact format {0:?}")]
    UnsupportedFormat(String),

    /// A gzip payload could not be decoded.
    #[error("{path}: corrupt snapshot payload ({detail})")]
    CorruptSnapshotPayload {
        /// The artifact.
        path: PathBuf,
        /// The decoder error.
        detail: String,
    },

    /// The trace payload could not be decoded.
    #[error("{path}: corrupt trace payload ({detail})")]
    CorruptTracePayload {
        /// The artifact.
        path: PathBuf,
        /// The decoder error.
        detail: String,
    },

    /// The snapshot bytes do not hash to the header's `sha256`.
    #[error("{path}: snapshot checksum mismatch")]
    SnapshotChecksum {
        /// The artifact.
        path: PathBuf,
    },

    /// The chunk list resolved to fewer bytes than the header promises.
    #[error("{path}: truncated snapshot")]
    TruncatedSnapshot {
        /// The artifact.
        path: PathBuf,
    },

    /// A chunk slot was `null` and the base chain did not fill it.
    #[error("{path}: a chunk slot is empty and its base has none")]
    EmptyChunkSlot {
        /// The artifact.
        path: PathBuf,
    },

    /// The base artifact was modified after the delta was written.
    #[error("{path}: the base artifact changed since this delta was written")]
    BaseChanged {
        /// The base artifact.
        path: PathBuf,
    },

    /// The base chain is deeper than [`crate::artifact::MAX_BASE_DEPTH`].
    #[error("the base artifact chain is too deep at {path}")]
    BaseChainTooDeep {
        /// The artifact where the walk stopped.
        path: PathBuf,
    },

    /// A delta against a base with a different chunk count.
    #[error("{base}: {base_chunks} chunks, this snapshot has {chunks}")]
    BaseChunkCount {
        /// The base path as the delta names it.
        base: String,
        /// The base's chunk count.
        base_chunks: usize,
        /// This artifact's chunk count.
        chunks: usize,
    },

    /// `inline` storage cannot carry a base.
    #[error("a base needs chunked storage (drop --inline)")]
    BaseNeedsChunks,

    /// A chunk file could not be read.
    #[error("{path}: cannot read chunk {sha256} ({source})")]
    ChunkIo {
        /// The chunk file.
        path: PathBuf,
        /// The chunk hash.
        sha256: String,
        /// The OS error.
        #[source]
        source: std::io::Error,
    },

    /// A chunk file was not valid gzip.
    #[error("{path}: corrupt chunk ({detail})")]
    CorruptChunk {
        /// The chunk file.
        path: PathBuf,
        /// The decoder error.
        detail: String,
    },

    /// A hash that is not 64 lowercase hex characters was used as a path.
    #[error("invalid chunk hash {0:?} (want 64 lowercase hex characters)")]
    InvalidChunkHash(String),

    /// JSON (de)serialization failed.
    #[error("malformed JSON: {0}")]
    Json(#[from] serde_json::Error),

    /// The snapshot payload does not start with `KWSNAP1\n`.
    #[error("not an unkernel snapshot")]
    SnapshotMagic,

    /// The snapshot header declares a version this crate does not implement.
    #[error("unsupported snapshot version {0}")]
    SnapshotVersion(i64),

    /// The snapshot header or chunk table is malformed.
    #[error("malformed snapshot: {0}")]
    SnapshotMalformed(String),

    /// The snapshot memory is not a whole number of 64 KiB chunks.
    #[error("snapshot memory must be whole 64 KiB pages")]
    SnapshotMemoryAlignment,

    /// A chunk index points outside the snapshot memory.
    #[error("snapshot chunk {0} is outside the memory")]
    SnapshotChunkOutOfRange(u32),

    /// The journal names another format.
    #[error("{path}: journal is {format:?}, want \"armory/journal/1\"")]
    NotJournal {
        /// The journal file.
        path: PathBuf,
        /// The format the file declared.
        format: String,
    },

    /// An artifact snapshot header could not be parsed.
    #[error("{path}: not an unkernel snapshot")]
    NotSnapshot {
        /// The artifact.
        path: PathBuf,
    },

    /// A journal was not found or is malformed.
    #[error("{path}: {detail}")]
    Journal {
        /// The journal directory or file.
        path: PathBuf,
        /// What is wrong with it.
        detail: String,
    },

    /// The chaos planner refused the plan (the JS `Error` message).
    #[error("{0}")]
    Chaos(String),

    /// The fault rule or fault ABI is invalid (the JS `fault:` messages).
    #[error("{0}")]
    Fault(String),

    /// The trap rule or trap ABI is invalid.
    #[error("{0}")]
    Trap(String),

    /// The trace ABI is invalid.
    #[error("{0}")]
    Trace(String),

    /// Any other domain error.
    #[error("{0}")]
    Invalid(String),
}

impl Error {
    /// Wrap an OS error with the path it concerns.
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// The crate result type.
pub type Result<T> = std::result::Result<T, Error>;
