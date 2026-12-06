//! The content-addressed chunk store (`src/store.mjs`).
//!
//! Chunks are hashed raw (the hash is the identity) and kept gzipped, one file
//! per chunk, at `<store>/chunks/<sha256>`. The store is a cache, not the
//! artifact: an artifact with `storage: "chunks"` is only restorable while
//! every chunk it names is in the store it was written with (or in the artifact
//! it names as its base).
//!
//! The JS API is async because Node's `fs/promises` is; this port is
//! synchronous. The on-disk layout, the gzip level and the order of the writes
//! are the same, so stores remain interchangeable.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Bytes per stored chunk: 256 KiB (`store.mjs` `CHUNK`).
pub const CHUNK: usize = 256 * 1024;

/// The gzip level Node's `gzipSync(bytes, { level: 6 })` uses.
pub const GZIP_LEVEL: u32 = 6;

/// A chunk of a snapshot as an artifact header records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    /// The SHA-256 of the raw (uncompressed) chunk, lowercase hex.
    pub sha256: String,
    /// The raw length, in bytes.
    pub size: u64,
}

/// How much a [`ChunkStore`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Raw bytes of the chunks this store had not seen before.
    pub new_bytes: u64,
    /// Chunks that were already present.
    pub reused: u64,
    /// Chunks written.
    pub written: u64,
}

/// SHA-256 as lowercase hex, the identity of a chunk and the checksum in every
/// artifact header.
pub fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `gzipSync(bytes, { level: 6 })`.
pub(crate) fn gzip(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(GZIP_LEVEL));
    encoder.write_all(bytes)?;
    encoder.finish()
}

/// `gunzipSync(bytes)`.
pub(crate) fn gunzip(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut decoder = GzDecoder::new(bytes);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

/// Validate a chunk hash before using it as a path component.
pub(crate) fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The default store directory: `$ARMORY_STORE`, else `$XDG_CACHE_HOME/armory`,
/// else `~/.cache/armory`.
pub fn default_store_location() -> PathBuf {
    if let Some(dir) = non_empty_env("ARMORY_STORE") {
        return PathBuf::from(dir);
    }
    let cache = non_empty_env("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| non_empty_env("HOME").map(|home| Path::new(&home).join(".cache")))
        .unwrap_or_else(|| PathBuf::from(".cache"));
    cache.join("armory")
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var_os(name)
        .map(|value| value.to_string_lossy().into_owned())
        .filter(|value| !value.is_empty())
}

/// A content-addressed chunk store rooted at a directory.
#[derive(Clone, Debug)]
pub struct ChunkStore {
    dir: PathBuf,
    stats: StoreStats,
}

impl ChunkStore {
    /// A store rooted at `dir` (created lazily when a chunk is written).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            stats: StoreStats::default(),
        }
    }

    /// A store at [`default_store_location`].
    pub fn with_default_location() -> Self {
        Self::new(default_store_location())
    }

    /// The store root (`<dir>/chunks/<hash>` are the files).
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// How much this store wrote and reused so far.
    pub fn stats(&self) -> StoreStats {
        self.stats
    }

    /// The file a chunk lives in.
    pub fn chunk_path(&self, hash: &str) -> Result<PathBuf> {
        if !valid_hash(hash) {
            return Err(Error::InvalidChunkHash(hash.to_string()));
        }
        Ok(self.dir.join("chunks").join(hash))
    }

    /// Split `bytes` into 256 KiB chunks, store the new ones, and return their
    /// hashes in snapshot order (the JS `putAll`).
    pub fn put_all(&mut self, bytes: &[u8]) -> Result<Vec<ChunkRef>> {
        let mut chunks = Vec::with_capacity(bytes.len().div_ceil(CHUNK));
        for raw in bytes.chunks(CHUNK) {
            let hash = sha256(raw);
            chunks.push(ChunkRef {
                sha256: hash.clone(),
                size: raw.len() as u64,
            });
            let path = self.chunk_path(&hash)?;
            if path.is_file() {
                self.stats.reused += 1;
                continue;
            }
            self.write_chunk(&path, &hash, raw)?;
            self.stats.written += 1;
            self.stats.new_bytes += raw.len() as u64;
        }
        Ok(chunks)
    }

    /// The raw bytes of a chunk (the JS `get`).
    pub fn get(&self, hash: &str) -> Result<Vec<u8>> {
        let packed = self.packed(hash)?;
        gunzip(&packed).map_err(|error| Error::CorruptChunk {
            path: self.dir.join("chunks").join(hash),
            detail: error.to_string(),
        })
    }

    /// The stored bytes of a chunk: gzipped, exactly as on disk (the JS
    /// `packed`).
    pub fn packed(&self, hash: &str) -> Result<Vec<u8>> {
        let path = self.chunk_path(hash)?;
        fs::read(&path).map_err(|source| Error::ChunkIo {
            path,
            sha256: hash.to_string(),
            source,
        })
    }

    /// Whether a chunk file is present.
    pub fn has(&self, hash: &str) -> bool {
        self.chunk_path(hash)
            .map(|path| path.is_file())
            .unwrap_or(false)
    }

    fn write_chunk(&self, path: &Path, hash: &str, raw: &[u8]) -> Result<()> {
        let dir = path.parent().unwrap_or(&self.dir);
        fs::create_dir_all(dir).map_err(|source| Error::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        // The JS writes `<path>.<pid>.tmp` and renames, so a reader never sees a
        // half-written chunk.
        let tmp = dir.join(format!("{hash}.{}.tmp", std::process::id()));
        let packed = gzip(raw).map_err(|source| Error::Io {
            path: tmp.clone(),
            source,
        })?;
        fs::write(&tmp, &packed).map_err(|source| Error::Io {
            path: tmp.clone(),
            source,
        })?;
        if let Err(source) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Io {
                path: path.to_path_buf(),
                source,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_lowercase_hex() {
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(valid_hash(&sha256(b"")));
        assert!(!valid_hash("ABC"));
        assert!(!valid_hash("../escape"));
        assert!(!valid_hash(""));
    }

    #[test]
    fn a_store_round_trips_and_counts() {
        let home = tempfile::tempdir().unwrap();
        let mut store = ChunkStore::new(home.path().join("store"));
        let bytes = vec![7u8; CHUNK + 11];
        let chunks = store.put_all(&bytes).unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].size, CHUNK as u64);
        assert_eq!(chunks[1].size, 11);
        assert_eq!(store.stats().written, 2);
        assert_eq!(store.stats().new_bytes, bytes.len() as u64);
        for (chunk, raw) in chunks.iter().zip(bytes.chunks(CHUNK)) {
            assert!(store.has(&chunk.sha256));
            assert_eq!(store.get(&chunk.sha256).unwrap(), raw);
            // Stored gzipped.
            assert!(store.packed(&chunk.sha256).unwrap().len() < raw.len() + 64);
        }
        // The same bytes again reuse every chunk.
        let before = store.stats();
        store.put_all(&bytes).unwrap();
        assert_eq!(store.stats().reused, 2);
        assert_eq!(store.stats().written, before.written);
    }

    #[test]
    fn empty_input_has_no_chunks() {
        let home = tempfile::tempdir().unwrap();
        let mut store = ChunkStore::new(home.path());
        assert!(store.put_all(&[]).unwrap().is_empty());
    }

    #[test]
    fn corrupt_chunk_and_bad_hash_fail() {
        let home = tempfile::tempdir().unwrap();
        let mut store = ChunkStore::new(home.path().join("store"));
        let chunks = store.put_all(b"hello").unwrap();
        let path = store.chunk_path(&chunks[0].sha256).unwrap();
        fs::write(&path, b"not gzip").unwrap();
        assert!(matches!(
            store.get(&chunks[0].sha256),
            Err(Error::CorruptChunk { .. })
        ));
        assert!(matches!(
            store.get("../etc/passwd"),
            Err(Error::InvalidChunkHash(_))
        ));
    }

    #[test]
    fn default_store_follows_armory_store() {
        // Only exercise the env override: mutating the process environment in
        // parallel tests is not safe, so this test does not touch XDG/HOME.
        if std::env::var_os("ARMORY_STORE").is_some() {
            assert_eq!(
                default_store_location(),
                PathBuf::from(std::env::var_os("ARMORY_STORE").unwrap())
            );
        }
    }
}
