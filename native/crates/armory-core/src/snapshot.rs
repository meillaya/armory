//! The unkernel snapshot codec (`.build/unkernel/js/core/snapshot.ts`,
//! `encodeSnapshot` / `decodeSnapshot`).
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! "KWSNAP1\n" | u32 header length | JSON header | input bytes |
//! (u32 chunk index | 64 KiB chunk bytes)*
//! ```
//!
//! The header carries everything but the guest memory and the console input:
//! version, fingerprint, cpus, memory64, memoryBytes, freeBytes, monotonicMs,
//! consoleSize, inputBytes, chunks, disks, devices and (optionally) ttys.
//! Zero 64 KiB chunks are not written; the decoder starts from zeroed memory.
//!
//! The Rust encoder emits exactly what the JS/browser SDK decodes, and the
//! decoder reads Node-produced artifacts. `disks`, `devices` and `ttys` are
//! kept as raw JSON text so a decode/encode round trip preserves their exact
//! bytes even though this crate does not model the device state types.

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::Number;

use crate::error::{Error, Result};
use crate::util::JsNumber;

/// The snapshot magic, `KWSNAP1\n`.
pub const SNAPSHOT_MAGIC: &[u8] = b"KWSNAP1\n";

/// Bytes per snapshot memory chunk (`snapshot.ts` `CHUNK`): 64 KiB.
pub const SNAPSHOT_CHUNK: usize = 64 * 1024;

/// The only snapshot version this crate implements.
pub const SNAPSHOT_VERSION: i64 = 1;

/// A saved machine: the bytes of `KernelSnapshot` that cross the wire.
///
/// `disks`, `devices` and `ttys` are raw JSON values, because the device
/// snapshot structs are not part of this crate yet. Access them as JSON text
/// with [`Snapshot::disks_json`], [`Snapshot::devices_json`] and
/// [`Snapshot::ttys_json`].
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// Always 1.
    pub version: u32,
    /// The kernel build (`Kernel.fingerprint`); a restore refuses another.
    pub fingerprint: String,
    /// CPUs the machine had (1 when the header predates SMP snapshots).
    pub cpus: u32,
    /// Whether the guest's linear memory is 64-bit.
    pub memory64: bool,
    /// All of the kernel's memory; the pages it reported free are zero.
    pub memory: Vec<u8>,
    /// Bytes of free pages left out of `memory` (0 if none were reported).
    pub free_bytes: u64,
    /// The guest's monotonic clock at the snapshot, in milliseconds.
    pub monotonic_ms: f64,
    /// `rows << 16 | cols`, 0 = unknown.
    pub console_size: u32,
    /// Console input the guest had not read yet.
    pub input: Vec<u8>,
    disks: Box<RawValue>,
    devices: Box<RawValue>,
    ttys: Option<Box<RawValue>>,
    /// The `monotonicMs` token exactly as it was read, so a decoded snapshot
    /// re-encodes byte-for-byte. Only used while `monotonic_ms` still holds the
    /// decoded value.
    monotonic_number: Option<Number>,
}

impl Snapshot {
    /// A snapshot of a zeroed `memory` with no disks and no devices.
    ///
    /// `memory.len()` should be a whole number of 64 KiB chunks; the encoder
    /// refuses anything else, as the JS does.
    pub fn new(fingerprint: impl Into<String>, memory: Vec<u8>) -> Self {
        Self {
            version: SNAPSHOT_VERSION as u32,
            fingerprint: fingerprint.into(),
            cpus: 1,
            memory64: false,
            memory,
            free_bytes: 0,
            monotonic_ms: 0.0,
            console_size: 0,
            input: Vec::new(),
            disks: empty_array(),
            devices: empty_object(),
            ttys: None,
            monotonic_number: None,
        }
    }

    /// The `disks` header value as JSON text.
    pub fn disks_json(&self) -> &str {
        self.disks.get()
    }

    /// The `devices` header value as JSON text.
    pub fn devices_json(&self) -> &str {
        self.devices.get()
    }

    /// The `ttys` header value as JSON text, when the snapshot carries one.
    pub fn ttys_json(&self) -> Option<&str> {
        self.ttys.as_deref().map(RawValue::get)
    }

    /// Replace the `disks` header value. `json` must be valid JSON (an array
    /// in the unkernel format) and is kept verbatim.
    pub fn set_disks_json(&mut self, json: &str) -> Result<()> {
        self.disks = raw(json)?;
        Ok(())
    }

    /// Replace the `devices` header value, kept verbatim.
    pub fn set_devices_json(&mut self, json: &str) -> Result<()> {
        self.devices = raw(json)?;
        Ok(())
    }

    /// Replace the `ttys` header value, or drop it with `None`.
    pub fn set_ttys_json(&mut self, json: Option<&str>) -> Result<()> {
        self.ttys = match json {
            Some(json) => Some(raw(json)?),
            None => None,
        };
        Ok(())
    }

    /// Encode a snapshot: magic, header, input, then every non-zero 64 KiB
    /// memory chunk as a u32 index and its bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if !self.memory.len().is_multiple_of(SNAPSHOT_CHUNK) {
            return Err(Error::SnapshotMemoryAlignment);
        }
        let mut chunk_indexes = Vec::new();
        let mut chunk_data = Vec::new();
        for (index, chunk) in self
            .memory
            .as_chunks::<SNAPSHOT_CHUNK>()
            .0
            .iter()
            .enumerate()
        {
            if chunk.iter().all(|&byte| byte == 0) {
                continue;
            }
            let index = u32::try_from(index)
                .map_err(|_| Error::SnapshotMalformed("too many 64 KiB chunks".to_string()))?;
            chunk_indexes.push(index);
            chunk_data.push(chunk);
        }
        let header = EncodedHeader {
            version: self.version,
            fingerprint: &self.fingerprint,
            cpus: self.cpus,
            memory64: self.memory64,
            memory_bytes: self.memory.len() as u64,
            free_bytes: self.free_bytes,
            monotonic_ms: self.monotonic_ref(),
            console_size: self.console_size,
            input_bytes: self.input.len() as u64,
            chunks: chunk_indexes.len(),
            disks: &self.disks,
            devices: &self.devices,
            ttys: self.ttys.as_deref().filter(|raw| !is_empty_array(raw)),
        };
        let header = serde_json::to_vec(&header)?;
        let header_len = u32::try_from(header.len())
            .map_err(|_| Error::SnapshotMalformed("snapshot header is too long".to_string()))?;
        let mut out = Vec::with_capacity(
            SNAPSHOT_MAGIC.len()
                + 4
                + header.len()
                + self.input.len()
                + chunk_data.len() * (4 + SNAPSHOT_CHUNK),
        );
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&header_len.to_le_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.input);
        for (index, chunk) in chunk_indexes.into_iter().zip(chunk_data) {
            out.extend_from_slice(&index.to_le_bytes());
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }

    /// Decode a snapshot. The decoder is strict about the magic, the header and
    /// the chunk table, and ignores trailing bytes (as the JS decoder does).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SNAPSHOT_MAGIC.len() || &bytes[..SNAPSHOT_MAGIC.len()] != SNAPSHOT_MAGIC {
            return Err(Error::SnapshotMagic);
        }
        let mut at = SNAPSHOT_MAGIC.len();
        let header_len = read_u32(bytes, at)? as usize;
        at += 4;
        let header_end = at
            .checked_add(header_len)
            .ok_or_else(|| Error::SnapshotMalformed("header length overflows".to_string()))?;
        if header_end > bytes.len() {
            return Err(Error::SnapshotMalformed("truncated header".to_string()));
        }
        let header: DecodedHeader = serde_json::from_slice(&bytes[at..header_end])?;
        at = header_end;
        if header.version != SNAPSHOT_VERSION {
            return Err(Error::SnapshotVersion(header.version));
        }
        let input_bytes = usize::try_from(header.input_bytes)
            .map_err(|_| Error::SnapshotMalformed("inputBytes is too large".to_string()))?;
        let input_end = at
            .checked_add(input_bytes)
            .ok_or_else(|| Error::SnapshotMalformed("inputBytes overflows".to_string()))?;
        if input_end > bytes.len() {
            return Err(Error::SnapshotMalformed("truncated input".to_string()));
        }
        let input = bytes[at..input_end].to_vec();
        at = input_end;

        let memory_bytes = usize::try_from(header.memory_bytes)
            .map_err(|_| Error::SnapshotMalformed("memoryBytes is too large".to_string()))?;
        let mut memory = Vec::new();
        memory.try_reserve_exact(memory_bytes).map_err(|error| {
            Error::SnapshotMalformed(format!(
                "cannot allocate {memory_bytes} bytes of memory ({error})"
            ))
        })?;
        memory.resize(memory_bytes, 0);

        for _ in 0..header.chunks {
            let index = read_u32(bytes, at)?;
            at += 4;
            let start = (index as usize)
                .checked_mul(SNAPSHOT_CHUNK)
                .ok_or(Error::SnapshotChunkOutOfRange(index))?;
            let end = start
                .checked_add(SNAPSHOT_CHUNK)
                .ok_or(Error::SnapshotChunkOutOfRange(index))?;
            if end > memory.len() {
                return Err(Error::SnapshotChunkOutOfRange(index));
            }
            let chunk_end = at
                .checked_add(SNAPSHOT_CHUNK)
                .ok_or_else(|| Error::SnapshotMalformed("chunk offset overflows".to_string()))?;
            if chunk_end > bytes.len() {
                return Err(Error::SnapshotMalformed(format!(
                    "truncated chunk {index} (want {} bytes, have {})",
                    SNAPSHOT_CHUNK,
                    bytes.len().saturating_sub(at)
                )));
            }
            memory[start..end].copy_from_slice(&bytes[at..chunk_end]);
            at = chunk_end;
        }

        let cpus = decode_cpus(header.cpus.as_ref())?;
        let monotonic_ms = header
            .monotonic_ms
            .as_ref()
            .and_then(Number::as_f64)
            .unwrap_or(0.0);
        let ttys = header.ttys.filter(|raw| !is_empty_array(raw));
        Ok(Self {
            version: header.version as u32,
            fingerprint: header.fingerprint,
            cpus,
            memory64: header.memory64,
            memory,
            free_bytes: header.free_bytes,
            monotonic_ms,
            console_size: header.console_size,
            input,
            disks: header.disks,
            devices: header.devices,
            ttys,
            monotonic_number: header.monotonic_ms,
        })
    }

    fn monotonic_ref(&self) -> Monotonic<'_> {
        match &self.monotonic_number {
            Some(number) if number.as_f64() == Some(self.monotonic_ms) => Monotonic::Raw(number),
            _ => Monotonic::Value(self.monotonic_ms),
        }
    }
}

fn raw(json: &str) -> Result<Box<RawValue>> {
    RawValue::from_string(json.to_string()).map_err(Error::Json)
}

fn empty_array() -> Box<RawValue> {
    raw("[]").expect("the literal [] is valid JSON")
}

fn empty_object() -> Box<RawValue> {
    raw("{}").expect("the literal {} is valid JSON")
}

fn default_disks() -> Box<RawValue> {
    empty_array()
}

fn default_devices() -> Box<RawValue> {
    empty_object()
}

fn is_empty_array(raw: &RawValue) -> bool {
    let text = raw.get().trim();
    text == "[]"
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32> {
    let slice = bytes
        .get(at..at + 4)
        .ok_or_else(|| Error::SnapshotMalformed("truncated length".to_string()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn decode_cpus(value: Option<&Number>) -> Result<u32> {
    let Some(value) = value else {
        return Ok(1);
    };
    // `Number.isInteger(h.cpus) && h.cpus > 1 ? h.cpus : 1`.
    if let Some(number) = value.as_u64() {
        if number > 1 {
            return u32::try_from(number)
                .map_err(|_| Error::SnapshotMalformed(format!("cpus {number} is out of range")));
        }
    } else if let Some(number) = value.as_i64() {
        if number > 1 {
            return u32::try_from(number)
                .map_err(|_| Error::SnapshotMalformed(format!("cpus {number} is out of range")));
        }
    }
    Ok(1)
}

#[derive(Serialize)]
struct EncodedHeader<'a> {
    version: u32,
    fingerprint: &'a str,
    cpus: u32,
    memory64: bool,
    #[serde(rename = "memoryBytes")]
    memory_bytes: u64,
    #[serde(rename = "freeBytes")]
    free_bytes: u64,
    #[serde(rename = "monotonicMs")]
    monotonic_ms: Monotonic<'a>,
    #[serde(rename = "consoleSize")]
    console_size: u32,
    #[serde(rename = "inputBytes")]
    input_bytes: u64,
    chunks: usize,
    disks: &'a RawValue,
    devices: &'a RawValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttys: Option<&'a RawValue>,
}

enum Monotonic<'a> {
    Raw(&'a Number),
    Value(f64),
}

impl Serialize for Monotonic<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Monotonic::Raw(number) => number.serialize(serializer),
            Monotonic::Value(value) => JsNumber(*value).serialize(serializer),
        }
    }
}

#[derive(Deserialize)]
struct DecodedHeader {
    version: i64,
    fingerprint: String,
    #[serde(default)]
    cpus: Option<Number>,
    #[serde(default)]
    memory64: bool,
    #[serde(rename = "memoryBytes")]
    memory_bytes: u64,
    #[serde(default, rename = "freeBytes")]
    free_bytes: u64,
    #[serde(default, rename = "monotonicMs")]
    monotonic_ms: Option<Number>,
    #[serde(default, rename = "consoleSize")]
    console_size: u32,
    #[serde(default, rename = "inputBytes")]
    input_bytes: u64,
    #[serde(default)]
    chunks: usize,
    #[serde(default = "default_disks")]
    disks: Box<RawValue>,
    #[serde(default = "default_devices")]
    devices: Box<RawValue>,
    #[serde(default)]
    ttys: Option<Box<RawValue>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Snapshot {
        let mut memory = vec![0u8; SNAPSHOT_CHUNK * 3];
        for (index, byte) in memory[..SNAPSHOT_CHUNK].iter_mut().enumerate() {
            *byte = (index * 31 + 7) as u8;
        }
        memory[2 * SNAPSHOT_CHUNK + 8] = 0xaa;
        let mut snapshot = Snapshot::new("Linux test", memory);
        snapshot.cpus = 2;
        snapshot.free_bytes = 4096;
        snapshot.monotonic_ms = 326.885476;
        snapshot.console_size = (24 << 16) | 80;
        snapshot.input = b"ls\n".to_vec();
        snapshot.set_disks_json("[]").unwrap();
        snapshot
            .set_devices_json(r#"{"vsock":{"guestCid":3,"rxMax":32448}}"#)
            .unwrap();
        snapshot
    }

    #[test]
    fn synthetic_round_trip() {
        let snapshot = sample();
        let encoded = snapshot.encode().unwrap();
        let decoded = Snapshot::decode(&encoded).unwrap();
        assert_eq!(decoded.fingerprint, "Linux test");
        assert_eq!(decoded.cpus, 2);
        assert_eq!(decoded.memory, snapshot.memory);
        assert_eq!(decoded.input, b"ls\n");
        assert_eq!(decoded.free_bytes, 4096);
        assert!((decoded.monotonic_ms - 326.885476).abs() < 1e-12);
        assert_eq!(decoded.console_size, (24 << 16) | 80);
        assert_eq!(decoded.devices_json(), snapshot.devices_json());
        assert_eq!(decoded.encode().unwrap(), encoded);
    }

    #[test]
    fn zero_chunks_are_left_out() {
        let memory = vec![0u8; SNAPSHOT_CHUNK * 4];
        let snapshot = Snapshot::new("zero", memory);
        let encoded = snapshot.encode().unwrap();
        // Magic + length + header; no chunk bytes.
        assert!(encoded.len() < SNAPSHOT_MAGIC.len() + 4 + 512);
        let decoded = Snapshot::decode(&encoded).unwrap();
        assert_eq!(decoded.memory.len(), SNAPSHOT_CHUNK * 4);
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(matches!(
            Snapshot::decode(b"KWSNAP1\n"),
            Err(Error::SnapshotMalformed(_))
        ));
        assert!(matches!(
            Snapshot::decode(b"KWSNAP2\n"),
            Err(Error::SnapshotMagic)
        ));
        assert!(matches!(
            Snapshot::decode(b"KWSNAP1\n\xff\xff\xff\xff"),
            Err(Error::SnapshotMalformed(_))
        ));

        let mut bad_version = sample().encode().unwrap();
        // The header starts at offset 12; version is the first field.
        let needle = b"\"version\":1";
        let at = bad_version
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap();
        bad_version[at + b"\"version\":".len()] = b'2';
        assert!(matches!(
            Snapshot::decode(&bad_version),
            Err(Error::SnapshotVersion(2))
        ));

        let mut misaligned = Snapshot::new("x", vec![0u8; 123]);
        misaligned.memory[0] = 1;
        assert!(matches!(
            misaligned.encode(),
            Err(Error::SnapshotMemoryAlignment)
        ));
    }

    #[test]
    fn out_of_range_chunk_is_refused() {
        let snapshot = Snapshot::new("x", vec![1u8; SNAPSHOT_CHUNK]);
        let mut encoded = snapshot.encode().unwrap();
        let chunk_at = encoded.len() - SNAPSHOT_CHUNK - 4;
        encoded[chunk_at..chunk_at + 4].copy_from_slice(&7u32.to_le_bytes());
        assert!(matches!(
            Snapshot::decode(&encoded),
            Err(Error::SnapshotChunkOutOfRange(7))
        ));
    }

    #[test]
    fn truncation_is_refused() {
        let encoded = sample().encode().unwrap();
        for cut in [
            encoded.len() - 1,
            encoded.len() - SNAPSHOT_CHUNK,
            encoded.len() / 2,
        ] {
            assert!(Snapshot::decode(&encoded[..cut]).is_err(), "cut {cut}");
        }
    }
}
