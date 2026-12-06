//! Host side of kwvsock: the virtio-vsock transport that the guest's Linux
//! kernel exposes as AF_VSOCK, with the packets crossing five guest imports
//! instead of a virtqueue.
//!
//! # Layers
//!
//! - The **device side** is what the kernel calls: `init`, `send`, `rx_len`,
//!   `recv` and `keep`. It copies packets during the call through
//!   [`GuestMemory`], queues host-to-guest packets, and exposes exactly the
//!   return values the kernel driver checks. No import suspends.
//! - The **host side** is the other end of virtio-vsock (CID 2): listeners,
//!   host-initiated connections, the connection table, credit-based flow
//!   control, shutdown/RST and the `keep` set used after a snapshot restore.
//!
//! The kernel's `wasm_driver_vsock_send` may return `-EAGAIN`; it then keeps
//! the packet (and everything after it) and retries after the host raises
//! `WASM_IRQ_VSOCK`. [`VsockHost::guest_send`] and
//! [`VsockHost::guest_send_from`] return the same value (`0` or
//! [`VSOCK_SEND_EAGAIN`]). The host should set IRQ bit 6 between guest
//! entries whenever [`VsockHost::rx_len`] is non-zero or
//! [`VsockHost::retry_pending`] is true.
//!
//! # Wire format
//!
//! ```text
//! offset  size  field
//! 0       8     src_cid       u64 LE
//! 8       8     dst_cid       u64 LE
//! 16      4     src_port      u32 LE
//! 20      4     dst_port      u32 LE
//! 24      4     len           u32 LE (payload bytes that follow the header)
//! 28      2     type          u16 LE (1 = STREAM; the host only does STREAM)
//! 30      2     op            u16 LE (1 REQUEST, 2 RESPONSE, 3 RST,
//!                                4 SHUTDOWN, 5 RW, 6 CREDIT_UPDATE,
//!                                7 CREDIT_REQUEST)
//! 32      4     flags         u32 LE (SHUTDOWN: 1 = RCV, 2 = SEND)
//! 36      4     buf_alloc     u32 LE (receive buffer advertised by sender)
//! 40      4     fwd_cnt       u32 LE (bytes the sender's reader consumed)
//! ```
//!
//! The whole packet is the 44-byte header followed by `len` payload bytes.
//! CIDs are `u64` on the wire; the kernel and this host use `2` (host) and
//! `3` (guest).
//!
//! # Credit
//!
//! Each side advertises `buf_alloc` (its receive window) and `fwd_cnt` (the
//! bytes it has consumed) on every packet. A sender may have at most
//! `peer_buf_alloc - (tx_cnt - peer_fwd_cnt)` bytes in flight. The host
//! returns credit as the owner reads connection data ([`VsockHost::take_rx`])
//! and sends CREDIT_UPDATE when the guest's window runs low; a stalled
//! sender gets a CREDIT_REQUEST.
//!
//! # Snapshots
//!
//! Connections do not survive a restore: the kernel resets every
//! established socket for which [`VsockHost::keep`] answers 0. A 9p session
//! whose host state was restored may be adopted with
//! [`VsockHost::adopt`] and returned as kept. The device state saved in the
//! kernel snapshot is [`VsockSnapshot`] (`guestCid`, `rxMax`); the keep set
//! is host-side restore input ([`VsockRestore`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::GuestMemory;

/// The host's CID (`VMADDR_CID_HOST`).
pub const VSOCK_HOST_CID: u64 = 2;
/// The guest's CID with kwvsock (`KWVSOCK_GUEST_CID`).
pub const VSOCK_GUEST_CID: u64 = 3;
/// Size of the virtio-vsock packet header.
pub const VSOCK_HEADER_SIZE: usize = 44;

/// The only transport type the host implements.
pub const VSOCK_TYPE_STREAM: u16 = 1;
pub const VSOCK_OP_REQUEST: u16 = 1;
pub const VSOCK_OP_RESPONSE: u16 = 2;
pub const VSOCK_OP_RST: u16 = 3;
pub const VSOCK_OP_SHUTDOWN: u16 = 4;
pub const VSOCK_OP_RW: u16 = 5;
pub const VSOCK_OP_CREDIT_UPDATE: u16 = 6;
pub const VSOCK_OP_CREDIT_REQUEST: u16 = 7;

/// SHUTDOWN flag: the sender will receive no more data.
pub const VSOCK_SHUTDOWN_RCV: u32 = 1;
/// SHUTDOWN flag: the sender will send no more data.
pub const VSOCK_SHUTDOWN_SEND: u32 = 2;

/// `wasm_driver_vsock_send` return value: the packet was taken.
pub const VSOCK_SEND_OK: i32 = 0;
/// `wasm_driver_vsock_send` return value: the host cannot take the packet
/// now; the kernel keeps it queued and retries after `WASM_IRQ_VSOCK`.
pub const VSOCK_SEND_EAGAIN: i32 = -11;
/// `wasm_driver_vsock_init` return value: the host offers no vsock device.
pub const VSOCK_INIT_ENODEV: i32 = -19;

/// First host-side ("local") port used by [`VsockHost::connect`].
pub const FIRST_HOST_PORT: u32 = 49152;

/// Host-side error code, named like the JavaScript SDK's `VsockError.code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VsockErrorCode {
    /// `EINVAL`: a bad port, flags or state.
    Invalid,
    /// `EPROTO`: a malformed frame or an unexpected packet.
    Protocol,
    /// `EADDRINUSE`: the listener or connection already exists.
    AddrInUse,
    /// `ECONNREFUSED`: the guest reset a connect request.
    ConnectionRefused,
    /// `ETIMEDOUT`: no answer within the connect timeout.
    TimedOut,
    /// `ECONNABORTED`: the kernel exited (or the host aborted a connect).
    ConnectionAborted,
    /// `ECONNRESET`: the peer reset the connection.
    ConnectionReset,
    /// `EPIPE`: the connection cannot carry writes any more.
    BrokenPipe,
    /// `ENODEV`: the host has no vsock device.
    NoDevice,
    /// `ENOTCONN`: the connection is unknown or no longer open.
    NotConnected,
    /// `ENOBUFS`: the host queue is full.
    QueueFull,
    /// `EMSGSIZE`: a packet larger than the device limit.
    PacketTooLarge,
}

impl VsockErrorCode {
    /// The errno name (what the JavaScript host puts in `error.code`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "EINVAL",
            Self::Protocol => "EPROTO",
            Self::AddrInUse => "EADDRINUSE",
            Self::ConnectionRefused => "ECONNREFUSED",
            Self::TimedOut => "ETIMEDOUT",
            Self::ConnectionAborted => "ECONNABORTED",
            Self::ConnectionReset => "ECONNRESET",
            Self::BrokenPipe => "EPIPE",
            Self::NoDevice => "ENODEV",
            Self::NotConnected => "ENOTCONN",
            Self::QueueFull => "ENOBUFS",
            Self::PacketTooLarge => "EMSGSIZE",
        }
    }

    /// The Linux errno number (convenience for logs; the imports use their
    /// own constants and never the positive errno).
    pub const fn errno(self) -> i32 {
        match self {
            Self::Invalid => 22,
            Self::Protocol => 71,
            Self::AddrInUse => 98,
            Self::ConnectionRefused => 111,
            Self::TimedOut => 110,
            Self::ConnectionAborted => 103,
            Self::ConnectionReset => 104,
            Self::BrokenPipe => 32,
            Self::NoDevice => 19,
            Self::NotConnected => 107,
            Self::QueueFull => 105,
            Self::PacketTooLarge => 90,
        }
    }
}

/// A host-side vsock operation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockError {
    /// The errno-style code.
    pub code: VsockErrorCode,
    /// Human-readable detail.
    pub message: String,
}

impl VsockError {
    /// Build an error.
    pub fn new(code: VsockErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// The errno name.
    pub const fn code(&self) -> VsockErrorCode {
        self.code
    }
}

impl fmt::Display for VsockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vsock: {}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for VsockError {}

/// The virtio-vsock packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VsockHeader {
    /// Source CID.
    pub src_cid: u64,
    /// Destination CID.
    pub dst_cid: u64,
    /// Source port.
    pub src_port: u32,
    /// Destination port.
    pub dst_port: u32,
    /// Payload length (the bytes after the header).
    pub len: u32,
    /// Packet type (`type` on the wire); only [`VSOCK_TYPE_STREAM`].
    pub kind: u16,
    /// Operation.
    pub op: u16,
    /// Operation flags (SHUTDOWN's RCV/SEND bits).
    pub flags: u32,
    /// Receive buffer advertised by the sender.
    pub buf_alloc: u32,
    /// Bytes the sender's reader has consumed.
    pub fwd_cnt: u32,
}

impl VsockHeader {
    /// Decode a 44-byte header from the start of `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, VsockError> {
        if bytes.len() < VSOCK_HEADER_SIZE {
            return Err(VsockError::new(
                VsockErrorCode::Invalid,
                format!(
                    "packet is {} bytes, shorter than the {VSOCK_HEADER_SIZE}-byte header",
                    bytes.len()
                ),
            ));
        }
        Ok(Self {
            src_cid: u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")),
            dst_cid: u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")),
            src_port: u32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes")),
            dst_port: u32::from_le_bytes(bytes[20..24].try_into().expect("4 bytes")),
            len: u32::from_le_bytes(bytes[24..28].try_into().expect("4 bytes")),
            kind: u16::from_le_bytes(bytes[28..30].try_into().expect("2 bytes")),
            op: u16::from_le_bytes(bytes[30..32].try_into().expect("2 bytes")),
            flags: u32::from_le_bytes(bytes[32..36].try_into().expect("4 bytes")),
            buf_alloc: u32::from_le_bytes(bytes[36..40].try_into().expect("4 bytes")),
            fwd_cnt: u32::from_le_bytes(bytes[40..44].try_into().expect("4 bytes")),
        })
    }

    /// Encode the header (without payload).
    pub fn encode(&self) -> [u8; VSOCK_HEADER_SIZE] {
        let mut out = [0u8; VSOCK_HEADER_SIZE];
        out[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        out[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        out[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        out[24..28].copy_from_slice(&self.len.to_le_bytes());
        out[28..30].copy_from_slice(&self.kind.to_le_bytes());
        out[30..32].copy_from_slice(&self.op.to_le_bytes());
        out[32..36].copy_from_slice(&self.flags.to_le_bytes());
        out[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        out[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        out
    }

    /// Encode the header plus `payload`, setting `len` to the payload size.
    pub fn encode_packet(&self, payload: &[u8]) -> Vec<u8> {
        let mut header = *self;
        header.len = payload.len() as u32;
        let mut out = Vec::with_capacity(VSOCK_HEADER_SIZE + payload.len());
        out.extend_from_slice(&header.encode());
        out.extend_from_slice(payload);
        out
    }

    /// Parse a whole packet, checking that the declared length matches.
    ///
    /// The returned payload is a subslice of `packet`.
    pub fn parse(packet: &[u8]) -> Result<(Self, &[u8]), VsockError> {
        let header = Self::decode(packet)?;
        let actual = packet.len() - VSOCK_HEADER_SIZE;
        if header.len as usize != actual {
            return Err(VsockError::new(
                VsockErrorCode::Protocol,
                format!(
                    "header says {} payload bytes, packet carries {actual}",
                    header.len
                ),
            ));
        }
        Ok((header, &packet[VSOCK_HEADER_SIZE..]))
    }
}

/// Identifies one host-side connection.
///
/// `local_port` is the host's port (the listener's port for accepted
/// connections, or the ephemeral port [`VsockHost::connect`] picked);
/// `remote_port` is the guest's port. Incoming packets have
/// `dst_port == local_port` and `src_port == remote_port`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ConnKey {
    /// The host's port.
    pub local_port: u32,
    /// The guest's port.
    pub remote_port: u32,
}

impl ConnKey {
    /// Build a connection key.
    pub const fn new(local_port: u32, remote_port: u32) -> Self {
        Self {
            local_port,
            remote_port,
        }
    }

    /// The key the kernel asks about: `wasm_driver_vsock_keep(guest_port,
    /// host_port)`.
    pub const fn keep_key(self) -> KeepKey {
        KeepKey {
            guest_port: self.remote_port,
            host_port: self.local_port,
        }
    }
}

/// One entry of the `keep` set: `(guest port, host port)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeepKey {
    /// The guest's (local) port.
    pub guest_port: u32,
    /// The host's port.
    pub host_port: u32,
}

impl KeepKey {
    /// Build a keep key.
    pub const fn new(guest_port: u32, host_port: u32) -> Self {
        Self {
            guest_port,
            host_port,
        }
    }
}

/// A connection's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConnState {
    /// A host-initiated connection waiting for RESPONSE.
    Connecting,
    /// Both sides established.
    Established,
    /// The host shut both directions down; waiting for the guest's RST.
    Closing,
    /// Gone (reset, refused, timed out, or restored). Buffered received data
    /// may still be read until [`VsockHost::reap_closed`].
    Closed,
}

/// How a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VsockClose {
    /// Both sides shut down in an orderly way.
    Closed,
    /// Either side sent RST.
    Reset,
    /// The guest refused a connect request.
    Refused,
    /// A host-initiated connect got no answer in time.
    TimedOut,
    /// The host aborted the connect.
    Aborted,
    /// The kernel exited.
    KernelExited,
    /// A snapshot was restored; the old connection is gone.
    Restored,
}

/// Why a snapshot cannot be taken now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VsockBlocker {
    /// The host has no vsock device configured.
    NoDevice,
    /// The kernel never called `wasm_driver_vsock_init`.
    NotProbed,
    /// The kernel exited.
    DeviceDown,
    /// Host-to-guest packets are still queued; wait for the guest to take
    /// them (they are not part of the snapshot).
    PacketsQueued(usize),
}

impl fmt::Display for VsockBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDevice => write!(f, "no vsock device"),
            Self::NotProbed => write!(f, "the vsock driver did not start"),
            Self::DeviceDown => write!(f, "the kernel exited"),
            Self::PacketsQueued(n) => write!(f, "{n} vsock packets queued"),
        }
    }
}

/// Device state saved in a kernel snapshot (`devices.vsock`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VsockSnapshot {
    /// The guest CID from the kernel's init call.
    #[serde(rename = "guestCid")]
    pub guest_cid: u32,
    /// The largest packet (header and payload) the guest takes.
    #[serde(rename = "rxMax")]
    pub rx_max: u32,
}

/// Host state needed to restore a vsock device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VsockRestore {
    /// `guestCid` / `rxMax` from the snapshot.
    pub device: VsockSnapshot,
    /// Connections the new host has taken over (9p mounts only in the JS
    /// host). The kernel calls `keep(guest_port, host_port)` for every
    /// established socket and resets the rest.
    #[serde(default)]
    pub keep: BTreeSet<KeepKey>,
}

/// Credit counters of an adopted connection, mirroring the JS
/// `VsockConnSnapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VsockConnSnapshot {
    /// The host's port.
    pub local_port: u32,
    /// The guest's port.
    pub remote_port: u32,
    /// Bytes received from the guest.
    pub rx_cnt: u32,
    /// Bytes the host's reader consumed.
    pub fwd_cnt: u32,
    /// The `fwd_cnt` value last put in a packet.
    pub sent_fwd: u32,
    /// The guest's receive window.
    pub peer_buf_alloc: u32,
    /// The guest's consumed count.
    pub peer_fwd_cnt: u32,
    /// Bytes sent to the guest.
    pub tx_cnt: u32,
}

/// Protocol counters, matching the JS `VsockDeviceStats` and `VsockStats`
/// where they overlap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VsockStats {
    /// Packets received from the guest.
    pub from_guest: u64,
    /// Bytes received from the guest (headers included).
    pub from_guest_bytes: u64,
    /// Packets taken by the guest through `recv`.
    pub to_guest: u64,
    /// Bytes taken by the guest (headers included).
    pub to_guest_bytes: u64,
    /// Guest packets refused with `-EAGAIN`.
    pub send_refused: u64,
    /// Host-initiated connections established.
    pub connected: u64,
    /// Guest-initiated connections accepted.
    pub accepted: u64,
    /// Guest connection requests refused (no listener, backlog full or too
    /// many connections).
    pub conn_refused: u64,
    /// Connections reset by either side.
    pub resets: u64,
    /// Payload bytes received from the guest.
    pub bytes_in: u64,
    /// Payload bytes sent to the guest.
    pub bytes_out: u64,
    /// Packets or operations that broke the protocol.
    pub violations: u64,
    /// Packets dropped because host memory could not be read/written or an
    /// internal queue was full.
    pub dropped: u64,
}

/// Host vsock configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockConfig {
    /// Offer the device; when false `init` returns [`VSOCK_INIT_ENODEV`].
    pub enabled: bool,
    /// The host's CID.
    pub host_cid: u64,
    /// Per-connection receive window (the credit given to the guest).
    /// Clamped to at least 4096.
    pub buffer_size: u32,
    /// Payload per host-to-guest packet before `rx_max` is known.
    pub initial_max_payload: u32,
    /// Payload per host-to-guest packet after init, at most this.
    pub max_payload_cap: u32,
    /// Host-to-guest device queue: maximum queued packets.
    pub max_queued_packets: usize,
    /// Host-to-guest device queue: maximum queued bytes.
    pub max_queued_bytes: usize,
    /// Host connection table limit.
    pub max_connections: usize,
    /// Listener pending queue limit (the JS host's BACKLOG).
    pub backlog: usize,
    /// Host write queue per connection before `write` returns `ENOBUFS`.
    pub max_tx_queue_bytes: usize,
    /// A host-initiated connect that gets no answer within this many ms is
    /// reset.
    pub connect_timeout_ms: u64,
    /// After both directions shut down, how long to wait for the guest's RST
    /// before resetting.
    pub close_timeout_ms: u64,
    /// While a sender is stalled on credit, how often to ask again.
    pub credit_retry_ms: u64,
    /// Safety limit for one guest-to-host packet copied through
    /// `wasm_driver_vsock_send` (the kernel's own skbs are much smaller).
    pub max_guest_packet: usize,
}

impl Default for VsockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            host_cid: VSOCK_HOST_CID,
            buffer_size: 256 * 1024,
            initial_max_payload: 16 * 1024,
            max_payload_cap: 65536,
            max_queued_packets: 8192,
            max_queued_bytes: 16 * 1024 * 1024,
            max_connections: 1024,
            backlog: 128,
            max_tx_queue_bytes: 4 * 1024 * 1024,
            connect_timeout_ms: 10_000,
            close_timeout_ms: 8_000,
            credit_retry_ms: 500,
            max_guest_packet: 1024 * 1024,
        }
    }
}

/// One event for the host's event loop / the kwtty layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VsockEvent {
    /// The kernel's driver started with these values.
    DeviceReady {
        /// Guest CID.
        guest_cid: u32,
        /// Largest packet the guest accepts.
        rx_max: u32,
    },
    /// A host-initiated connect completed.
    Connected {
        /// The connection.
        conn: ConnKey,
    },
    /// A host-initiated connect failed.
    ConnectFailed {
        /// The connection.
        conn: ConnKey,
        /// Why.
        error: VsockError,
    },
    /// A guest connection arrived and is waiting in a listener.
    Accepted {
        /// The listener's port.
        listener: u32,
        /// The new connection.
        conn: ConnKey,
    },
    /// New received bytes are available (`take_rx`).
    Data {
        /// The connection.
        conn: ConnKey,
        /// New bytes.
        len: usize,
    },
    /// The guest sent SHUTDOWN.
    Shutdown {
        /// The connection.
        conn: ConnKey,
        /// The guest will receive no more (host writes fail).
        recv: bool,
        /// The guest will send no more (host reads end).
        send: bool,
    },
    /// The connection ended. Its buffered received bytes remain readable
    /// until `reap_closed`.
    Closed {
        /// The connection.
        conn: ConnKey,
        /// How.
        how: VsockClose,
    },
    /// An adopted connection (9p restore).
    Adopted {
        /// The connection.
        conn: ConnKey,
    },
}

#[derive(Debug)]
struct Listener {
    pending: VecDeque<ConnKey>,
}

#[derive(Debug, Clone)]
struct Connection {
    key: ConnKey,
    state: ConnState,
    buffer_size: u32,
    connect_deadline_ms: Option<u64>,
    rx: VecDeque<u8>,
    rx_bytes: usize,
    rx_cnt: u32,
    fwd_cnt: u32,
    sent_fwd: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    tx: VecDeque<u8>,
    tx_bytes: usize,
    peer_shut_send: bool,
    peer_shut_rcv: bool,
    shut_sent: u32,
    shut_wanted: u32,
    close_wanted: bool,
    close_reason: Option<VsockClose>,
    close_deadline_ms: Option<u64>,
    credit_requested: bool,
    credit_request_at_ms: Option<u64>,
}

impl Connection {
    fn new(
        key: ConnKey,
        state: ConnState,
        buffer_size: u32,
        connect_deadline_ms: Option<u64>,
    ) -> Self {
        Self {
            key,
            state,
            buffer_size: buffer_size.max(4096),
            connect_deadline_ms,
            rx: VecDeque::new(),
            rx_bytes: 0,
            rx_cnt: 0,
            fwd_cnt: 0,
            sent_fwd: 0,
            peer_buf_alloc: 0,
            peer_fwd_cnt: 0,
            tx_cnt: 0,
            tx: VecDeque::new(),
            tx_bytes: 0,
            peer_shut_send: false,
            peer_shut_rcv: false,
            shut_sent: 0,
            shut_wanted: 0,
            close_wanted: false,
            close_reason: None,
            close_deadline_ms: None,
            credit_requested: false,
            credit_request_at_ms: None,
        }
    }

    /// Bytes the guest can still take.
    fn peer_credit(&self) -> i64 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc as i64 - in_flight as i64
    }
}

/// The host-side vsock device and protocol.
#[derive(Debug)]
pub struct VsockHost {
    config: VsockConfig,
    enabled: bool,
    probed: bool,
    guest_cid: u32,
    rx_max: u32,
    max_payload: u32,
    down: Option<String>,
    rx: VecDeque<Vec<u8>>,
    rx_bytes: usize,
    keep: BTreeSet<KeepKey>,
    listeners: BTreeMap<u32, Listener>,
    conns: BTreeMap<ConnKey, Connection>,
    events: VecDeque<VsockEvent>,
    next_local_port: u32,
    stats: VsockStats,
    refuse_send: bool,
    retry_pending: bool,
    restored: bool,
}

impl Default for VsockHost {
    fn default() -> Self {
        Self::new()
    }
}

impl VsockHost {
    /// A host with the default configuration (device enabled).
    pub fn new() -> Self {
        Self::with_config(VsockConfig::default())
    }

    /// A host with explicit configuration.
    pub fn with_config(config: VsockConfig) -> Self {
        let guest_cid = u32::try_from(VSOCK_GUEST_CID).unwrap_or(3);
        Self {
            enabled: config.enabled,
            max_payload: config.initial_max_payload,
            config,
            probed: false,
            guest_cid,
            rx_max: 0,
            down: None,
            rx: VecDeque::new(),
            rx_bytes: 0,
            keep: BTreeSet::new(),
            listeners: BTreeMap::new(),
            conns: BTreeMap::new(),
            events: VecDeque::new(),
            next_local_port: FIRST_HOST_PORT,
            stats: VsockStats::default(),
            refuse_send: false,
            retry_pending: false,
            restored: false,
        }
    }

    /// The configuration.
    pub fn config(&self) -> &VsockConfig {
        &self.config
    }

    /// Is the device configured (the host offers it)?
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Did the kernel call `wasm_driver_vsock_init`?
    pub fn probed(&self) -> bool {
        self.probed
    }

    /// Is this host instance able to serve vsock (enabled, initialized and
    /// not shut down)?
    pub fn device_ready(&self) -> bool {
        self.enabled && self.probed && self.down.is_none()
    }

    /// The guest CID (the kernel's value, or 3 before init).
    pub fn guest_cid(&self) -> u32 {
        self.guest_cid
    }

    /// The largest packet the guest accepts (0 before init).
    pub fn rx_max(&self) -> u32 {
        self.rx_max
    }

    /// The largest payload the host puts in one host-to-guest packet.
    pub fn max_payload(&self) -> u32 {
        self.max_payload
    }

    /// Snapshot presence: true when the host should write `devices.vsock`.
    pub fn present(&self) -> bool {
        self.enabled
    }

    /// The protocol counters.
    pub fn stats(&self) -> &VsockStats {
        &self.stats
    }

    /// Why the kernel stopped the device, if it did.
    pub fn down_reason(&self) -> Option<&str> {
        self.down.as_deref()
    }

    /// The host set of connections the kernel keeps after a restore.
    pub fn keep_set(&self) -> &BTreeSet<KeepKey> {
        &self.keep
    }

    /// Replace the keep set (host restore; 9p connections only).
    pub fn set_keep(&mut self, keep: impl IntoIterator<Item = KeepKey>) {
        self.keep = keep.into_iter().collect();
    }

    /// Add one kept connection.
    pub fn keep_connection(&mut self, conn: ConnKey) {
        self.keep.insert(conn.keep_key());
    }

    /// The `wasm_driver_vsock_keep(guest_port, host_port)` import: 1 when the
    /// kernel should keep the established connection, 0 to reset it.
    pub fn keep(&self, guest_port: u32, host_port: u32) -> i32 {
        i32::from(self.keep.contains(&KeepKey::new(guest_port, host_port)))
    }

    /// The `wasm_driver_vsock_init(guest_cid, rx_max)` import.
    ///
    /// Returns 0 when the device is offered, or [`VSOCK_INIT_ENODEV`] when
    /// the host has none. The call always records the probe, even when the
    /// device is disabled, matching the JavaScript host.
    pub fn init(&mut self, guest_cid: u32, rx_max: u32) -> i32 {
        self.probed = true;
        if !self.enabled {
            return VSOCK_INIT_ENODEV;
        }
        self.guest_cid = guest_cid;
        self.rx_max = rx_max;
        if rx_max > VSOCK_HEADER_SIZE as u32 {
            self.max_payload = (rx_max - VSOCK_HEADER_SIZE as u32).min(self.config.max_payload_cap);
        } else {
            self.max_payload = 0;
        }
        self.events
            .push_back(VsockEvent::DeviceReady { guest_cid, rx_max });
        VSOCK_SEND_OK
    }

    /// The `wasm_driver_vsock_send(hdr, data, len)` import, reading the
    /// header and payload from guest memory.
    ///
    /// Returns [`VSOCK_SEND_OK`] when the packet was taken, or
    /// [`VSOCK_SEND_EAGAIN`] when the host cannot take it now. A malformed
    /// call is counted as a violation and consumed (returns 0), mirroring
    /// the JavaScript host, so it cannot wedge the guest's retry loop.
    pub fn guest_send_from<G: GuestMemory + ?Sized>(
        &mut self,
        memory: &G,
        header_offset: u32,
        data_offset: u32,
        len: u32,
    ) -> i32 {
        if !self.enabled || self.down.is_some() {
            self.stats.dropped += 1;
            return VSOCK_SEND_OK;
        }
        if !self.room_for_reply() || self.refuse_send {
            self.stats.send_refused += 1;
            self.retry_pending = true;
            return VSOCK_SEND_EAGAIN;
        }
        let mut header = [0u8; VSOCK_HEADER_SIZE];
        if !memory.read(header_offset, &mut header) {
            self.stats.violations += 1;
            return VSOCK_SEND_OK;
        }
        let n = len as usize;
        if n > self.config.max_guest_packet {
            self.stats.violations += 1;
            return VSOCK_SEND_OK;
        }
        let mut payload = vec![0u8; n];
        if n != 0 && !memory.read(data_offset, &mut payload) {
            self.stats.violations += 1;
            return VSOCK_SEND_OK;
        }
        let mut packet = Vec::with_capacity(VSOCK_HEADER_SIZE + n);
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&payload);
        self.guest_send(&packet)
    }

    /// Feed one whole guest-to-host packet (header and payload) to the
    /// protocol. This is the part of the `send` import after the copy; it is
    /// also the test entry point.
    pub fn guest_send(&mut self, packet: &[u8]) -> i32 {
        if !self.enabled || self.down.is_some() {
            self.stats.dropped += 1;
            return VSOCK_SEND_OK;
        }
        if !self.room_for_reply() || self.refuse_send {
            self.stats.send_refused += 1;
            self.retry_pending = true;
            return VSOCK_SEND_EAGAIN;
        }
        self.stats.from_guest += 1;
        self.stats.from_guest_bytes += packet.len() as u64;
        match VsockHeader::parse(packet) {
            Ok((header, payload)) => {
                self.handle_guest_packet(header, payload);
                self.retry_pending = false;
                VSOCK_SEND_OK
            }
            Err(_) => {
                self.stats.violations += 1;
                VSOCK_SEND_OK
            }
        }
    }

    /// `wasm_driver_vsock_rx_len()`: size (header and payload) of the next
    /// host-to-guest packet, or 0.
    pub fn rx_len(&self) -> u32 {
        if self.down.is_some() {
            return 0;
        }
        self.rx.front().map_or(0, |p| p.len() as u32)
    }

    /// `wasm_driver_vsock_recv(buf, max)`: copy the next packet into guest
    /// memory at `dst` (at most `max` bytes), dequeue it and return its full
    /// size. `dst == None` or `max == 0` drops the packet (the kernel's
    /// `NULL` drop call). Returns 0 when the queue is empty.
    pub fn recv_into<G: GuestMemory + ?Sized>(
        &mut self,
        memory: &mut G,
        dst: Option<u32>,
        max: u32,
    ) -> i32 {
        let Some(packet) = self.rx.front() else {
            return 0;
        };
        let len = packet.len();
        let copy = dst.filter(|_| max != 0).map(|offset| {
            let n = (max as usize).min(len);
            (offset, n)
        });
        if let Some((offset, n)) = copy {
            if n != 0 && !memory.write(offset, &packet[..n]) {
                self.stats.violations += 1;
                return 0;
            }
        }
        self.rx.pop_front();
        self.rx_bytes -= len;
        if copy.is_some() {
            self.stats.to_guest += 1;
            self.stats.to_guest_bytes += len as u64;
        } else {
            self.stats.dropped += 1;
        }
        len as i32
    }

    /// Dequeue the next host-to-guest packet as an owned buffer (a
    /// convenience for tests and for a host that performs the copy itself).
    pub fn recv_packet(&mut self) -> Option<Vec<u8>> {
        let packet = self.rx.pop_front()?;
        self.rx_bytes -= packet.len();
        self.stats.to_guest += 1;
        self.stats.to_guest_bytes += packet.len() as u64;
        Some(packet)
    }

    /// Queue a whole host-to-guest packet. `rx_len`/`recv` hand it to the
    /// guest; the caller must arrange `WASM_IRQ_VSOCK`.
    pub fn deliver(&mut self, packet: Vec<u8>) -> Result<(), VsockError> {
        if !self.enabled {
            return Err(VsockError::new(
                VsockErrorCode::NoDevice,
                "the host has no vsock device",
            ));
        }
        if self.down.is_some() {
            return Err(VsockError::new(
                VsockErrorCode::ConnectionAborted,
                "the kernel exited",
            ));
        }
        if self.probed && packet.len() > self.rx_max as usize {
            return Err(VsockError::new(
                VsockErrorCode::PacketTooLarge,
                format!(
                    "packet is {} bytes; the guest takes at most {}",
                    packet.len(),
                    self.rx_max
                ),
            ));
        }
        if self.rx.len() >= self.config.max_queued_packets
            || self.rx_bytes + packet.len() > self.config.max_queued_bytes
        {
            return Err(VsockError::new(
                VsockErrorCode::QueueFull,
                "the host-to-guest vsock queue is full",
            ));
        }
        self.rx_bytes += packet.len();
        self.rx.push_back(packet);
        Ok(())
    }

    /// Is a host-to-guest packet queued (the host should raise IRQ 6)?
    pub fn needs_irq(&self) -> bool {
        !self.rx.is_empty() || self.retry_pending
    }

    /// True after a guest `send` was refused with `-EAGAIN`; the host must
    /// raise `WASM_IRQ_VSOCK` so the kernel retries. Cleared by the next
    /// successful guest send.
    pub fn retry_pending(&self) -> bool {
        self.retry_pending
    }

    /// Test hook / flow-control override: refuse every guest `send` with
    /// `-EAGAIN` until cleared.
    pub fn set_refuse_send(&mut self, refuse: bool) {
        self.refuse_send = refuse;
    }

    /// The number of queued host-to-guest packets.
    pub fn queued_packets(&self) -> usize {
        self.rx.len()
    }

    /// The number of queued host-to-guest bytes.
    pub fn queued_bytes(&self) -> usize {
        self.rx_bytes
    }

    /// Port validation shared by listeners and connects: 0 to 2^32 - 2.
    pub fn valid_port(port: u32) -> bool {
        port < u32::MAX
    }

    /// Start accepting guest connections to host `port`.
    pub fn listen(&mut self, port: u32) -> Result<(), VsockError> {
        if !Self::valid_port(port) {
            return Err(VsockError::new(
                VsockErrorCode::Invalid,
                format!("vsock port {port}: not a port (0 to 2^32 - 2)"),
            ));
        }
        if !self.enabled {
            return Err(VsockError::new(
                VsockErrorCode::NoDevice,
                "the host has no vsock device",
            ));
        }
        if let Some(reason) = &self.down {
            return Err(VsockError::new(
                VsockErrorCode::ConnectionAborted,
                reason.clone(),
            ));
        }
        if self.listeners.contains_key(&port) {
            return Err(VsockError::new(
                VsockErrorCode::AddrInUse,
                format!("vsock port {port} is already listening"),
            ));
        }
        self.listeners.insert(
            port,
            Listener {
                pending: VecDeque::new(),
            },
        );
        Ok(())
    }

    /// Stop listening; connections waiting in the listener are reset.
    pub fn unlisten(&mut self, port: u32) {
        let Some(listener) = self.listeners.remove(&port) else {
            return;
        };
        for conn in listener.pending {
            self.reset(conn);
        }
    }

    /// Has a listener on `port`?
    pub fn is_listening(&self, port: u32) -> bool {
        self.listeners.contains_key(&port)
    }

    /// The listener ports, ascending.
    pub fn listener_ports(&self) -> impl Iterator<Item = u32> + '_ {
        self.listeners.keys().copied()
    }

    /// Take the next accepted connection on `port` (guest-initiated).
    pub fn accept(&mut self, port: u32) -> Option<ConnKey> {
        self.listeners.get_mut(&port)?.pending.pop_front()
    }

    /// Number of connections waiting in the listener's accept queue.
    pub fn pending_connections(&self, port: u32) -> usize {
        self.listeners
            .get(&port)
            .map_or(0, |listener| listener.pending.len())
    }

    /// Connect to a listener in the guest (guest port `guest_port`).
    ///
    /// Returns as soon as REQUEST is queued; completion arrives as
    /// [`VsockEvent::Connected`] or [`VsockEvent::ConnectFailed`], and
    /// [`VsockHost::poll`] applies the connect timeout.
    pub fn connect(&mut self, guest_port: u32, now_ms: u64) -> Result<ConnKey, VsockError> {
        self.connect_with_timeout(guest_port, self.config.connect_timeout_ms, now_ms)
    }

    /// [`VsockHost::connect`] with an explicit timeout.
    pub fn connect_with_timeout(
        &mut self,
        guest_port: u32,
        timeout_ms: u64,
        now_ms: u64,
    ) -> Result<ConnKey, VsockError> {
        if !Self::valid_port(guest_port) {
            return Err(VsockError::new(
                VsockErrorCode::Invalid,
                format!("vsock port {guest_port}: not a port (0 to 2^32 - 2)"),
            ));
        }
        if !self.enabled {
            return Err(VsockError::new(
                VsockErrorCode::NoDevice,
                "the host has no vsock device",
            ));
        }
        if let Some(reason) = &self.down {
            return Err(VsockError::new(
                VsockErrorCode::ConnectionAborted,
                reason.clone(),
            ));
        }
        if self.conns.len() >= self.config.max_connections {
            return Err(VsockError::new(
                VsockErrorCode::QueueFull,
                "the host connection table is full",
            ));
        }
        let local_port = self.next_local_port(guest_port);
        let key = ConnKey::new(local_port, guest_port);
        let deadline = now_ms.saturating_add(timeout_ms);
        let conn = Connection::new(
            key,
            ConnState::Connecting,
            self.config.buffer_size,
            Some(deadline),
        );
        self.conns.insert(key, conn);
        if let Err(error) = self.send_conn_packet(key, VSOCK_OP_REQUEST, 0, &[]) {
            self.conns.remove(&key);
            return Err(error);
        }
        Ok(key)
    }

    fn next_local_port(&mut self, guest_port: u32) -> u32 {
        loop {
            let local = self.next_local_port;
            self.next_local_port = if local >= u32::MAX - 1 {
                FIRST_HOST_PORT
            } else {
                local + 1
            };
            let key = ConnKey::new(local, guest_port);
            if !self.listeners.contains_key(&local) && !self.conns.contains_key(&key) {
                return local;
            }
        }
    }

    /// The connection's current state.
    pub fn connection_state(&self, conn: ConnKey) -> Option<ConnState> {
        self.conns.get(&conn).map(|c| c.state)
    }

    /// Bytes received from the guest and not yet taken by the host.
    pub fn rx_available(&self, conn: ConnKey) -> usize {
        self.conns.get(&conn).map_or(0, |c| c.rx_bytes)
    }

    /// Bytes queued by the host and not yet sent (credit/queue limited).
    pub fn tx_pending(&self, conn: ConnKey) -> usize {
        self.conns.get(&conn).map_or(0, |c| c.tx_bytes)
    }

    /// Is the connection closed (or unknown)?
    pub fn is_closed(&self, conn: ConnKey) -> bool {
        self.conns
            .get(&conn)
            .is_none_or(|c| c.state == ConnState::Closed)
    }

    /// Take up to `max` received bytes, returning guest credit for them.
    ///
    /// This is the host reader's side of the flow control: while the reader
    /// does not call it, the guest eventually blocks on its send window.
    pub fn take_rx(&mut self, conn: ConnKey, max: usize) -> Vec<u8> {
        let out = {
            let Some(c) = self.conns.get_mut(&conn) else {
                return Vec::new();
            };
            let n = max.min(c.rx_bytes);
            if n == 0 {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                out.push(c.rx.pop_front().expect("rx_bytes says there is data"));
            }
            c.rx_bytes -= n;
            c.fwd_cnt = c.fwd_cnt.wrapping_add(n as u32);
            out
        };
        let should_update = self.should_send_credit_update(conn);
        if should_update {
            let _ = self.send_conn_packet(conn, VSOCK_OP_CREDIT_UPDATE, 0, &[]);
        }
        out
    }

    /// Queue bytes for the guest. The data is copied into the connection's
    /// write queue; `flush` sends what the guest's credit allows. An empty
    /// slice is a no-op.
    pub fn write(&mut self, conn: ConnKey, data: &[u8]) -> Result<(), VsockError> {
        let Some(c) = self.conns.get_mut(&conn) else {
            return Err(VsockError::new(
                VsockErrorCode::NotConnected,
                "no such vsock connection",
            ));
        };
        if c.state == ConnState::Closed {
            return Err(VsockError::new(
                VsockErrorCode::BrokenPipe,
                "the connection is closed",
            ));
        }
        if c.state == ConnState::Closing
            || c.close_wanted
            || c.peer_shut_rcv
            || c.shut_sent & VSOCK_SHUTDOWN_SEND != 0
        {
            return Err(VsockError::new(
                VsockErrorCode::BrokenPipe,
                "the connection cannot carry writes",
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        if c.tx_bytes + data.len() > self.config.max_tx_queue_bytes {
            return Err(VsockError::new(
                VsockErrorCode::QueueFull,
                "the connection write queue is full",
            ));
        }
        c.tx.extend(data.iter().copied());
        c.tx_bytes += data.len();
        self.flush_connection(conn);
        Ok(())
    }

    /// Half-close or full-close the host's sending/receiving side.
    pub fn shutdown_connection(&mut self, conn: ConnKey, flags: u32) -> Result<(), VsockError> {
        if flags & !(VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND) != 0 || flags == 0 {
            return Err(VsockError::new(
                VsockErrorCode::Invalid,
                format!("bad shutdown flags {flags}"),
            ));
        }
        let Some(c) = self.conns.get(&conn) else {
            return Err(VsockError::new(
                VsockErrorCode::NotConnected,
                "no such vsock connection",
            ));
        };
        if c.state != ConnState::Established {
            return Ok(());
        }
        if flags & VSOCK_SHUTDOWN_SEND != 0 && !c.tx.is_empty() {
            if let Some(c) = self.conns.get_mut(&conn) {
                c.shut_wanted |= flags;
            }
            self.flush_connection(conn);
            return Ok(());
        }
        self.send_shutdown(conn, flags);
        Ok(())
    }

    /// Graceful close: what was written is flushed, then both directions
    /// shut down. The connection is reset if the guest does not answer
    /// within the close timeout (checked by [`VsockHost::poll`]).
    pub fn close(&mut self, conn: ConnKey) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        if c.state == ConnState::Closed || c.state == ConnState::Closing {
            return;
        }
        if c.state == ConnState::Connecting {
            self.finish_connection(conn, VsockClose::Aborted, true, false);
            return;
        }
        {
            let c = self.conns.get_mut(&conn).expect("checked above");
            let n = c.rx_bytes;
            c.rx.clear();
            c.rx_bytes = 0;
            c.fwd_cnt = c.fwd_cnt.wrapping_add(n as u32);
            c.close_wanted = true;
            c.shut_wanted |= VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND;
        }
        self.flush_connection(conn);
        let empty = self.conns.get(&conn).is_some_and(|c| c.tx.is_empty());
        if empty {
            self.send_shutdown(conn, VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND);
        }
    }

    /// Reset now: RST to the guest, pending data dropped, the connection
    /// closed. A host can use this to abort a session.
    pub fn reset(&mut self, conn: ConnKey) {
        self.finish_connection(conn, VsockClose::Reset, true, true);
    }

    /// End the kernel's side: every connection is aborted, listeners close,
    /// and new operations fail with `ECONNABORTED`. The host calls this when
    /// the guest exits.
    pub fn shutdown(&mut self, reason: impl Into<String>) {
        if self.down.is_some() {
            return;
        }
        self.down = Some(reason.into());
        let keys: Vec<ConnKey> = self.conns.keys().copied().collect();
        for key in keys {
            self.finish_connection(key, VsockClose::KernelExited, false, true);
        }
        let ports: Vec<u32> = self.listeners.keys().copied().collect();
        for port in ports {
            self.unlisten(port);
        }
        self.rx.clear();
        self.rx_bytes = 0;
        self.retry_pending = false;
    }

    /// Poll time-driven state: connect timeouts, close timeouts and credit
    /// retries. Call this between guest entries with the host's monotonic
    /// millisecond clock.
    pub fn poll(&mut self, now_ms: u64) {
        let keys: Vec<ConnKey> = self.conns.keys().copied().collect();
        for key in keys {
            let mut finish: Option<(VsockClose, bool)> = None;
            let mut request_credit = false;
            let mut update_credit_time = false;
            {
                let Some(conn) = self.conns.get_mut(&key) else {
                    continue;
                };
                match conn.state {
                    ConnState::Connecting => {
                        if conn.connect_deadline_ms.is_some_and(|d| now_ms >= d) {
                            finish = Some((VsockClose::TimedOut, true));
                        }
                    }
                    ConnState::Established => {
                        if conn.credit_requested && !conn.tx.is_empty() {
                            match conn.credit_request_at_ms {
                                None => update_credit_time = true,
                                Some(at)
                                    if now_ms.saturating_sub(at) >= self.config.credit_retry_ms =>
                                {
                                    request_credit = true;
                                }
                                Some(_) => {}
                            }
                        } else {
                            conn.credit_requested = false;
                            conn.credit_request_at_ms = None;
                        }
                    }
                    ConnState::Closing => {
                        let deadline = *conn
                            .close_deadline_ms
                            .get_or_insert(now_ms.saturating_add(self.config.close_timeout_ms));
                        if now_ms >= deadline {
                            finish = Some((VsockClose::Reset, true));
                        }
                    }
                    ConnState::Closed => {}
                }
            }
            if update_credit_time {
                if let Some(conn) = self.conns.get_mut(&key) {
                    conn.credit_request_at_ms = Some(now_ms);
                }
            }
            if request_credit {
                if let Some(conn) = self.conns.get_mut(&key) {
                    conn.credit_request_at_ms = Some(now_ms);
                }
                let _ = self.send_conn_packet(key, VSOCK_OP_CREDIT_REQUEST, 0, &[]);
            }
            if let Some((how, send_rst)) = finish {
                self.finish_connection(key, how, send_rst, true);
            } else {
                self.flush_connection(key);
            }
        }
    }

    /// Drain the event queue.
    pub fn drain_events(&mut self) -> Vec<VsockEvent> {
        self.events.drain(..).collect()
    }

    /// Take the oldest event, if any. This lets more than one consumer
    /// share the host (for example kwtty and a future 9p server): visit the
    /// events, handle the ones addressed to you, and put the rest back with
    /// [`Self::push_events_front`].
    pub fn next_event(&mut self) -> Option<VsockEvent> {
        self.events.pop_front()
    }

    /// Put events back at the front of the queue, preserving their order.
    pub fn push_events_front(&mut self, events: impl IntoIterator<Item = VsockEvent>) {
        let events: Vec<VsockEvent> = events.into_iter().collect();
        for event in events.into_iter().rev() {
            self.events.push_front(event);
        }
    }

    /// Look at the next event without removing it.
    pub fn peek_event(&self) -> Option<&VsockEvent> {
        self.events.front()
    }

    /// Why a snapshot cannot be taken now.
    pub fn snapshot_blocker(&self) -> Option<VsockBlocker> {
        if !self.enabled {
            return Some(VsockBlocker::NoDevice);
        }
        if !self.probed {
            return Some(VsockBlocker::NotProbed);
        }
        if self.down.is_some() {
            return Some(VsockBlocker::DeviceDown);
        }
        if !self.rx.is_empty() {
            return Some(VsockBlocker::PacketsQueued(self.rx.len()));
        }
        None
    }

    /// The device state to store in a snapshot (`devices.vsock`). Fails
    /// while host-to-guest packets are queued: they are not part of the
    /// snapshot and the guest would lose them.
    pub fn save_state(&self) -> Result<VsockSnapshot, VsockBlocker> {
        if let Some(blocker) = self.snapshot_blocker() {
            return Err(blocker);
        }
        Ok(VsockSnapshot {
            guest_cid: self.guest_cid,
            rx_max: self.rx_max,
        })
    }

    /// Restore the device state before the guest runs again.
    ///
    /// Old connections are closed with [`VsockClose::Restored`] (events are
    /// queued for the kwtty layer); listeners stay registered, but their
    /// pending queues are dropped. The kernel does not call `init` again, so
    /// this applies `guestCid`/`rxMax` from the snapshot and installs the
    /// keep set.
    pub fn restore(&mut self, restore: &VsockRestore) -> Result<(), VsockError> {
        if !self.enabled {
            return Err(VsockError::new(
                VsockErrorCode::NoDevice,
                "the snapshot has a vsock device, but this host does not",
            ));
        }
        let keys: Vec<ConnKey> = self.conns.keys().copied().collect();
        for key in keys {
            self.finish_connection(key, VsockClose::Restored, false, false);
        }
        self.conns.clear();
        for listener in self.listeners.values_mut() {
            listener.pending.clear();
        }
        self.rx.clear();
        self.rx_bytes = 0;
        self.guest_cid = restore.device.guest_cid;
        self.rx_max = restore.device.rx_max;
        self.max_payload = if self.rx_max > VSOCK_HEADER_SIZE as u32 {
            (self.rx_max - VSOCK_HEADER_SIZE as u32).min(self.config.max_payload_cap)
        } else {
            0
        };
        self.keep = restore.keep.clone();
        self.probed = true;
        self.down = None;
        self.restored = true;
        self.retry_pending = false;
        Ok(())
    }

    /// Was this host restored from a snapshot (no `init` call expected)?
    pub fn was_restored(&self) -> bool {
        self.restored
    }

    /// Take over a connection the snapshot kept (9p mounts). The guest's
    /// socket still exists, so no RESPONSE is sent; the saved credit
    /// counters are installed and the connection is added to the keep set.
    pub fn adopt(&mut self, saved: &VsockConnSnapshot) -> Result<ConnKey, VsockError> {
        if !self.enabled || self.down.is_some() {
            return Err(VsockError::new(
                VsockErrorCode::NoDevice,
                "the host cannot adopt connections",
            ));
        }
        let key = ConnKey::new(saved.local_port, saved.remote_port);
        if self.conns.contains_key(&key) {
            return Err(VsockError::new(
                VsockErrorCode::AddrInUse,
                format!(
                    "vsock connection {}:{} already exists",
                    key.local_port, key.remote_port
                ),
            ));
        }
        let mut conn = Connection::new(key, ConnState::Established, self.config.buffer_size, None);
        conn.rx_cnt = saved.rx_cnt;
        conn.fwd_cnt = saved.fwd_cnt;
        conn.sent_fwd = saved.sent_fwd;
        conn.peer_buf_alloc = saved.peer_buf_alloc;
        conn.peer_fwd_cnt = saved.peer_fwd_cnt;
        conn.tx_cnt = saved.tx_cnt;
        self.conns.insert(key, conn);
        self.keep.insert(key.keep_key());
        self.events.push_back(VsockEvent::Adopted { conn: key });
        Ok(key)
    }

    /// Remove closed connections whose buffered received data has been
    /// drained.
    pub fn reap_closed(&mut self) -> usize {
        let keys: Vec<ConnKey> = self
            .conns
            .iter()
            .filter(|(_, c)| c.state == ConnState::Closed && c.rx.is_empty())
            .map(|(k, _)| *k)
            .collect();
        let n = keys.len();
        for key in keys {
            self.conns.remove(&key);
            for listener in self.listeners.values_mut() {
                listener.pending.retain(|c| *c != key);
            }
        }
        n
    }

    /// Remove one closed connection if its buffered received data has been
    /// drained. Returns true when it was removed.
    pub fn reap_closed_connection(&mut self, conn: ConnKey) -> bool {
        let removable = self
            .conns
            .get(&conn)
            .is_some_and(|c| c.state == ConnState::Closed && c.rx.is_empty());
        if !removable {
            return false;
        }
        self.conns.remove(&conn);
        for listener in self.listeners.values_mut() {
            listener.pending.retain(|c| *c != conn);
        }
        true
    }

    /// The number of connections not yet closed.
    pub fn open_connections(&self) -> usize {
        self.conns
            .values()
            .filter(|c| c.state != ConnState::Closed)
            .count()
    }

    // ------------------------------------------------------------------
    // Internals.

    fn room_for_reply(&self) -> bool {
        // A guest packet can make the host queue a RESPONSE/RST and a
        // CREDIT_UPDATE (at most a few small packets). Refusing before
        // processing keeps the -EAGAIN contract clean: the guest resends
        // the same packet, and no state changed.
        const RESERVE: usize = 4;
        self.rx.len() + RESERVE <= self.config.max_queued_packets
            && self.rx_bytes + RESERVE * VSOCK_HEADER_SIZE <= self.config.max_queued_bytes
    }

    fn push_packet(&mut self, packet: Vec<u8>) -> Result<(), VsockError> {
        if self.probed && self.rx_max != 0 && packet.len() > self.rx_max as usize {
            self.stats.dropped += 1;
            return Err(VsockError::new(
                VsockErrorCode::PacketTooLarge,
                format!(
                    "packet is {} bytes; the guest takes at most {}",
                    packet.len(),
                    self.rx_max
                ),
            ));
        }
        if self.rx.len() >= self.config.max_queued_packets
            || self.rx_bytes + packet.len() > self.config.max_queued_bytes
        {
            self.stats.dropped += 1;
            return Err(VsockError::new(
                VsockErrorCode::QueueFull,
                "the host-to-guest vsock queue is full",
            ));
        }
        self.rx_bytes += packet.len();
        self.rx.push_back(packet);
        Ok(())
    }

    fn handle_guest_packet(&mut self, header: VsockHeader, payload: &[u8]) {
        if header.dst_cid != self.config.host_cid {
            self.stats.violations += 1;
            return;
        }
        if header.kind != VSOCK_TYPE_STREAM {
            self.stats.violations += 1;
            self.refuse_packet(&header);
            return;
        }
        let key = ConnKey::new(header.dst_port, header.src_port);
        if self.conns.contains_key(&key) {
            if header.op == VSOCK_OP_REQUEST {
                self.reset(key);
                return;
            }
            self.on_connection_packet(key, header, payload);
            return;
        }
        if header.op == VSOCK_OP_REQUEST {
            self.accept_request(&header);
        } else {
            self.refuse_packet(&header);
        }
    }

    fn accept_request(&mut self, header: &VsockHeader) {
        let full = self
            .listeners
            .get(&header.dst_port)
            .is_none_or(|listener| listener.pending.len() >= self.config.backlog);
        if full || self.conns.len() >= self.config.max_connections {
            self.stats.conn_refused += 1;
            self.refuse_packet(header);
            return;
        }
        let key = ConnKey::new(header.dst_port, header.src_port);
        if self.conns.contains_key(&key) {
            self.stats.conn_refused += 1;
            self.refuse_packet(header);
            return;
        }
        let mut conn = Connection::new(key, ConnState::Established, self.config.buffer_size, None);
        conn.peer_buf_alloc = header.buf_alloc;
        conn.peer_fwd_cnt = header.fwd_cnt;
        self.conns.insert(key, conn);
        if let Some(listener) = self.listeners.get_mut(&header.dst_port) {
            listener.pending.push_back(key);
        }
        self.stats.accepted += 1;
        let _ = self.send_conn_packet(key, VSOCK_OP_RESPONSE, 0, &[]);
        self.events.push_back(VsockEvent::Accepted {
            listener: header.dst_port,
            conn: key,
        });
    }

    fn on_connection_packet(&mut self, key: ConnKey, header: VsockHeader, payload: &[u8]) {
        let mut violation = false;
        let mut connected = false;
        let mut request_credit = false;
        let mut close: Option<(VsockClose, bool)> = None;
        {
            let Some(conn) = self.conns.get_mut(&key) else {
                return;
            };
            conn.peer_buf_alloc = header.buf_alloc;
            conn.peer_fwd_cnt = header.fwd_cnt;
            match header.op {
                VSOCK_OP_RESPONSE => {
                    if conn.state == ConnState::Connecting {
                        conn.state = ConnState::Established;
                        conn.connect_deadline_ms = None;
                        connected = true;
                    } else {
                        violation = true;
                    }
                }
                VSOCK_OP_RW => {
                    if conn.state == ConnState::Established || conn.state == ConnState::Closing {
                        let next = conn.rx_bytes + payload.len();
                        if next > conn.buffer_size as usize {
                            violation = true;
                        } else {
                            conn.rx_cnt = conn.rx_cnt.wrapping_add(payload.len() as u32);
                            conn.rx_bytes = next;
                            conn.rx.extend(payload.iter().copied());
                            self.stats.bytes_in += payload.len() as u64;
                        }
                    }
                }
                VSOCK_OP_SHUTDOWN => {
                    let recv = header.flags & VSOCK_SHUTDOWN_RCV != 0;
                    let send = header.flags & VSOCK_SHUTDOWN_SEND != 0;
                    if recv {
                        conn.peer_shut_rcv = true;
                    }
                    if send {
                        conn.peer_shut_send = true;
                    }
                    self.events.push_back(VsockEvent::Shutdown {
                        conn: key,
                        recv,
                        send,
                    });
                    if conn.peer_shut_send && conn.peer_shut_rcv {
                        close = Some((VsockClose::Closed, true));
                    }
                }
                VSOCK_OP_RST => {
                    if conn.state == ConnState::Connecting {
                        close = Some((VsockClose::Refused, false));
                    } else if conn.state != ConnState::Closed {
                        // A host that already sent both SHUTDOWNs gets an
                        // orderly close when the guest answers with RST; a
                        // reset from an open connection is a reset.
                        let orderly = conn.shut_sent == (VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND);
                        if !orderly {
                            self.stats.resets += 1;
                        }
                        close = Some((
                            if orderly {
                                VsockClose::Closed
                            } else {
                                VsockClose::Reset
                            },
                            false,
                        ));
                    }
                }
                VSOCK_OP_CREDIT_REQUEST => {
                    request_credit = true;
                }
                VSOCK_OP_CREDIT_UPDATE => {}
                _ => violation = true,
            }
        }
        if violation {
            self.stats.violations += 1;
            self.reset(key);
            return;
        }
        if let Some((how, send_rst)) = close {
            self.finish_connection(key, how, send_rst, false);
            return;
        }
        if connected {
            self.stats.connected += 1;
            self.events.push_back(VsockEvent::Connected { conn: key });
        }
        if request_credit {
            let _ = self.send_conn_packet(key, VSOCK_OP_CREDIT_UPDATE, 0, &[]);
        }
        self.flush_connection(key);
        if !payload.is_empty() {
            let len = payload.len();
            self.events.push_back(VsockEvent::Data { conn: key, len });
        }
    }

    fn refuse_packet(&mut self, header: &VsockHeader) {
        if header.op == VSOCK_OP_RST {
            return;
        }
        let reply = VsockHeader {
            src_cid: self.config.host_cid,
            dst_cid: header.src_cid,
            src_port: header.dst_port,
            dst_port: header.src_port,
            len: 0,
            kind: header.kind,
            op: VSOCK_OP_RST,
            flags: 0,
            buf_alloc: 0,
            fwd_cnt: 0,
        };
        let _ = self.push_packet(reply.encode_packet(&[]));
    }

    fn send_conn_packet(
        &mut self,
        key: ConnKey,
        op: u16,
        flags: u32,
        payload: &[u8],
    ) -> Result<(), VsockError> {
        let (src_port, dst_port, buf_alloc, fwd_cnt) = {
            let Some(conn) = self.conns.get_mut(&key) else {
                return Err(VsockError::new(
                    VsockErrorCode::NotConnected,
                    "no such vsock connection",
                ));
            };
            let values = (
                conn.key.local_port,
                conn.key.remote_port,
                conn.buffer_size,
                conn.fwd_cnt,
            );
            conn.sent_fwd = conn.fwd_cnt;
            values
        };
        let header = VsockHeader {
            src_cid: self.config.host_cid,
            dst_cid: self.guest_cid as u64,
            src_port,
            dst_port,
            len: payload.len() as u32,
            kind: VSOCK_TYPE_STREAM,
            op,
            flags,
            buf_alloc,
            fwd_cnt,
        };
        self.push_packet(header.encode_packet(payload))
    }

    fn should_send_credit_update(&self, key: ConnKey) -> bool {
        let Some(conn) = self.conns.get(&key) else {
            return false;
        };
        if conn.state != ConnState::Established {
            return false;
        }
        let buf = conn.buffer_size.min(if conn.peer_buf_alloc == 0 {
            conn.buffer_size
        } else {
            conn.peer_buf_alloc
        });
        let unacked = conn.rx_cnt.wrapping_sub(conn.sent_fwd);
        let peer_free = i64::from(buf) - i64::from(unacked);
        peer_free < i64::from(buf) / 2 && conn.fwd_cnt != conn.sent_fwd
    }

    fn send_shutdown(&mut self, key: ConnKey, flags: u32) {
        let sent = {
            let Some(conn) = self.conns.get_mut(&key) else {
                return;
            };
            let add = flags & !conn.shut_sent;
            if add == 0 {
                return;
            }
            conn.shut_sent |= add;
            if conn.shut_sent == (VSOCK_SHUTDOWN_RCV | VSOCK_SHUTDOWN_SEND) {
                conn.state = ConnState::Closing;
                conn.close_deadline_ms = None;
            }
            conn.shut_sent
        };
        let _ = self.send_conn_packet(key, VSOCK_OP_SHUTDOWN, sent, &[]);
    }

    fn flush_connection(&mut self, key: ConnKey) {
        loop {
            let (n, credit) = {
                let Some(conn) = self.conns.get(&key) else {
                    return;
                };
                if conn.state != ConnState::Established || conn.tx.is_empty() {
                    break;
                }
                let credit = conn.peer_credit();
                if credit <= 0 {
                    (0, credit)
                } else {
                    let n = (credit as usize)
                        .min(self.max_payload as usize)
                        .min(conn.tx.len());
                    (n, credit)
                }
            };
            if n == 0 {
                if credit <= 0 {
                    self.request_credit(key);
                }
                break;
            }
            let packet = {
                let Some(conn) = self.conns.get(&key) else {
                    return;
                };
                let payload: Vec<u8> = conn.tx.iter().take(n).copied().collect();
                let header = VsockHeader {
                    src_cid: self.config.host_cid,
                    dst_cid: self.guest_cid as u64,
                    src_port: conn.key.local_port,
                    dst_port: conn.key.remote_port,
                    len: n as u32,
                    kind: VSOCK_TYPE_STREAM,
                    op: VSOCK_OP_RW,
                    flags: 0,
                    buf_alloc: conn.buffer_size,
                    fwd_cnt: conn.fwd_cnt,
                };
                header.encode_packet(&payload)
            };
            if self.push_packet(packet).is_err() {
                break;
            }
            let Some(conn) = self.conns.get_mut(&key) else {
                return;
            };
            conn.sent_fwd = conn.fwd_cnt;
            conn.tx.drain(..n);
            conn.tx_bytes -= n;
            conn.tx_cnt = conn.tx_cnt.wrapping_add(n as u32);
            conn.credit_requested = false;
            conn.credit_request_at_ms = None;
            self.stats.bytes_out += n as u64;
        }
        let send_close = {
            let Some(conn) = self.conns.get(&key) else {
                return;
            };
            if conn.state == ConnState::Established && conn.tx.is_empty() && conn.shut_wanted != 0 {
                Some(conn.shut_wanted)
            } else {
                None
            }
        };
        if let Some(flags) = send_close {
            self.send_shutdown(key, flags);
            if let Some(conn) = self.conns.get_mut(&key) {
                conn.shut_wanted = 0;
            }
        }
    }

    fn request_credit(&mut self, key: ConnKey) {
        let need = {
            let Some(conn) = self.conns.get_mut(&key) else {
                return;
            };
            if conn.state != ConnState::Established || conn.tx.is_empty() {
                return;
            }
            if conn.credit_requested {
                false
            } else {
                conn.credit_requested = true;
                conn.credit_request_at_ms = None;
                true
            }
        };
        if need {
            let _ = self.send_conn_packet(key, VSOCK_OP_CREDIT_REQUEST, 0, &[]);
        }
    }

    fn finish_connection(&mut self, key: ConnKey, how: VsockClose, send_rst: bool, drop_rx: bool) {
        let (was_connecting, local_port, remote_port) = {
            let Some(conn) = self.conns.get_mut(&key) else {
                return;
            };
            if conn.state == ConnState::Closed {
                return;
            }
            let was_connecting = conn.state == ConnState::Connecting;
            conn.state = ConnState::Closed;
            conn.close_reason = Some(how);
            conn.tx.clear();
            conn.tx_bytes = 0;
            conn.close_wanted = false;
            conn.shut_wanted = 0;
            if drop_rx {
                conn.rx.clear();
                conn.rx_bytes = 0;
            }
            (was_connecting, conn.key.local_port, conn.key.remote_port)
        };
        if send_rst {
            let header = VsockHeader {
                src_cid: self.config.host_cid,
                dst_cid: self.guest_cid as u64,
                src_port: local_port,
                dst_port: remote_port,
                len: 0,
                kind: VSOCK_TYPE_STREAM,
                op: VSOCK_OP_RST,
                flags: 0,
                buf_alloc: 0,
                fwd_cnt: 0,
            };
            let _ = self.push_packet(header.encode_packet(&[]));
        }
        if was_connecting {
            let code = match how {
                VsockClose::Refused => VsockErrorCode::ConnectionRefused,
                VsockClose::TimedOut => VsockErrorCode::TimedOut,
                VsockClose::Aborted | VsockClose::KernelExited | VsockClose::Restored => {
                    VsockErrorCode::ConnectionAborted
                }
                _ => VsockErrorCode::ConnectionReset,
            };
            let message = match how {
                VsockClose::Refused => "the guest refused the connection".to_string(),
                VsockClose::TimedOut => "no answer from the guest in time".to_string(),
                VsockClose::Aborted => "the connect was aborted".to_string(),
                VsockClose::KernelExited => "the kernel exited".to_string(),
                VsockClose::Restored => "a snapshot was restored".to_string(),
                _ => "the connection ended before it was established".to_string(),
            };
            self.events.push_back(VsockEvent::ConnectFailed {
                conn: key,
                error: VsockError::new(code, message),
            });
        } else {
            self.events.push_back(VsockEvent::Closed { conn: key, how });
        }
    }
}
