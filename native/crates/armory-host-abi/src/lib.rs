//! Pure host-side state machines for the armory guest ABIs: virtio-vsock
//! (kwvsock), the kwtty terminal server (detachable ptys) and the 9p mount
//! surface.
//!
//! Nothing here depends on Wasmtime, network I/O or an async runtime. The
//! native host owns the guest memory and the event loop; this crate owns
//! the wire formats, the protocol state and the exact return values the
//! kernel imports expect. The integration contract is described in
//! `PROTOCOL.md` next to this file.
//!
//! # Layers
//!
//! - [`vsock`]: the five `wasm_driver_vsock_*` imports (device side) and the
//!   host end of virtio-vsock (connections, credit flow control, listeners,
//!   RST/shutdown). Packets are copied in and out through [`GuestMemory`].
//! - [`tty`]: the kwtty frame protocol on top of a vsock connection
//!   (`TTY_PORT` 1022): spawn/exec on a pty or pipes, output, resize,
//!   signals, exit status, detachable sessions and snapshot/attach.
//! - [`ninep`]: the mount/`--put` surface. The 9P2000.L wire server is not
//!   implemented yet; only the mount/put configuration and the guest command
//!   plans are here (see the module docs).
//!
//! # Time
//!
//! Everything time-dependent takes a `now_ms` argument supplied by the host.
//! The host should pass a monotonic clock in milliseconds (the guest's
//! monotonic clock after a restore). No `Instant` is read here, so protocol
//! tests can drive time deterministically.
//!
//! # Guest memory
//!
//! [`GuestMemory`] is the only abstraction over the guest's linear memory.
//! The Wasmtime glue implements it with closures over `Memory`/`Store`
//! (see `PROTOCOL.md`), and tests implement it over `Vec<u8>` (there is a
//! built-in impl).

pub mod ninep;
pub mod tty;
pub mod vsock;

pub use ninep::{
    normalize_guest_path, MountSpec, NinepConfig, NinepError, PutSpec, P9_MSIZE, P9_PORT,
    P9_VERSION,
};
pub use tty::{
    encode_attach_payload, encode_frame, encode_open_payload, encode_resize_payload,
    validate_session_id, AttachOptions, DetachRequest, ExecRequest, ExecResult, KwttyConfig,
    KwttyError, KwttyErrorCode, KwttyEvent, KwttyHost, PtyEnd, PtyMode, SessionKey, SpawnRequest,
    TermSize, TtyFrame, TtyFrameParser, TtySession, TtySessionSnapshot, TTY_DETACH_TIMEOUT_MS,
    TTY_FEATURE_CONNECT, TTY_FEATURE_DETACH, TTY_FEATURE_PIPES, TTY_FEATURE_USER,
    TTY_FLAG_CRITICAL, TTY_HEADER_SIZE, TTY_MAX_PAYLOAD, TTY_MAX_WRITE, TTY_OPEN,
    TTY_OPT_CRITICAL, TTY_PORT, TTY_SIGNALS, TTY_VERSION,
};
pub use vsock::{
    ConnKey, ConnState, GuestMemory, KeepKey, VsockBlocker, VsockClose, VsockConfig,
    VsockConnSnapshot, VsockError, VsockErrorCode, VsockEvent, VsockHeader, VsockHost,
    VsockRestore, VsockSnapshot, VsockStats, VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID,
    VSOCK_INIT_ENODEV, VSOCK_OP_CREDIT_REQUEST, VSOCK_OP_CREDIT_UPDATE, VSOCK_OP_REQUEST,
    VSOCK_OP_RESPONSE, VSOCK_OP_RST, VSOCK_OP_RW, VSOCK_OP_SHUTDOWN, VSOCK_SEND_EAGAIN,
    VSOCK_SHUTDOWN_RCV, VSOCK_SHUTDOWN_SEND, VSOCK_TYPE_STREAM,
};

/// Guest linear memory as the host sees it.
///
/// The Wasmtime host implements this over its `Memory` handle; a test uses
/// a `Vec<u8>`. `read` and `write` return `false` when the range is outside
/// the guest's memory (the caller treats that as a malformed guest call,
/// not a panic). Implementations must not grow the memory.
pub trait GuestMemory {
    /// Copy `dst.len()` bytes at `offset` from guest memory into `dst`.
    fn read(&self, offset: u32, dst: &mut [u8]) -> bool;

    /// Copy `src` into guest memory at `offset`.
    fn write(&mut self, offset: u32, src: &[u8]) -> bool;
}

impl GuestMemory for Vec<u8> {
    fn read(&self, offset: u32, dst: &mut [u8]) -> bool {
        let start = offset as usize;
        let Some(end) = start.checked_add(dst.len()) else {
            return false;
        };
        match self.get(start..end) {
            Some(slice) => {
                dst.copy_from_slice(slice);
                true
            }
            None => false,
        }
    }

    fn write(&mut self, offset: u32, src: &[u8]) -> bool {
        let start = offset as usize;
        let Some(end) = start.checked_add(src.len()) else {
            return false;
        };
        match self.get_mut(start..end) {
            Some(slice) => {
                slice.copy_from_slice(src);
                true
            }
            None => false,
        }
    }
}

impl GuestMemory for [u8] {
    fn read(&self, offset: u32, dst: &mut [u8]) -> bool {
        let start = offset as usize;
        let Some(end) = start.checked_add(dst.len()) else {
            return false;
        };
        match self.get(start..end) {
            Some(slice) => {
                dst.copy_from_slice(slice);
                true
            }
            None => false,
        }
    }

    fn write(&mut self, offset: u32, src: &[u8]) -> bool {
        let start = offset as usize;
        let Some(end) = start.checked_add(src.len()) else {
            return false;
        };
        match self.get_mut(start..end) {
            Some(slice) => {
                slice.copy_from_slice(src);
                true
            }
            None => false,
        }
    }
}
