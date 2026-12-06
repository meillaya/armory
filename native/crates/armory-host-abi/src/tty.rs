//! The kwtty protocol: programs in the guest over a vsock connection, on a
//! pty or on pipes, plus detachable sessions that survive a snapshot.
//!
//! The guest's `kwtty` server listens on vsock port [`TTY_PORT`] (1022).
//! The host connects, sends one `OPEN` frame and then speaks a small
//! little-endian frame protocol:
//!
//! ```text
//! u8 type, u8 flags (bit 0 = CRITICAL), u16 length, payload[length]
//! ```
//!
//! Host to guest: `OPEN` (1), `DATA` (2, at most 4096 bytes per frame),
//! `RESIZE` (3), `SIGNAL` (6, critical, name without "SIG"), `EOF` (7, pipes
//! only). Guest to host: `OPENED` (1), `DATA` (2, pty or stdout), `EXIT`
//! (4), `ERROR` (5), `STDERR` (8, pipes only).
//!
//! `OPEN` payload: `u16 max_version`, `u16 rows`, `u16 cols`, `u16 xpixel`,
//! `u16 ypixel`, then TLV options (`u8 tag`, `u16 length`, value):
//! `TERM` 1, `ENV` 2 (`KEY=VALUE`), `ARG` 3 (program first), `CWD` 4,
//! `PIPES` 5 (empty), `CONNECT` 6 (u16 TCP port; not implemented here),
//! `USER` 7, `DETACH` 8 (`u32 timeout ms` + session id), `ATTACH` 9
//! (critical; session id), `REPLAY` 10 (empty). Bit `0x80` in the tag is
//! the critical bit. `OPENED` payload: `u16 version`, `u32 features`,
//! `u32 pid`, `u32 pts`.
//!
//! # Sessions
//!
//! [`KwttyHost::spawn`] opens a pty (or pipes with [`PtyMode::Pipes`]) and
//! returns a [`SessionKey`]. [`KwttyHost::exec`] is the pipes form with
//! collected output, fed stdin and a max-buffer limit. [`KwttyHost::poll`]
//! drives the state machine: it consumes guest packets through the
//! [`VsockHost`], parses frames, applies open timeouts and connect retries,
//! and returns [`KwttyEvent`]s. The host calls it between guest entries.
//!
//! `ended` semantics are synchronous here: the EXIT frame is parsed as soon
//! as it arrives and [`TtySession::end`] is set; output chunks that arrived
//! before it stay queued and are drained with [`TtySession::take_stdout`] /
//! [`TtySession::take_stderr`]. The JS SDK delays its `ended` promise until
//! the output reader has consumed those chunks; this crate does not, to
//! avoid a deadlock in a synchronous host.
//!
//! # Detachable sessions
//!
//! A pty spawned with [`SpawnRequest::detach`] sets `DETACH` and, when the
//! guest advertises [`TTY_FEATURE_DETACH`], gets a session id. A snapshot
//! lists those sessions ([`KwttyHost::ttys`], [`TtySessionSnapshot`]); the
//! guest keeps them detached for the timeout after the restore resets the
//! vsock connection. [`KwttyHost::attach`] reconnects with `ATTACH` and
//! `REPLAY` and resumes the same pid/pts. The saved pid/pts are compared
//! for diagnostics (a [`KwttyEvent::AttachMismatch`] is emitted, not an
//! error, matching the JS host).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::vsock::{ConnKey, VsockClose, VsockError, VsockErrorCode, VsockEvent, VsockHost};

/// The guest server's vsock port (`KWTTY_PORT`).
pub const TTY_PORT: u32 = 1022;
/// The protocol version this host speaks (`OPEN`'s max version).
pub const TTY_VERSION: u16 = 1;
/// The frame header size: type, flags, u16 length.
pub const TTY_HEADER_SIZE: usize = 4;
/// The most bytes the host puts in one `DATA` frame.
pub const TTY_MAX_WRITE: usize = 4096;
/// The largest frame payload.
pub const TTY_MAX_PAYLOAD: usize = 0xffff;
/// Frame flag: a receiver that does not know the type must fail the session.
pub const TTY_FLAG_CRITICAL: u8 = 1;
/// Option tag bit: a receiver that does not know the tag must fail the open.
pub const TTY_OPT_CRITICAL: u8 = 0x80;
/// The guest's default detach timeout (60 s of guest monotonic time).
pub const TTY_DETACH_TIMEOUT_MS: u32 = 60_000;

/// Host-to-guest `OPEN` (and the guest's `OPENED`, same number).
pub const TTY_OPEN: u8 = 1;
/// `DATA` in both directions: pty input/output or pipe stdin/stdout.
pub const TTY_DATA: u8 = 2;
/// Host-to-guest `RESIZE`.
pub const TTY_RESIZE: u8 = 3;
/// Guest-to-host `EXIT`.
pub const TTY_EXIT: u8 = 4;
/// `ERROR` (guest refuses or fails the session).
pub const TTY_ERROR: u8 = 5;
/// Host-to-guest `SIGNAL`.
pub const TTY_SIGNAL: u8 = 6;
/// Host-to-guest `EOF` (pipes).
pub const TTY_EOF: u8 = 7;
/// Guest-to-host `STDERR` (pipes).
pub const TTY_STDERR: u8 = 8;
/// Guest-to-host `OPENED`.
pub const TTY_OPENED: u8 = 1;

/// `OPEN` option: `TERM`.
pub const TTY_OPT_TERM: u8 = 1;
/// `OPEN` option: `ENV` (`KEY=VALUE`).
pub const TTY_OPT_ENV: u8 = 2;
/// `OPEN` option: `ARG` (program first, repeatable).
pub const TTY_OPT_ARG: u8 = 3;
/// `OPEN` option: `CWD`.
pub const TTY_OPT_CWD: u8 = 4;
/// `OPEN` option: `PIPES` (empty).
pub const TTY_OPT_PIPES: u8 = 5;
/// `OPEN` option: `CONNECT` (u16 TCP port; not implemented here).
pub const TTY_OPT_CONNECT: u8 = 6;
/// `OPEN` option: `USER`.
pub const TTY_OPT_USER: u8 = 7;
/// `OPEN` option: `DETACH` (`u32 timeout ms` + session id).
pub const TTY_OPT_DETACH: u8 = 8;
/// `OPEN` option: `ATTACH` (critical; session id).
pub const TTY_OPT_ATTACH: u8 = 9;
/// `OPEN` option: `REPLAY` (empty; with `ATTACH`).
pub const TTY_OPT_REPLAY: u8 = 10;

/// `OPENED` feature bit: PIPES, EOF and STDERR.
pub const TTY_FEATURE_PIPES: u32 = 1;
/// `OPENED` feature bit: CONNECT.
pub const TTY_FEATURE_CONNECT: u32 = 2;
/// `OPENED` feature bit: USER.
pub const TTY_FEATURE_USER: u32 = 4;
/// `OPENED` feature bit: DETACH, ATTACH and REPLAY.
pub const TTY_FEATURE_DETACH: u32 = 8;

/// The signals `SIGNAL` can name (the guest's list).
pub const TTY_SIGNALS: &[&str] = &[
    "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2",
    "PIPE", "ALRM", "TERM", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ",
    "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS",
];

/// The default `TERM` for a pty.
pub const DEFAULT_TERM: &str = "xterm-256color";
/// Default pty columns.
pub const DEFAULT_COLS: u16 = 80;
/// Default pty rows.
pub const DEFAULT_ROWS: u16 = 24;
/// Default time to reach the guest server and receive `OPENED`.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Default `exec` stdout/stderr cap (each).
pub const DEFAULT_MAX_BUFFER: usize = 64 * 1024 * 1024;

/// A window size; pixels are 0 when unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TermSize {
    /// Columns.
    pub cols: u16,
    /// Rows.
    pub rows: u16,
    /// Pixel width (0 unknown).
    pub xpixel: u16,
    /// Pixel height (0 unknown).
    pub ypixel: u16,
}

impl Default for TermSize {
    fn default() -> Self {
        Self {
            cols: DEFAULT_COLS,
            rows: DEFAULT_ROWS,
            xpixel: 0,
            ypixel: 0,
        }
    }
}

impl TermSize {
    /// A size with unknown pixels.
    pub const fn new(cols: u16, rows: u16) -> Self {
        Self {
            cols,
            rows,
            xpixel: 0,
            ypixel: 0,
        }
    }

    /// Add pixel dimensions.
    pub const fn with_pixels(mut self, xpixel: u16, ypixel: u16) -> Self {
        self.xpixel = xpixel;
        self.ypixel = ypixel;
        self
    }

    fn encode(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.rows.to_le_bytes());
        out[2..4].copy_from_slice(&self.cols.to_le_bytes());
        out[4..6].copy_from_slice(&self.xpixel.to_le_bytes());
        out[6..8].copy_from_slice(&self.ypixel.to_le_bytes());
        out
    }
}

/// A pty or pipes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyMode {
    /// A pty with the given window size.
    Pty(TermSize),
    /// stdin/stdout/stderr pipes, no pty.
    Pipes,
}

impl Default for PtyMode {
    fn default() -> Self {
        Self::Pty(TermSize::default())
    }
}

/// A detachable-pty request (`DETACH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachRequest {
    /// Session id: 1 to 64 of `A-Z a-z 0-9 . _ -`. The host must generate a
    /// random 128-bit id (32 hex digits) so it cannot be guessed.
    pub id: String,
    /// How long the guest keeps the session after a reset, in ms; 0 uses
    /// the guest's 60 s default.
    pub timeout_ms: u32,
}

impl DetachRequest {
    /// A request with the guest's default timeout.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            timeout_ms: 0,
        }
    }

    /// Set the detach timeout.
    pub fn with_timeout_ms(mut self, timeout_ms: u32) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// One `spawn()` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnRequest {
    /// The program; `None` starts the user's login shell.
    pub program: Option<String>,
    /// Arguments (not including the program name).
    pub args: Vec<String>,
    /// Extra environment, applied over the guest's defaults.
    pub env: BTreeMap<String, String>,
    /// Working directory (default the user's home).
    pub cwd: Option<String>,
    /// Guest user (name or decimal uid; `None` = the guest's default).
    pub user: Option<String>,
    /// `TERM`; default `xterm-256color` on a pty, unset on pipes unless set.
    pub term: Option<String>,
    /// pty or pipes.
    pub pty: PtyMode,
    /// Make the pty detachable (`DETACH`).
    pub detach: Option<DetachRequest>,
    /// The guest server's vsock port.
    pub port: u32,
    /// How long to reach the server and receive `OPENED`, in ms.
    pub timeout_ms: u64,
}

impl SpawnRequest {
    /// A pty request for `program` with default size and timeout.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: Some(program.into()),
            args: Vec::new(),
            env: BTreeMap::new(),
            cwd: None,
            user: None,
            term: None,
            pty: PtyMode::default(),
            detach: None,
            port: TTY_PORT,
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }

    /// A pty request for the user's login shell.
    pub fn login_shell() -> Self {
        let mut req = Self::new("");
        req.program = None;
        req
    }

    /// Add one argument.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// Add arguments.
    pub fn args(mut self, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Add an environment variable.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Set the working directory.
    pub fn cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// Set the guest user.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());
        self
    }

    /// Set `TERM`.
    pub fn term(mut self, term: impl Into<String>) -> Self {
        self.term = Some(term.into());
        self
    }

    /// Use a pty with this size.
    pub fn pty_size(mut self, size: TermSize) -> Self {
        self.pty = PtyMode::Pty(size);
        self
    }

    /// Use pipes (no pty).
    pub fn pipes(mut self) -> Self {
        self.pty = PtyMode::Pipes;
        self
    }

    /// Make the pty detachable.
    pub fn detach(mut self, detach: DetachRequest) -> Self {
        self.detach = Some(detach);
        self
    }

    /// Set the guest server port.
    pub fn port(mut self, port: u32) -> Self {
        self.port = port;
        self
    }

    /// Set the open timeout.
    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// The effective window size on the wire (pipes send zeros).
    pub fn wire_size(&self) -> TermSize {
        match self.pty {
            PtyMode::Pty(size) => size,
            PtyMode::Pipes => TermSize {
                cols: 0,
                rows: 0,
                xpixel: 0,
                ypixel: 0,
            },
        }
    }
}

/// One `exec()` request: a pipes spawn with stdin and collected output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// The spawn part; `pty` is forced to [`PtyMode::Pipes`] and `detach`
    /// must be `None`.
    pub spawn: SpawnRequest,
    /// Bytes written to stdin, then `EOF`.
    pub input: Vec<u8>,
    /// The most bytes stdout and stderr may each collect before the
    /// program gets `SIGKILL` and the call fails with `ENOBUFS`.
    pub max_buffer: usize,
}

impl ExecRequest {
    /// An `exec` of `program` with no input.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            spawn: SpawnRequest::new(program).pipes(),
            input: Vec::new(),
            max_buffer: DEFAULT_MAX_BUFFER,
        }
    }

    /// Set stdin bytes.
    pub fn input(mut self, input: impl Into<Vec<u8>>) -> Self {
        self.input = input.into();
        self
    }

    /// Set the max collected bytes per stream.
    pub fn max_buffer(mut self, max_buffer: usize) -> Self {
        self.max_buffer = max_buffer;
        self
    }

    /// Add an argument.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.spawn.args.push(arg.into());
        self
    }
}

/// What `attach()` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachOptions {
    /// The window size now (default the saved size, else 80x24).
    pub size: Option<TermSize>,
    /// Ask the guest to replay the last 64 KiB of output first.
    pub replay: bool,
    /// The guest server's vsock port.
    pub port: u32,
    /// How long to reach the server and receive `OPENED`, in ms.
    pub timeout_ms: u64,
}

impl Default for AttachOptions {
    fn default() -> Self {
        Self {
            size: None,
            replay: true,
            port: TTY_PORT,
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

/// A detachable session as a snapshot keeps it (`KernelSnapshot.ttys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TtySessionSnapshot {
    /// The session id (`Pty.sessionId`).
    pub id: String,
    /// The program's pid in the guest.
    pub pid: u32,
    /// The pty number (`/dev/pts/<pts>`).
    pub pts: u32,
    /// The size last set.
    pub cols: u16,
    /// The size last set.
    pub rows: u16,
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyEnd {
    /// The program exited with `code`.
    Exit {
        /// The exit status (u8 in the protocol).
        code: u8,
    },
    /// The program was killed by `signal` (its guest number).
    Signal {
        /// The signal number.
        signal: u8,
        /// Whether the program dumped core.
        core_dumped: bool,
    },
    /// The host called [`KwttyHost::close`].
    Closed,
    /// EOF or a reset without `EXIT` (or the kernel exited / the snapshot
    /// stopped). A detachable session lives on in the guest; attach it
    /// again after a restore.
    Lost,
}

impl PtyEnd {
    /// The exit code, if it exited normally.
    pub const fn exit_code(self) -> Option<u8> {
        match self {
            Self::Exit { code } => Some(code),
            _ => None,
        }
    }

    /// The signal number, if a signal ended it.
    pub const fn signal(self) -> Option<u8> {
        match self {
            Self::Signal { signal, .. } => Some(signal),
            _ => None,
        }
    }
}

/// The collected result of [`KwttyHost::exec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    /// Collected stdout bytes.
    pub stdout: Vec<u8>,
    /// Collected stderr bytes.
    pub stderr: Vec<u8>,
    /// The exit status, or `None` when a signal ended the program.
    pub exit_code: Option<u8>,
    /// The signal number, or `None` when the program exited.
    pub signal: Option<u8>,
    /// Whether the program dumped core.
    pub core_dumped: bool,
}

impl ExecResult {
    /// stdout as a lossy UTF-8 string.
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// stderr as a lossy UTF-8 string.
    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// A kwtty error code, named like the JS SDK's `PtyError.code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KwttyErrorCode {
    /// No guest server answered within the timeout (or no `OPENED` came).
    TimedOut,
    /// A malformed frame, an unknown critical frame, a version mismatch, or
    /// a frame in the wrong state.
    Protocol,
    /// The guest sent `ERROR` (exec/chdir failure, unsupported option, ...).
    Remote,
    /// Nothing listens on the guest's requested TCP port (`CONNECT` only).
    ConnectionRefused,
    /// The call was aborted while opening (or an `exec` was aborted).
    Aborted,
    /// The connection ended before `OPENED` (or, for `exec`, before `EXIT`).
    ConnectionReset,
    /// The kernel exited.
    ConnectionAborted,
    /// A write after the session ended, or a failed connection.
    BrokenPipe,
    /// spawn/exec/attach on a host without vsock.
    NoDevice,
    /// attach(): no such detachable session, or a guest too old to attach.
    NoEntry,
    /// exec(): stdout or stderr went over `max_buffer`.
    NoBuffers,
    /// Bad options (a bad term, user, env, cwd, id, size, port, ...).
    Invalid,
}

impl KwttyErrorCode {
    /// The errno name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TimedOut => "ETIMEDOUT",
            Self::Protocol => "EPROTO",
            Self::Remote => "EREMOTE",
            Self::ConnectionRefused => "ECONNREFUSED",
            Self::Aborted => "ABORTED",
            Self::ConnectionReset => "ECONNRESET",
            Self::ConnectionAborted => "ECONNABORTED",
            Self::BrokenPipe => "EPIPE",
            Self::NoDevice => "ENODEV",
            Self::NoEntry => "ENOENT",
            Self::NoBuffers => "ENOBUFS",
            Self::Invalid => "EINVAL",
        }
    }
}

/// A kwtty operation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KwttyError {
    /// The code.
    pub code: KwttyErrorCode,
    /// Human-readable detail.
    pub message: String,
}

impl KwttyError {
    /// Build an error.
    pub fn new(code: KwttyErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// A protocol error.
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::new(KwttyErrorCode::Protocol, message)
    }

    /// The guest's `ERROR` text.
    pub fn remote(message: impl Into<String>) -> Self {
        Self::new(KwttyErrorCode::Remote, message)
    }

    /// A bad option.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(KwttyErrorCode::Invalid, message)
    }

    fn from_vsock(error: &VsockError) -> Self {
        let code = match error.code {
            VsockErrorCode::NoDevice => KwttyErrorCode::NoDevice,
            VsockErrorCode::TimedOut => KwttyErrorCode::TimedOut,
            VsockErrorCode::ConnectionAborted => KwttyErrorCode::ConnectionAborted,
            VsockErrorCode::ConnectionRefused => KwttyErrorCode::ConnectionRefused,
            VsockErrorCode::Invalid => KwttyErrorCode::Invalid,
            _ => KwttyErrorCode::ConnectionReset,
        };
        Self::new(code, error.message.clone())
    }
}

impl fmt::Display for KwttyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kwtty: {}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for KwttyError {}

/// Identifies a live session in a [`KwttyHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionKey(pub u64);

impl fmt::Display for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session {}", self.0)
    }
}

/// The events [`KwttyHost::poll`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KwttyEvent {
    /// `OPENED` arrived.
    Opened {
        /// The session.
        session: SessionKey,
        /// The program's pid.
        pid: u32,
        /// The pty number (`0xffffffff` for pipes).
        pts: u32,
        /// The guest's feature bits.
        features: u32,
    },
    /// The session ended with `EXIT` or [`KwttyHost::close`].
    Exited {
        /// The session.
        session: SessionKey,
        /// How it ended.
        end: PtyEnd,
    },
    /// The session failed (`ERROR`, an unknown critical frame, a lost
    /// connection before `OPENED`, ...).
    Failed {
        /// The session.
        session: SessionKey,
        /// The error.
        error: KwttyError,
    },
    /// `attach()` resumed a session whose pid/pts differ from the saved
    /// values. The session is live; this is diagnostic.
    AttachMismatch {
        /// The session.
        session: SessionKey,
        /// The pid recorded in the snapshot.
        expected_pid: u32,
        /// The pts recorded in the snapshot.
        expected_pts: u32,
        /// The pid the guest reported.
        actual_pid: u32,
        /// The pts the guest reported.
        actual_pts: u32,
    },
}

/// Configuration for [`KwttyHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KwttyConfig {
    /// Delay between connect retries after `ECONNREFUSED`.
    pub retry_interval_ms: u64,
    /// The most output bytes a spawn session buffers before [`KwttyHost`]
    /// stops reading the vsock connection (backpressure).
    pub max_session_buffer: usize,
    /// The most bytes an `exec` may collect per stream (default also used
    /// when [`ExecRequest::max_buffer`] is 0).
    pub max_exec_buffer: usize,
    /// While feeding `exec` input, stop writing when this many bytes are
    /// still pending in the vsock connection.
    pub max_tx_pending: usize,
}

impl Default for KwttyConfig {
    fn default() -> Self {
        Self {
            retry_interval_ms: 100,
            max_session_buffer: 8 * 1024 * 1024,
            max_exec_buffer: DEFAULT_MAX_BUFFER,
            max_tx_pending: 64 * 1024,
        }
    }
}

/// One frame as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtyFrame {
    /// Frame type.
    pub kind: u8,
    /// Frame flags (`TTY_FLAG_CRITICAL`).
    pub flags: u8,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl TtyFrame {
    /// Re-encode the frame.
    pub fn encode(&self) -> Vec<u8> {
        encode_frame(self.kind, self.flags, &self.payload)
            .expect("a received frame has a valid size")
    }
}

/// Incremental frame splitter: push what arrives, take whole frames.
#[derive(Debug, Default)]
pub struct TtyFrameParser {
    buffer: Vec<u8>,
    offset: usize,
}

impl TtyFrameParser {
    /// A new, empty parser.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes held that do not make a whole frame yet.
    pub fn buffered(&self) -> usize {
        self.buffer.len() - self.offset
    }

    /// Push received bytes; frames can then be taken with [`Self::next`].
    pub fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.offset != 0 && self.offset == self.buffer.len() {
            self.buffer.clear();
            self.offset = 0;
        }
        self.buffer.extend_from_slice(bytes);
    }

    /// Drop any partial frame (the connection is gone).
    pub fn clear(&mut self) {
        self.buffer.clear();
        self.offset = 0;
    }
}

impl Iterator for TtyFrameParser {
    type Item = TtyFrame;

    /// Take the next whole frame, if any.
    fn next(&mut self) -> Option<TtyFrame> {
        let available = self.buffer.len() - self.offset;
        if available < TTY_HEADER_SIZE {
            return None;
        }
        let at = self.offset;
        let kind = self.buffer[at];
        let flags = self.buffer[at + 1];
        let len = usize::from(self.buffer[at + 2]) | (usize::from(self.buffer[at + 3]) << 8);
        if available < TTY_HEADER_SIZE + len {
            return None;
        }
        let start = at + TTY_HEADER_SIZE;
        let payload = self.buffer[start..start + len].to_vec();
        self.offset = start + len;
        if self.offset == self.buffer.len() {
            self.buffer.clear();
            self.offset = 0;
        } else if self.offset > 8192 && self.offset * 2 > self.buffer.len() {
            self.buffer.drain(..self.offset);
            self.offset = 0;
        }
        Some(TtyFrame {
            kind,
            flags,
            payload,
        })
    }
}

/// Encode one frame. Fails only for a payload larger than
/// [`TTY_MAX_PAYLOAD`].
pub fn encode_frame(kind: u8, flags: u8, payload: &[u8]) -> Result<Vec<u8>, KwttyError> {
    if payload.len() > TTY_MAX_PAYLOAD {
        return Err(KwttyError::invalid(format!(
            "a frame payload of {} bytes (at most {TTY_MAX_PAYLOAD})",
            payload.len()
        )));
    }
    let mut out = Vec::with_capacity(TTY_HEADER_SIZE + payload.len());
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encode `RESIZE`'s payload (rows first, like `struct winsize`).
pub fn encode_resize_payload(size: TermSize) -> Vec<u8> {
    size.encode().to_vec()
}

/// Validate a session id: 1 to 64 of `A-Z a-z 0-9 . _ -`.
pub fn validate_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn push_option(parts: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), KwttyError> {
    if value.len() > TTY_MAX_PAYLOAD {
        return Err(KwttyError::invalid("an OPEN option is too long"));
    }
    parts.push(tag);
    parts.extend_from_slice(&(value.len() as u16).to_le_bytes());
    parts.extend_from_slice(value);
    Ok(())
}

/// Encode `OPEN`'s payload for a spawn request (the frame header is added
/// by [`KwttyHost`]).
///
/// The option order is the JS SDK's: TERM, ENV, ARG, CWD, PIPES, USER,
/// DETACH. `OPEN` is 10 bytes of head plus the options; it must fit in
/// [`TTY_MAX_PAYLOAD`].
pub fn encode_open_payload(req: &SpawnRequest) -> Result<Vec<u8>, KwttyError> {
    let pipes = req.pty == PtyMode::Pipes;
    let size = req.wire_size();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&TTY_VERSION.to_le_bytes());
    out.extend_from_slice(&size.encode());
    let term = match &req.term {
        Some(term) => Some(term.as_str()),
        None if pipes => None,
        None => Some(DEFAULT_TERM),
    };
    if let Some(term) = term {
        if term.is_empty() || term.len() > 64 || !term.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(KwttyError::invalid(format!(
                "TERM {term:?} is not 1 to 64 printable ASCII characters"
            )));
        }
        push_option(&mut out, TTY_OPT_TERM, term.as_bytes())?;
    }
    for (key, value) in &req.env {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(KwttyError::invalid(format!(
                "environment variable {key:?}: a non-empty name without '=' or NUL, and no NUL in the value"
            )));
        }
        let mut kv = Vec::with_capacity(key.len() + 1 + value.len());
        kv.extend_from_slice(key.as_bytes());
        kv.push(b'=');
        kv.extend_from_slice(value.as_bytes());
        push_option(&mut out, TTY_OPT_ENV, &kv)?;
    }
    match &req.program {
        Some(program) => {
            if program.is_empty() || program.contains('\0') {
                return Err(KwttyError::invalid(
                    "the program name is empty or contains NUL",
                ));
            }
            for arg in std::iter::once(program).chain(req.args.iter()) {
                if arg.contains('\0') {
                    return Err(KwttyError::invalid(format!(
                        "argument {arg:?} contains NUL"
                    )));
                }
                push_option(&mut out, TTY_OPT_ARG | TTY_OPT_CRITICAL, arg.as_bytes())?;
            }
        }
        None => {
            if !req.args.is_empty() {
                return Err(KwttyError::invalid(
                    "arguments without a program (program is None)",
                ));
            }
        }
    }
    if let Some(cwd) = &req.cwd {
        if cwd.is_empty() || cwd.contains('\0') {
            return Err(KwttyError::invalid("the cwd is empty or contains NUL"));
        }
        push_option(&mut out, TTY_OPT_CWD | TTY_OPT_CRITICAL, cwd.as_bytes())?;
    }
    if pipes {
        push_option(&mut out, TTY_OPT_PIPES | TTY_OPT_CRITICAL, &[])?;
    }
    // USER is always sent (empty for the guest's default). Root by name or
    // uid is not critical: an old guest's sessions are root's anyway.
    let user = req.user.as_deref().unwrap_or("");
    if req.user.is_some()
        && (user.is_empty()
            || user.len() > 64
            || user.contains('\0')
            || user.contains(':')
            || user.contains('\n'))
    {
        return Err(KwttyError::invalid(format!(
            "user {user:?} is not a uid or a name of 1 to 64 characters without ':', newline or NUL"
        )));
    }
    let user_default = user.is_empty() || user == "root" || user == "0";
    push_option(
        &mut out,
        TTY_OPT_USER | if user_default { 0 } else { TTY_OPT_CRITICAL },
        user.as_bytes(),
    )?;
    if let Some(detach) = &req.detach {
        if pipes {
            return Err(KwttyError::invalid(
                "only a session on a pty can be detachable",
            ));
        }
        if !validate_session_id(&detach.id) {
            return Err(KwttyError::invalid(format!(
                "session id {:?} is not 1 to 64 of A-Z a-z 0-9 . _ -",
                detach.id
            )));
        }
        let mut value = Vec::with_capacity(4 + detach.id.len());
        value.extend_from_slice(&detach.timeout_ms.to_le_bytes());
        value.extend_from_slice(detach.id.as_bytes());
        // DETACH is deliberately not critical: an old guest opens an
        // ordinary session instead of refusing.
        push_option(&mut out, TTY_OPT_DETACH, &value)?;
    }
    if out.len() > TTY_MAX_PAYLOAD {
        return Err(KwttyError::invalid(format!(
            "the OPEN frame would be {} bytes (at most {TTY_MAX_PAYLOAD}); pass less environment",
            out.len()
        )));
    }
    Ok(out)
}

/// Encode `ATTACH`'s `OPEN` payload: the version and size, a critical
/// `ATTACH` option and, if requested, `REPLAY`.
pub fn encode_attach_payload(
    id: &str,
    size: TermSize,
    replay: bool,
) -> Result<Vec<u8>, KwttyError> {
    if !validate_session_id(id) {
        return Err(KwttyError::invalid(format!(
            "session id {id:?} is not 1 to 64 of A-Z a-z 0-9 . _ -"
        )));
    }
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&TTY_VERSION.to_le_bytes());
    out.extend_from_slice(&size.encode());
    push_option(&mut out, TTY_OPT_ATTACH | TTY_OPT_CRITICAL, id.as_bytes())?;
    if replay {
        push_option(&mut out, TTY_OPT_REPLAY, &[])?;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenedInfo {
    version: u16,
    features: u32,
    pid: u32,
    pts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionKind {
    Pty,
    Pipes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionPhase {
    Opening,
    Open,
    Ended,
    Failed,
}

#[derive(Debug, Default)]
struct Effects {
    opened: Option<OpenedInfo>,
    mismatch: Option<(u32, u32, u32, u32)>,
    end: Option<PtyEnd>,
    error: Option<KwttyError>,
    kill: bool,
    close_conn: bool,
}

#[derive(Debug, Clone)]
struct ExecState {
    max_buffer: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    overflow: bool,
}

/// One open (or opening, or ended) kwtty session.
#[derive(Debug)]
pub struct TtySession {
    key: SessionKey,
    conn: Option<ConnKey>,
    kind: SessionKind,
    phase: SessionPhase,
    open_frame: Vec<u8>,
    deadline_ms: u64,
    retry_at_ms: Option<u64>,
    port: u32,
    size: TermSize,
    detach: Option<DetachRequest>,
    attach: bool,
    session_id: Option<String>,
    expected: Option<TtySessionSnapshot>,
    opened: Option<OpenedInfo>,
    parser: TtyFrameParser,
    stdout: VecDeque<Vec<u8>>,
    stderr: VecDeque<Vec<u8>>,
    buffered_bytes: usize,
    buffer_limit: usize,
    end: Option<PtyEnd>,
    error: Option<KwttyError>,
    close_sent: bool,
    stdin_closed: bool,
    input: Vec<u8>,
    input_offset: usize,
    eof_sent: bool,
    exec: Option<ExecState>,
    exec_result: Option<Result<ExecResult, KwttyError>>,
}

impl TtySession {
    #[allow(clippy::too_many_arguments)]
    fn new(
        key: SessionKey,
        kind: SessionKind,
        open_frame: Vec<u8>,
        port: u32,
        size: TermSize,
        deadline_ms: u64,
        detach: Option<DetachRequest>,
        attach: bool,
        expected: Option<TtySessionSnapshot>,
        buffer_limit: usize,
        exec: Option<ExecState>,
    ) -> Self {
        Self {
            key,
            conn: None,
            kind,
            phase: SessionPhase::Opening,
            open_frame,
            deadline_ms,
            retry_at_ms: None,
            port,
            size,
            detach,
            attach,
            session_id: None,
            expected,
            opened: None,
            parser: TtyFrameParser::new(),
            stdout: VecDeque::new(),
            stderr: VecDeque::new(),
            buffered_bytes: 0,
            buffer_limit,
            end: None,
            error: None,
            close_sent: false,
            stdin_closed: false,
            input: Vec::new(),
            input_offset: 0,
            eof_sent: false,
            exec,
            exec_result: None,
        }
    }

    /// The host's key for this session.
    pub const fn key(&self) -> SessionKey {
        self.key
    }

    /// The vsock connection, if one is currently attached.
    pub const fn conn(&self) -> Option<ConnKey> {
        self.conn
    }

    /// Is this a pty session (false for pipes)?
    pub const fn is_pty(&self) -> bool {
        matches!(self.kind, SessionKind::Pty)
    }

    /// Is this a pipes session?
    pub const fn is_pipes(&self) -> bool {
        matches!(self.kind, SessionKind::Pipes)
    }

    /// Is the session open (OPENED parsed, no end/error)?
    pub const fn is_open(&self) -> bool {
        matches!(self.phase, SessionPhase::Open)
    }

    /// Is it live (open and not ended), i.e. recorded in `ttys`?
    pub const fn is_live(&self) -> bool {
        matches!(self.phase, SessionPhase::Open)
    }

    /// Has it ended?
    pub const fn is_ended(&self) -> bool {
        matches!(self.phase, SessionPhase::Ended | SessionPhase::Failed)
    }

    /// Did it fail?
    pub const fn is_failed(&self) -> bool {
        matches!(self.phase, SessionPhase::Failed)
    }

    /// The program's guest pid once `OPENED` arrived.
    pub fn pid(&self) -> Option<u32> {
        self.opened.map(|o| o.pid)
    }

    /// The pty number once `OPENED` arrived (None for pipes).
    pub fn pts(&self) -> Option<u32> {
        self.opened
            .filter(|_| matches!(self.kind, SessionKind::Pty))
            .map(|o| o.pts)
    }

    /// The protocol version the guest chose.
    pub fn version(&self) -> Option<u16> {
        self.opened.map(|o| o.version)
    }

    /// The guest's feature bits.
    pub fn features(&self) -> u32 {
        self.opened.map_or(0, |o| o.features)
    }

    /// The size last set (spawn/attach, then resize).
    pub const fn size(&self) -> TermSize {
        self.size
    }

    /// The detachable session id, once the guest confirmed it.
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// How the session ended, if it did.
    pub fn end(&self) -> Option<PtyEnd> {
        self.end
    }

    /// The failure, if the session failed.
    pub fn error(&self) -> Option<&KwttyError> {
        self.error.as_ref()
    }

    /// The collected `exec` result, if it is ready.
    pub fn exec_result(&self) -> Option<&Result<ExecResult, KwttyError>> {
        self.exec_result.as_ref()
    }

    /// Take the collected `exec` result.
    pub fn take_exec_result(&mut self) -> Option<Result<ExecResult, KwttyError>> {
        self.exec_result.take()
    }

    /// Bytes of stdout/pty output waiting.
    pub fn stdout_available(&self) -> usize {
        self.stdout.iter().map(Vec::len).sum()
    }

    /// Bytes of stderr waiting.
    pub fn stderr_available(&self) -> usize {
        self.stderr.iter().map(Vec::len).sum()
    }

    /// Take the next stdout (or pty) chunk (a frame payload, so chunk
    /// boundaries are preserved).
    pub fn take_stdout(&mut self) -> Option<Vec<u8>> {
        let chunk = self.stdout.pop_front()?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(chunk.len());
        Some(chunk)
    }

    /// Take the next stderr chunk.
    pub fn take_stderr(&mut self) -> Option<Vec<u8>> {
        let chunk = self.stderr.pop_front()?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(chunk.len());
        Some(chunk)
    }

    /// Drain all currently queued stdout/pty chunks into one buffer.
    pub fn drain_stdout(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(chunk) = self.take_stdout() {
            out.extend_from_slice(&chunk);
        }
        out
    }

    /// Drain all currently queued stderr chunks into one buffer.
    pub fn drain_stderr(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(chunk) = self.take_stderr() {
            out.extend_from_slice(&chunk);
        }
        out
    }

    /// The `ttys` record for this session, if it is a live detachable
    /// session.
    pub fn snapshot(&self) -> Option<TtySessionSnapshot> {
        if !self.is_live() {
            return None;
        }
        let id = self.session_id.as_ref()?;
        let opened = self.opened?;
        Some(TtySessionSnapshot {
            id: id.clone(),
            pid: opened.pid,
            pts: opened.pts,
            cols: self.size.cols,
            rows: self.size.rows,
        })
    }

    fn can_consume(&self) -> bool {
        if !matches!(self.phase, SessionPhase::Opening | SessionPhase::Open) {
            return false;
        }
        if self.exec.is_some() {
            return true;
        }
        self.buffer_limit == 0 || self.buffered_bytes < self.buffer_limit
    }

    fn feed(&mut self, bytes: &[u8]) -> Effects {
        let mut effects = Effects::default();
        if matches!(self.phase, SessionPhase::Ended | SessionPhase::Failed) {
            return effects;
        }
        self.parser.push(bytes);
        while let Some(frame) = self.parser.next() {
            match self.phase {
                SessionPhase::Opening => match frame.kind {
                    TTY_OPENED => match self.accept_opened(&frame.payload) {
                        Ok(info) => {
                            effects.opened = Some(info);
                            if let Some(ref expected) = self.expected {
                                if info.pid != expected.pid || info.pts != expected.pts {
                                    effects.mismatch =
                                        Some((expected.pid, expected.pts, info.pid, info.pts));
                                }
                            }
                        }
                        Err(error) => self.fail(error, &mut effects),
                    },
                    TTY_ERROR => {
                        let error = self.remote_error(&frame.payload);
                        self.fail(error, &mut effects);
                    }
                    TTY_DATA | TTY_EXIT => {
                        self.fail(
                            KwttyError::protocol(format!(
                                "frame type {} before OPENED",
                                frame.kind
                            )),
                            &mut effects,
                        );
                    }
                    _ if frame.flags & TTY_FLAG_CRITICAL != 0 => {
                        self.fail(
                            KwttyError::protocol(format!(
                                "an unknown critical frame (type {}) before OPENED",
                                frame.kind
                            )),
                            &mut effects,
                        );
                    }
                    _ => {}
                },
                SessionPhase::Open => match frame.kind {
                    TTY_DATA => self.push_output(false, &frame.payload, &mut effects),
                    TTY_STDERR => {
                        if matches!(self.kind, SessionKind::Pipes) {
                            self.push_output(true, &frame.payload, &mut effects);
                        }
                    }
                    TTY_EXIT => self.on_exit(&frame.payload, &mut effects),
                    TTY_ERROR => {
                        let error = self.remote_error(&frame.payload);
                        self.fail(error, &mut effects);
                    }
                    TTY_OPENED => {
                        self.fail(KwttyError::protocol("a second OPENED frame"), &mut effects)
                    }
                    _ if frame.flags & TTY_FLAG_CRITICAL != 0 => self.fail(
                        KwttyError::protocol(format!(
                            "an unknown critical frame (type {})",
                            frame.kind
                        )),
                        &mut effects,
                    ),
                    _ => {}
                },
                SessionPhase::Ended | SessionPhase::Failed => break,
            }
            if matches!(self.phase, SessionPhase::Ended | SessionPhase::Failed) {
                break;
            }
        }
        effects
    }

    fn accept_opened(&mut self, payload: &[u8]) -> Result<OpenedInfo, KwttyError> {
        if payload.len() < 14 {
            return Err(KwttyError::protocol(format!(
                "an OPENED frame of {} bytes (need 14)",
                payload.len()
            )));
        }
        let version = u16::from_le_bytes([payload[0], payload[1]]);
        if version < 1 || version > TTY_VERSION {
            return Err(KwttyError::protocol(format!(
                "the guest chose version {version} (this client speaks 1 to {TTY_VERSION})"
            )));
        }
        let features = u32::from_le_bytes(payload[2..6].try_into().expect("4 bytes"));
        let pid = u32::from_le_bytes(payload[6..10].try_into().expect("4 bytes"));
        let pts = u32::from_le_bytes(payload[10..14].try_into().expect("4 bytes"));
        let info = OpenedInfo {
            version,
            features,
            pid,
            pts,
        };
        self.opened = Some(info);
        self.session_id = if self.attach {
            self.expected
                .as_ref()
                .map(|snapshot| snapshot.id.clone())
                .or_else(|| self.detach.as_ref().map(|d| d.id.clone()))
        } else if features & TTY_FEATURE_DETACH != 0 {
            self.detach.as_ref().map(|d| d.id.clone())
        } else {
            None
        };
        self.phase = SessionPhase::Open;
        Ok(info)
    }

    fn remote_error(&self, payload: &[u8]) -> KwttyError {
        let message = String::from_utf8_lossy(payload).into_owned();
        if self.attach
            && (message.starts_with("ENOENT:") || message == "unknown critical OPEN option")
        {
            KwttyError::new(KwttyErrorCode::NoEntry, message)
        } else {
            KwttyError::remote(message)
        }
    }

    fn push_output(&mut self, stderr: bool, payload: &[u8], effects: &mut Effects) {
        if payload.is_empty() {
            return;
        }
        if let Some(exec) = &mut self.exec {
            if exec.overflow {
                return;
            }
            let target = if stderr {
                &mut exec.stderr
            } else {
                &mut exec.stdout
            };
            if target.len() + payload.len() > exec.max_buffer {
                exec.overflow = true;
                if self.error.is_none() {
                    let name = if stderr { "stderr" } else { "stdout" };
                    let max = exec.max_buffer;
                    self.error = Some(KwttyError::new(
                        KwttyErrorCode::NoBuffers,
                        format!(
                            "{name} went over maxBuffer ({max} bytes); the program got SIGKILL"
                        ),
                    ));
                    effects.kill = true;
                }
                return;
            }
            target.extend_from_slice(payload);
            return;
        }
        if stderr {
            self.stderr.push_back(payload.to_vec());
        } else {
            self.stdout.push_back(payload.to_vec());
        }
        self.buffered_bytes += payload.len();
    }

    fn on_exit(&mut self, payload: &[u8], effects: &mut Effects) {
        if payload.len() < 3 {
            self.fail(
                KwttyError::protocol(format!("an EXIT frame of {} bytes", payload.len())),
                effects,
            );
            return;
        }
        let end = match payload[0] {
            0 => PtyEnd::Exit { code: payload[1] },
            1 => PtyEnd::Signal {
                signal: payload[1],
                core_dumped: payload[2] == 1,
            },
            how => {
                self.fail(
                    KwttyError::protocol(format!("EXIT with how {how}")),
                    effects,
                );
                return;
            }
        };
        self.finish_with_end(end, effects);
    }

    fn finish_with_end(&mut self, end: PtyEnd, effects: &mut Effects) {
        if matches!(self.phase, SessionPhase::Ended | SessionPhase::Failed) {
            return;
        }
        self.end = Some(end);
        self.phase = SessionPhase::Ended;
        effects.end = Some(end);
        effects.close_conn = true;
        self.complete_exec();
    }

    fn fail(&mut self, error: KwttyError, effects: &mut Effects) {
        if matches!(self.phase, SessionPhase::Ended | SessionPhase::Failed) {
            return;
        }
        self.error = Some(error.clone());
        self.phase = SessionPhase::Failed;
        effects.error = Some(error);
        effects.close_conn = true;
        if self.exec.is_some() {
            let error = self.error.clone().expect("just set");
            self.exec_result = Some(Err(error));
        }
    }

    fn complete_exec(&mut self) {
        let Some(exec) = self.exec.take() else {
            return;
        };
        if let Some(error) = &self.error {
            self.exec_result = Some(Err(error.clone()));
            return;
        }
        let Some(end) = self.end else {
            return;
        };
        let (exit_code, signal, core_dumped) = match end {
            PtyEnd::Exit { code } => (Some(code), None, false),
            PtyEnd::Signal {
                signal,
                core_dumped,
            } => (None, Some(signal), core_dumped),
            PtyEnd::Closed | PtyEnd::Lost => {
                self.exec_result = Some(Err(KwttyError::new(
                    KwttyErrorCode::ConnectionReset,
                    "the session was lost before the program exited",
                )));
                return;
            }
        };
        self.exec_result = Some(Ok(ExecResult {
            stdout: exec.stdout,
            stderr: exec.stderr,
            exit_code,
            signal,
            core_dumped,
        }));
    }

    fn on_lost(&mut self, how: VsockClose, effects: &mut Effects) {
        if matches!(self.phase, SessionPhase::Ended | SessionPhase::Failed) {
            return;
        }
        if matches!(self.phase, SessionPhase::Opening) {
            let (code, message) = match how {
                VsockClose::Restored | VsockClose::KernelExited => (
                    KwttyErrorCode::ConnectionAborted,
                    "the kernel exited before the session opened",
                ),
                _ => (
                    KwttyErrorCode::ConnectionReset,
                    "the connection was reset before OPENED",
                ),
            };
            self.fail(KwttyError::new(code, message), effects);
            return;
        }
        self.finish_with_end(PtyEnd::Lost, effects);
    }

    fn on_shutdown_send(&mut self, effects: &mut Effects) {
        if matches!(self.phase, SessionPhase::Open) {
            // EXIT normally arrives before the shutdown; without it the
            // session is lost.
            self.finish_with_end(PtyEnd::Lost, effects);
        } else if matches!(self.phase, SessionPhase::Opening) {
            self.fail(
                KwttyError::new(
                    KwttyErrorCode::ConnectionReset,
                    "the connection ended before OPENED",
                ),
                effects,
            );
        }
    }

    fn on_host_close(&mut self, effects: &mut Effects) {
        if matches!(self.phase, SessionPhase::Ended | SessionPhase::Failed) {
            return;
        }
        if matches!(self.phase, SessionPhase::Opening) {
            self.fail(
                KwttyError::new(
                    KwttyErrorCode::Aborted,
                    "the session was closed while opening",
                ),
                effects,
            );
            return;
        }
        self.finish_with_end(PtyEnd::Closed, effects);
    }

    fn on_host_abort(&mut self, effects: &mut Effects) {
        if matches!(self.phase, SessionPhase::Ended | SessionPhase::Failed) {
            return;
        }
        self.fail(
            KwttyError::new(KwttyErrorCode::Aborted, "the session was aborted"),
            effects,
        );
    }
}

/// The kwtty session manager.
#[derive(Debug)]
pub struct KwttyHost {
    config: KwttyConfig,
    sessions: BTreeMap<SessionKey, TtySession>,
    conn_sessions: BTreeMap<ConnKey, SessionKey>,
    next_session: u64,
    events: VecDeque<KwttyEvent>,
}

impl Default for KwttyHost {
    fn default() -> Self {
        Self::new()
    }
}

impl KwttyHost {
    /// A manager with the default configuration.
    pub fn new() -> Self {
        Self::with_config(KwttyConfig::default())
    }

    /// A manager with explicit configuration.
    pub fn with_config(config: KwttyConfig) -> Self {
        Self {
            config,
            sessions: BTreeMap::new(),
            conn_sessions: BTreeMap::new(),
            next_session: 0,
            events: VecDeque::new(),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &KwttyConfig {
        &self.config
    }

    fn next_key(&mut self) -> SessionKey {
        self.next_session += 1;
        SessionKey(self.next_session)
    }

    /// Open a session (pty or pipes) in the guest.
    ///
    /// This validates and encodes the `OPEN` frame, starts the vsock
    /// connection and returns at once. The handshake completes in
    /// [`Self::poll`]; `OPENED`, `ERROR`, the timeout and connect retries
    /// all surface there. Bad options fail here, before any connection.
    pub fn spawn(
        &mut self,
        vsock: &mut VsockHost,
        request: &SpawnRequest,
        now_ms: u64,
    ) -> Result<SessionKey, KwttyError> {
        let payload = encode_open_payload(request)?;
        let frame = encode_frame(TTY_OPEN, 0, &payload)?;
        let kind = match request.pty {
            PtyMode::Pty(_) => SessionKind::Pty,
            PtyMode::Pipes => SessionKind::Pipes,
        };
        self.open_session(
            vsock,
            kind,
            frame,
            request.port,
            request.wire_size(),
            request.detach.clone(),
            false,
            None,
            request.timeout_ms,
            None,
            now_ms,
        )
    }

    /// Run a program on pipes, feed it `input` and collect the result.
    ///
    /// Returns at once; the result is available from
    /// [`TtySession::take_exec_result`] (or [`Self::take_exec_result`]) once
    /// [`Self::poll`] reports the session ended.
    pub fn exec(
        &mut self,
        vsock: &mut VsockHost,
        request: &ExecRequest,
        now_ms: u64,
    ) -> Result<SessionKey, KwttyError> {
        if request.spawn.detach.is_some() {
            return Err(KwttyError::invalid(
                "exec() cannot open a detachable session",
            ));
        }
        if request.spawn.program.as_deref().is_none_or(str::is_empty) {
            return Err(KwttyError::invalid("exec() needs a program"));
        }
        let mut spawn = request.spawn.clone();
        spawn.pty = PtyMode::Pipes;
        let payload = encode_open_payload(&spawn)?;
        let frame = encode_frame(TTY_OPEN, 0, &payload)?;
        let max_buffer = if request.max_buffer == 0 {
            self.config.max_exec_buffer
        } else {
            request.max_buffer
        };
        let exec = ExecState {
            max_buffer,
            stdout: Vec::new(),
            stderr: Vec::new(),
            overflow: false,
        };
        let key = self.open_session(
            vsock,
            SessionKind::Pipes,
            frame,
            spawn.port,
            spawn.wire_size(),
            None,
            false,
            None,
            spawn.timeout_ms,
            Some(exec),
            now_ms,
        )?;
        if let Some(session) = self.sessions.get_mut(&key) {
            session.input = request.input.clone();
        }
        Ok(key)
    }

    /// Take over a detachable session by its snapshot record.
    pub fn attach(
        &mut self,
        vsock: &mut VsockHost,
        saved: &TtySessionSnapshot,
        options: &AttachOptions,
        now_ms: u64,
    ) -> Result<SessionKey, KwttyError> {
        let size = options
            .size
            .unwrap_or_else(|| TermSize::new(saved.cols, saved.rows));
        let payload = encode_attach_payload(&saved.id, size, options.replay)?;
        let frame = encode_frame(TTY_OPEN, 0, &payload)?;
        let detach = DetachRequest::new(saved.id.clone());
        self.open_session(
            vsock,
            SessionKind::Pty,
            frame,
            options.port,
            size,
            Some(detach),
            true,
            Some(saved.clone()),
            options.timeout_ms,
            None,
            now_ms,
        )
    }

    /// Take over a detachable session by id.
    pub fn attach_by_id(
        &mut self,
        vsock: &mut VsockHost,
        id: &str,
        options: &AttachOptions,
        now_ms: u64,
    ) -> Result<SessionKey, KwttyError> {
        let size = options.size.unwrap_or_default();
        let payload = encode_attach_payload(id, size, options.replay)?;
        let frame = encode_frame(TTY_OPEN, 0, &payload)?;
        let detach = DetachRequest::new(id);
        self.open_session(
            vsock,
            SessionKind::Pty,
            frame,
            options.port,
            size,
            Some(detach),
            true,
            None,
            options.timeout_ms,
            None,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_session(
        &mut self,
        vsock: &mut VsockHost,
        kind: SessionKind,
        open_frame: Vec<u8>,
        port: u32,
        size: TermSize,
        detach: Option<DetachRequest>,
        attach: bool,
        expected: Option<TtySessionSnapshot>,
        timeout_ms: u64,
        exec: Option<ExecState>,
        now_ms: u64,
    ) -> Result<SessionKey, KwttyError> {
        if !vsock.enabled() {
            return Err(KwttyError::new(
                KwttyErrorCode::NoDevice,
                "spawn()/exec()/attach() needs the vsock device, which this host does not have",
            ));
        }
        if let Some(reason) = vsock.down_reason() {
            return Err(KwttyError::new(
                KwttyErrorCode::ConnectionAborted,
                format!("the kernel exited: {reason}"),
            ));
        }
        let key = self.next_key();
        let buffer_limit = if exec.is_some() {
            0
        } else {
            self.config.max_session_buffer
        };
        let deadline_ms = now_ms.saturating_add(timeout_ms);
        let session = TtySession::new(
            key,
            kind,
            open_frame,
            port,
            size,
            deadline_ms,
            detach,
            attach,
            expected,
            buffer_limit,
            exec,
        );
        self.sessions.insert(key, session);
        if let Err(error) = self.start_open(key, vsock, now_ms) {
            self.sessions.remove(&key);
            return Err(error);
        }
        Ok(key)
    }

    fn start_open(
        &mut self,
        key: SessionKey,
        vsock: &mut VsockHost,
        now_ms: u64,
    ) -> Result<(), KwttyError> {
        let (port, deadline_ms, open_frame) = {
            let Some(session) = self.sessions.get_mut(&key) else {
                return Ok(());
            };
            let old = session.conn.take();
            if let Some(conn) = old {
                self.conn_sessions.remove(&conn);
            }
            if now_ms >= session.deadline_ms {
                return Err(KwttyError::new(
                    KwttyErrorCode::TimedOut,
                    format!(
                        "no terminal server on vsock port {} within the timeout",
                        session.port
                    ),
                ));
            }
            session.retry_at_ms = None;
            session.parser.clear();
            (
                session.port,
                session.deadline_ms,
                session.open_frame.clone(),
            )
        };
        let remaining = deadline_ms.saturating_sub(now_ms).max(1);
        match vsock.connect_with_timeout(port, remaining, now_ms) {
            Ok(conn) => {
                if let Some(session) = self.sessions.get_mut(&key) {
                    session.conn = Some(conn);
                }
                self.conn_sessions.insert(conn, key);
                if let Err(error) = vsock.write(conn, &open_frame) {
                    vsock.reset(conn);
                    self.conn_sessions.remove(&conn);
                    if let Some(session) = self.sessions.get_mut(&key) {
                        session.conn = None;
                        session.retry_at_ms =
                            Some(now_ms.saturating_add(self.config.retry_interval_ms));
                    }
                    if error.code == VsockErrorCode::NoDevice {
                        return Err(KwttyError::from_vsock(&error));
                    }
                }
                Ok(())
            }
            Err(error) if error.code == VsockErrorCode::QueueFull => {
                if let Some(session) = self.sessions.get_mut(&key) {
                    session.retry_at_ms =
                        Some(now_ms.saturating_add(self.config.retry_interval_ms));
                }
                Ok(())
            }
            Err(error) => Err(KwttyError::from_vsock(&error)),
        }
    }

    /// Drive the state machine. Call between guest entries with the host's
    /// monotonic time; returns everything that happened since the last call.
    pub fn poll(&mut self, vsock: &mut VsockHost, now_ms: u64) -> Vec<KwttyEvent> {
        vsock.poll(now_ms);
        let keys: Vec<SessionKey> = self.sessions.keys().copied().collect();
        for key in &keys {
            self.pump_session(*key, vsock, now_ms);
        }
        let mut deferred = Vec::new();
        while let Some(event) = vsock.next_event() {
            if self.event_is_ours(&event) {
                self.handle_vsock_event(event, vsock, now_ms);
            } else {
                deferred.push(event);
            }
        }
        if !deferred.is_empty() {
            vsock.push_events_front(deferred);
        }
        for key in &keys {
            self.feed_input(*key, vsock);
        }
        for key in keys {
            self.check_opening(key, vsock, now_ms);
        }
        self.reap_own(vsock);
        self.events.drain(..).collect()
    }

    /// Does this vsock event belong to a kwtty connection?
    fn event_is_ours(&self, event: &VsockEvent) -> bool {
        match event {
            VsockEvent::Connected { conn }
            | VsockEvent::ConnectFailed { conn, .. }
            | VsockEvent::Data { conn, .. }
            | VsockEvent::Shutdown { conn, .. }
            | VsockEvent::Closed { conn, .. } => self.conn_sessions.contains_key(conn),
            VsockEvent::DeviceReady { .. }
            | VsockEvent::Accepted { .. }
            | VsockEvent::Adopted { .. } => false,
        }
    }

    /// Handle one vsock event if it belongs to a kwtty connection. The
    /// caller can route the rest to another consumer (9p, raw sockets).
    /// Returns false when the event was not ours.
    pub fn handle_event(&mut self, vsock: &mut VsockHost, event: &VsockEvent, now_ms: u64) -> bool {
        if !self.event_is_ours(event) {
            return false;
        }
        self.handle_vsock_event(event.clone(), vsock, now_ms);
        true
    }

    fn reap_own(&self, vsock: &mut VsockHost) {
        let conns: Vec<ConnKey> = self
            .sessions
            .values()
            .filter_map(TtySession::conn)
            .collect();
        for conn in conns {
            vsock.reap_closed_connection(conn);
        }
    }

    fn pump_session(&mut self, key: SessionKey, vsock: &mut VsockHost, now_ms: u64) {
        loop {
            let effects = {
                let Some(session) = self.sessions.get_mut(&key) else {
                    return;
                };
                if !session.can_consume() {
                    break;
                }
                let Some(conn) = session.conn else {
                    break;
                };
                let available = vsock.rx_available(conn);
                if available == 0 {
                    break;
                }
                let bytes = vsock.take_rx(conn, available.min(16 * 1024));
                if bytes.is_empty() {
                    break;
                }
                session.feed(&bytes)
            };
            let terminal = effects.end.is_some() || effects.error.is_some();
            self.apply_effects(key, effects, vsock, now_ms);
            if terminal {
                break;
            }
        }
    }

    fn apply_effects(
        &mut self,
        key: SessionKey,
        effects: Effects,
        vsock: &mut VsockHost,
        now_ms: u64,
    ) {
        if let Some(info) = effects.opened {
            self.events.push_back(KwttyEvent::Opened {
                session: key,
                pid: info.pid,
                pts: info.pts,
                features: info.features,
            });
            self.feed_input(key, vsock);
        }
        if let Some((expected_pid, expected_pts, actual_pid, actual_pts)) = effects.mismatch {
            self.events.push_back(KwttyEvent::AttachMismatch {
                session: key,
                expected_pid,
                expected_pts,
                actual_pid,
                actual_pts,
            });
        }
        if effects.kill {
            let _ = self.send_signal(key, vsock, "KILL");
        }
        if let Some(end) = effects.end {
            self.events
                .push_back(KwttyEvent::Exited { session: key, end });
        }
        if let Some(error) = effects.error {
            self.events.push_back(KwttyEvent::Failed {
                session: key,
                error,
            });
        }
        if effects.close_conn {
            if let Some(conn) = self.sessions.get(&key).and_then(TtySession::conn) {
                if !self.sessions.get(&key).is_some_and(|s| s.close_sent) {
                    if let Some(session) = self.sessions.get_mut(&key) {
                        session.close_sent = true;
                    }
                    vsock.close(conn);
                }
            }
        }
        let _ = now_ms;
    }

    fn feed_input(&mut self, key: SessionKey, vsock: &mut VsockHost) {
        loop {
            let actions = {
                let Some(session) = self.sessions.get_mut(&key) else {
                    return;
                };
                if session.exec.is_none() || !session.is_open() {
                    return;
                }
                let Some(conn) = session.conn else {
                    return;
                };
                if vsock.tx_pending(conn) >= self.config.max_tx_pending {
                    return;
                }
                if session.input_offset < session.input.len() {
                    let end = (session.input_offset + TTY_MAX_WRITE).min(session.input.len());
                    let chunk = session.input[session.input_offset..end].to_vec();
                    session.input_offset = end;
                    Some((conn, Some(chunk)))
                } else if !session.eof_sent {
                    session.eof_sent = true;
                    Some((conn, None))
                } else {
                    None
                }
            };
            let Some((conn, chunk)) = actions else {
                return;
            };
            let frame = match chunk {
                Some(chunk) => match encode_frame(TTY_DATA, 0, &chunk) {
                    Ok(frame) => frame,
                    Err(_) => return,
                },
                None => match encode_frame(TTY_EOF, 0, &[]) {
                    Ok(frame) => frame,
                    Err(_) => return,
                },
            };
            if vsock.write(conn, &frame).is_err() {
                return;
            }
        }
    }

    fn handle_vsock_event(&mut self, event: VsockEvent, vsock: &mut VsockHost, now_ms: u64) {
        match event {
            VsockEvent::Connected { .. }
            | VsockEvent::Data { .. }
            | VsockEvent::Adopted { .. }
            | VsockEvent::DeviceReady { .. }
            | VsockEvent::Accepted { .. } => {}
            VsockEvent::ConnectFailed { conn, error } => {
                let Some(key) = self.conn_sessions.remove(&conn) else {
                    return;
                };
                let Some(session) = self.sessions.get_mut(&key) else {
                    return;
                };
                if session.conn == Some(conn) {
                    session.conn = None;
                }
                if !matches!(session.phase, SessionPhase::Opening) {
                    return;
                }
                if error.code == VsockErrorCode::ConnectionRefused && now_ms < session.deadline_ms {
                    session.retry_at_ms =
                        Some(now_ms.saturating_add(self.config.retry_interval_ms));
                    return;
                }
                let mapped = KwttyError::from_vsock(&error);
                let mut effects = Effects::default();
                session.fail(mapped, &mut effects);
                self.apply_effects(key, effects, vsock, now_ms);
            }
            VsockEvent::Shutdown { conn, send, .. } => {
                let Some(key) = self.conn_sessions.get(&conn).copied() else {
                    return;
                };
                if send {
                    self.pump_session(key, vsock, now_ms);
                    let effects = {
                        let Some(session) = self.sessions.get_mut(&key) else {
                            return;
                        };
                        let mut effects = Effects::default();
                        session.on_shutdown_send(&mut effects);
                        effects
                    };
                    self.apply_effects(key, effects, vsock, now_ms);
                }
            }
            VsockEvent::Closed { conn, how } => {
                let Some(key) = self.conn_sessions.remove(&conn) else {
                    return;
                };
                self.pump_session(key, vsock, now_ms);
                let effects = {
                    let Some(session) = self.sessions.get_mut(&key) else {
                        return;
                    };
                    let mut effects = Effects::default();
                    session.on_lost(how, &mut effects);
                    effects
                };
                self.apply_effects(key, effects, vsock, now_ms);
            }
        }
    }

    fn check_opening(&mut self, key: SessionKey, vsock: &mut VsockHost, now_ms: u64) {
        let (opening, deadline, retry, port) = {
            let Some(session) = self.sessions.get_mut(&key) else {
                return;
            };
            if !matches!(session.phase, SessionPhase::Opening) {
                return;
            }
            (
                session.conn.is_none(),
                session.deadline_ms,
                session.retry_at_ms,
                session.port,
            )
        };
        if now_ms >= deadline {
            let conn = self.sessions.get_mut(&key).and_then(|s| s.conn.take());
            if let Some(conn) = conn {
                vsock.reset(conn);
                self.conn_sessions.remove(&conn);
            }
            let error = KwttyError::new(
                KwttyErrorCode::TimedOut,
                format!("no terminal server on vsock port {port} within the timeout"),
            );
            let effects = {
                let Some(session) = self.sessions.get_mut(&key) else {
                    return;
                };
                let mut effects = Effects::default();
                session.fail(error, &mut effects);
                effects
            };
            self.apply_effects(key, effects, vsock, now_ms);
            return;
        }
        if opening && retry.is_some_and(|at| now_ms >= at) {
            if let Err(error) = self.start_open(key, vsock, now_ms) {
                let effects = {
                    let Some(session) = self.sessions.get_mut(&key) else {
                        return;
                    };
                    let mut effects = Effects::default();
                    session.fail(error, &mut effects);
                    effects
                };
                self.apply_effects(key, effects, vsock, now_ms);
            }
        }
    }

    /// Write to a pty or to a pipe's stdin. Data is split into `DATA` frames
    /// of at most [`TTY_MAX_WRITE`] bytes.
    pub fn write(
        &mut self,
        vsock: &mut VsockHost,
        key: SessionKey,
        data: &[u8],
    ) -> Result<(), KwttyError> {
        if data.is_empty() {
            return Ok(());
        }
        let session = self
            .sessions
            .get(&key)
            .ok_or_else(|| broken_pipe("no such session"))?;
        if session.is_ended() || !session.is_open() {
            return Err(broken_pipe("the session has ended"));
        }
        if session.stdin_closed {
            return Err(broken_pipe("stdin is closed"));
        }
        let conn = session
            .conn
            .ok_or_else(|| broken_pipe("the session is not connected"))?;
        for chunk in data.chunks(TTY_MAX_WRITE) {
            let frame = encode_frame(TTY_DATA, 0, chunk)?;
            vsock
                .write(conn, &frame)
                .map_err(|error| KwttyError::new(KwttyErrorCode::BrokenPipe, error.message))?;
        }
        Ok(())
    }

    /// Close a pipe session's stdin (`EOF`).
    pub fn send_eof(&mut self, vsock: &mut VsockHost, key: SessionKey) -> Result<(), KwttyError> {
        let session = self
            .sessions
            .get(&key)
            .ok_or_else(|| broken_pipe("no such session"))?;
        if !session.is_pipes() {
            return Err(KwttyError::invalid("EOF is only for pipes"));
        }
        if session.stdin_closed {
            return Ok(());
        }
        if !session.is_open() {
            return Err(broken_pipe("the session has ended"));
        }
        let conn = session
            .conn
            .ok_or_else(|| broken_pipe("the session is not connected"))?;
        let frame = encode_frame(TTY_EOF, 0, &[])?;
        vsock
            .write(conn, &frame)
            .map_err(|error| KwttyError::new(KwttyErrorCode::BrokenPipe, error.message))?;
        if let Some(session) = self.sessions.get_mut(&key) {
            session.stdin_closed = true;
        }
        Ok(())
    }

    /// Set the pty window size (a `RESIZE` frame). A no-op once ended.
    pub fn resize(
        &mut self,
        vsock: &mut VsockHost,
        key: SessionKey,
        size: TermSize,
    ) -> Result<(), KwttyError> {
        let session = self
            .sessions
            .get(&key)
            .ok_or_else(|| KwttyError::invalid("no such session"))?;
        if !session.is_pty() {
            return Err(KwttyError::invalid("resize() is only for a pty"));
        }
        if session.is_ended() || !session.is_open() {
            return Ok(());
        }
        let conn = session
            .conn
            .ok_or_else(|| broken_pipe("the session is not connected"))?;
        let frame = encode_frame(TTY_RESIZE, 0, &encode_resize_payload(size))?;
        vsock
            .write(conn, &frame)
            .map_err(|error| KwttyError::new(KwttyErrorCode::BrokenPipe, error.message))?;
        if let Some(session) = self.sessions.get_mut(&key) {
            session.size = size;
        }
        Ok(())
    }

    /// Send a signal to the program ("TERM" or "SIGTERM"; default `HUP` on
    /// a pty, `TERM` on pipes). A no-op once ended.
    pub fn kill(
        &mut self,
        vsock: &mut VsockHost,
        key: SessionKey,
        signal: Option<&str>,
    ) -> Result<(), KwttyError> {
        let default =
            self.sessions
                .get(&key)
                .map_or("HUP", |s| if s.is_pipes() { "TERM" } else { "HUP" });
        self.send_signal(key, vsock, signal.unwrap_or(default))
    }

    fn send_signal(
        &mut self,
        key: SessionKey,
        vsock: &mut VsockHost,
        signal: &str,
    ) -> Result<(), KwttyError> {
        let name = signal.strip_prefix("SIG").unwrap_or(signal);
        if !TTY_SIGNALS.contains(&name) {
            return Err(KwttyError::invalid(format!("unknown signal {signal:?}")));
        }
        let session = self
            .sessions
            .get(&key)
            .ok_or_else(|| broken_pipe("no such session"))?;
        if session.is_ended() || !session.is_open() {
            return Ok(());
        }
        let conn = session
            .conn
            .ok_or_else(|| broken_pipe("the session is not connected"))?;
        let frame = encode_frame(TTY_SIGNAL, TTY_FLAG_CRITICAL, name.as_bytes())?;
        vsock
            .write(conn, &frame)
            .map_err(|error| KwttyError::new(KwttyErrorCode::BrokenPipe, error.message))?;
        Ok(())
    }

    /// Hang up: the session gets `SIGHUP` from the guest, and the vsock
    /// connection is closed both ways. The session ends with
    /// [`PtyEnd::Closed`].
    pub fn close(&mut self, vsock: &mut VsockHost, key: SessionKey) -> Result<(), KwttyError> {
        let Some(session) = self.sessions.get_mut(&key) else {
            return Ok(());
        };
        if session.is_ended() {
            return Ok(());
        }
        let mut effects = Effects::default();
        session.on_host_close(&mut effects);
        self.apply_effects(key, effects, vsock, 0);
        Ok(())
    }

    /// Abort: while opening, fail with `ABORTED` and reset the connection;
    /// once open, send `SIGKILL`, fail with `ABORTED` and reset the
    /// connection. (The JS `exec()` abort path.)
    pub fn abort(&mut self, vsock: &mut VsockHost, key: SessionKey) -> Result<(), KwttyError> {
        let (exists, was_open, conn) = {
            let Some(session) = self.sessions.get(&key) else {
                return Ok(());
            };
            if session.is_ended() {
                return Ok(());
            }
            (true, session.is_open(), session.conn)
        };
        if !exists {
            return Ok(());
        }
        if was_open {
            let _ = self.send_signal(key, vsock, "KILL");
        }
        let effects = {
            let Some(session) = self.sessions.get_mut(&key) else {
                return Ok(());
            };
            let mut effects = Effects::default();
            session.on_host_abort(&mut effects);
            effects
        };
        if let Some(conn) = conn {
            vsock.reset(conn);
            self.conn_sessions.remove(&conn);
        }
        self.apply_effects(key, effects, vsock, 0);
        Ok(())
    }

    /// The session, if known.
    pub fn session(&self, key: SessionKey) -> Option<&TtySession> {
        self.sessions.get(&key)
    }

    /// All sessions, in key order.
    pub fn sessions(&self) -> impl Iterator<Item = &TtySession> + '_ {
        self.sessions.values()
    }

    /// Number of sessions (ended ones stay until removed).
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Remove a session from the manager. Returns the removed session.
    pub fn remove_session(&mut self, key: SessionKey) -> Option<TtySession> {
        let session = self.sessions.remove(&key)?;
        if let Some(conn) = session.conn {
            self.conn_sessions.remove(&conn);
        }
        Some(session)
    }

    /// The live detachable sessions, as a snapshot's `ttys` records them.
    pub fn ttys(&self) -> Vec<TtySessionSnapshot> {
        self.sessions
            .values()
            .filter_map(TtySession::snapshot)
            .collect()
    }

    /// [`Self::ttys`], named for the snapshot field.
    pub fn snapshot_sessions(&self) -> Vec<TtySessionSnapshot> {
        self.ttys()
    }

    /// Take the next stdout/pty chunk of a session.
    pub fn take_stdout(&mut self, key: SessionKey) -> Option<Vec<u8>> {
        self.sessions.get_mut(&key)?.take_stdout()
    }

    /// Take the next stderr chunk of a session.
    pub fn take_stderr(&mut self, key: SessionKey) -> Option<Vec<u8>> {
        self.sessions.get_mut(&key)?.take_stderr()
    }

    /// Drain all queued stdout/pty chunks.
    pub fn drain_stdout(&mut self, key: SessionKey) -> Vec<u8> {
        self.sessions
            .get_mut(&key)
            .map_or_else(Vec::new, TtySession::drain_stdout)
    }

    /// Drain all queued stderr chunks.
    pub fn drain_stderr(&mut self, key: SessionKey) -> Vec<u8> {
        self.sessions
            .get_mut(&key)
            .map_or_else(Vec::new, TtySession::drain_stderr)
    }

    /// Take an `exec` result, if ready.
    pub fn take_exec_result(&mut self, key: SessionKey) -> Option<Result<ExecResult, KwttyError>> {
        self.sessions.get_mut(&key)?.take_exec_result()
    }

    /// The kernel exited: fail opening sessions with `ECONNABORTED`, end
    /// open ones with [`PtyEnd::Lost`], and mark the vsock host down.
    pub fn shutdown(&mut self, vsock: &mut VsockHost) {
        for key in self.sessions.keys().copied().collect::<Vec<_>>() {
            let effects = {
                let Some(session) = self.sessions.get_mut(&key) else {
                    continue;
                };
                let mut effects = Effects::default();
                session.on_lost(VsockClose::KernelExited, &mut effects);
                effects
            };
            self.apply_effects(key, effects, vsock, 0);
        }
        vsock.shutdown("the kernel exited");
    }
}

fn broken_pipe(message: impl Into<String>) -> KwttyError {
    KwttyError::new(KwttyErrorCode::BrokenPipe, message)
}
