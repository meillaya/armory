//! The 9p mount surface and the `--put` copy plan.
//!
//! **Status: the 9P2000.L wire server is not implemented here.** The guest's
//! `kw9p` is a 9p client that connects to host CID 2 port 564 and mounts a
//! host file system; the JS reference is `.build/unkernel/js/core/9p.ts`.
//! Implementing that server (Tversion/Tattach/Twalk/Tlopen/Tread/Twrite/
//! Treaddir/Tclunk, fids, snapshot/restore of quiet sessions) is the one
//! remaining protocol in the approved armory plan and is deliberately left
//! as a TODO: it is independent of kwtty, and the base workflow works
//! without it.
//!
//! What this module does provide is the part the host CLI needs before the
//! wire server exists:
//!
//! - [`P9_PORT`], [`P9_MSIZE`] and [`P9_VERSION`] — the constants the socket
//!   server and the guest must agree on.
//! - [`MountSpec`] — a validated guest mount point, read-only flag and
//!   request timeout, plus the guest command (`kwbox 9p EXPORT PATH [ro]`)
//!   and unmount command that the host runs through kwtty.
//! - [`PutSpec`] — the `--put HOSTFILE:GUESTPATH[:MODE]` option and the
//!   mount/copy/chmod plan (`mount /run/armory-put/N`, then `cp` and
//!   `chmod`) that `record --put` uses today.
//! - [`NinepConfig`] — the host's mount/put list.
//!
//! The wire server can be added later without changing these types: it will
//! consume [`MountSpec`]s, listen on [`P9_PORT`], and call
//! `VsockHost::listen`/`accept`/`take_rx`/`write` like the JS `serve9p`.
//! The snapshot contract will then need `VsockHost::adopt` plus a
//! `KeepKey` per quiet 9p session (the vsock side already supports both).

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The 9p server's vsock port (the 9P well-known port; `kw9p`'s).
pub const P9_PORT: u32 = 564;
/// The msize the server offers: the largest message, header included.
pub const P9_MSIZE: u32 = 128 * 1024;
/// The 9P dialect spoken by the guest.
pub const P9_VERSION: &str = "9P2000.L";
/// The guest tool that mounts a host file system (`guest/src/kwbox.c`).
pub const KWBOX: &str = "/usr/bin/kwbox";
/// The mount point prefix `record --put` gives each host directory.
pub const PUT_MOUNT_PREFIX: &str = "/run/armory-put";

/// A 9p/mount configuration error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NinepError {
    /// A short errno-like name.
    pub code: &'static str,
    /// Human-readable detail.
    pub message: String,
}

impl NinepError {
    /// Build an error.
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for NinepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "9p: {}: {}", self.code, self.message)
    }
}

impl std::error::Error for NinepError {}

/// Normalize a guest mount path the way the JS SDK does: absolute, no NUL
/// or comma, no `..`, no trailing slash, `//` and `.` collapsed, and `/`
/// itself is refused (the host does not overmount the guest's root).
pub fn normalize_guest_path(path: &str) -> Result<String, NinepError> {
    if !path.starts_with('/') {
        return Err(NinepError::new(
            "EINVAL",
            format!("mount path {path:?}: an absolute guest path"),
        ));
    }
    if path.contains('\0') || path.contains(',') {
        return Err(NinepError::new(
            "EINVAL",
            format!("mount path {path:?}: no NUL or comma"),
        ));
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(NinepError::new(
                "EINVAL",
                format!("mount path {path:?}: no \"..\" parts"),
            ));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(NinepError::new(
            "EINVAL",
            "mount path \"/\": not over the root",
        ));
    }
    Ok(format!("/{}", parts.join("/")))
}

/// A host file system to mount in the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    /// The guest mount point (normalized).
    pub guest_path: String,
    /// Mount read-only and answer every write with EROFS.
    pub read_only: bool,
    /// How long a 9p handler may take before the guest gets ETIMEDOUT, in
    /// ms; 0 for never.
    pub request_timeout_ms: u32,
}

impl MountSpec {
    /// A read-write mount at `path` with a 30 s request timeout.
    pub fn new(path: &str) -> Result<Self, NinepError> {
        Ok(Self {
            guest_path: normalize_guest_path(path)?,
            read_only: false,
            request_timeout_ms: 30_000,
        })
    }

    /// Make it read-only.
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    /// Set the per-request timeout.
    pub fn with_request_timeout_ms(mut self, timeout_ms: u32) -> Self {
        self.request_timeout_ms = timeout_ms;
        self
    }

    /// The guest argv that mounts this file system through kwtty:
    /// `kwbox 9p EXPORT PATH [ro]`.
    pub fn mount_argv(&self, export_name: &str) -> Vec<String> {
        let mut argv = vec![
            KWBOX.to_string(),
            "9p".to_string(),
            export_name.to_string(),
            self.guest_path.clone(),
        ];
        if self.read_only {
            argv.push("ro".to_string());
        }
        argv
    }

    /// The guest argv that unmounts it.
    pub fn umount_argv(&self) -> Vec<String> {
        vec!["umount".to_string(), self.guest_path.clone()]
    }
}

/// One `--put HOSTFILE:GUESTPATH[:MODE]` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutSpec {
    /// The host file to copy (a file, not a directory).
    pub host_path: String,
    /// The destination path in the guest.
    pub guest_path: String,
    /// The file mode, parsed from the octal field.
    pub mode: u16,
}

impl PutSpec {
    /// Parse `HOSTFILE:GUESTPATH[:MODE]` (mode is octal, 3 or 4 digits,
    /// default `0644`), like the Node CLI's `--put`.
    pub fn parse(spec: &str) -> Result<Self, NinepError> {
        let mut fields = spec.split(':');
        let host = fields.next().unwrap_or_default();
        let guest = fields.next().ok_or_else(|| {
            NinepError::new(
                "EINVAL",
                format!("--put {spec:?}: expected HOSTFILE:GUESTPATH[:MODE]"),
            )
        })?;
        let mode = fields.next();
        if fields.next().is_some() {
            return Err(NinepError::new(
                "EINVAL",
                format!("--put {spec:?}: too many ':' fields"),
            ));
        }
        if host.is_empty() || guest.is_empty() {
            return Err(NinepError::new(
                "EINVAL",
                format!("--put {spec:?}: empty host or guest path"),
            ));
        }
        if !guest.starts_with('/') || guest.contains('\0') {
            return Err(NinepError::new(
                "EINVAL",
                format!("--put {spec:?}: the guest path must be absolute"),
            ));
        }
        let mode = match mode {
            None => 0o644,
            Some(m) => {
                if !(3..=4).contains(&m.len()) || !m.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                    return Err(NinepError::new(
                        "EINVAL",
                        format!("--put: the mode in {spec:?} must be octal, like 755 or 0644"),
                    ));
                }
                u16::from_str_radix(m, 8).map_err(|_| {
                    NinepError::new("EINVAL", format!("--put: bad mode in {spec:?}"))
                })?
            }
        };
        Ok(Self {
            host_path: host.to_string(),
            guest_path: guest.to_string(),
            mode,
        })
    }

    /// The host directory mounted read-only for this copy.
    pub fn host_dir(&self) -> &str {
        Path::new(&self.host_path)
            .parent()
            .and_then(|p| p.to_str())
            .filter(|p| !p.is_empty())
            .unwrap_or(".")
    }

    /// The file name copied into the mount.
    pub fn file_name(&self) -> Result<&str, NinepError> {
        Path::new(&self.host_path)
            .file_name()
            .and_then(|p| p.to_str())
            .ok_or_else(|| {
                NinepError::new(
                    "EINVAL",
                    format!("--put: {:?} has no file name", self.host_path),
                )
            })
    }

    /// `/run/armory-put/<index>`: the read-only mount point for put `index`.
    pub fn mount_path(index: usize) -> String {
        format!("{PUT_MOUNT_PREFIX}/{index}")
    }

    /// The read-only mount that makes this host file visible to the guest.
    pub fn mount_spec(&self, index: usize) -> Result<MountSpec, NinepError> {
        Ok(MountSpec {
            guest_path: Self::mount_path(index),
            read_only: true,
            request_timeout_ms: 30_000,
        })
    }

    /// The copy plan: the guest argv arrays the host runs (mkdir, cp,
    /// chmod), in order. This is what `record --put` executes today.
    pub fn copy_argv(&self, index: usize) -> Result<Vec<Vec<String>>, NinepError> {
        let name = self.file_name()?;
        let source = format!("{}/{}", Self::mount_path(index), name);
        let parent = Path::new(&self.guest_path)
            .parent()
            .and_then(|p| p.to_str())
            .filter(|p| !p.is_empty())
            .unwrap_or("/");
        let mode = format!("{:o}", self.mode);
        Ok(vec![
            vec!["mkdir".to_string(), "-p".to_string(), parent.to_string()],
            vec!["cp".to_string(), source, self.guest_path.clone()],
            vec!["chmod".to_string(), mode, self.guest_path.clone()],
        ])
    }
}

/// The host's 9p mount/put configuration.
///
/// This is *not* the wire server; see the module docs. It validates the
/// configuration before boot and produces the guest commands the host runs
/// through [`crate::tty::KwttyHost::exec`] once kwtty answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NinepConfig {
    /// The vsock port the future 9p server listens on (`P9_PORT`).
    pub port: u32,
    /// The configured mounts.
    pub mounts: Vec<MountSpec>,
    /// The `--put` list.
    pub puts: Vec<PutSpec>,
    /// Export names for the 9p sessions; the host generates one per mount.
    pub export_names: Vec<String>,
}

impl Default for NinepConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl NinepConfig {
    /// An empty configuration on the standard port.
    pub fn new() -> Self {
        Self {
            port: P9_PORT,
            mounts: Vec::new(),
            puts: Vec::new(),
            export_names: Vec::new(),
        }
    }

    /// Add a mount (and its export name).
    pub fn add_mount(&mut self, spec: MountSpec, export_name: impl Into<String>) {
        self.export_names.push(export_name.into());
        self.mounts.push(spec);
    }

    /// Add a `--put` request.
    pub fn add_put(&mut self, spec: PutSpec) {
        self.puts.push(spec);
    }

    /// The mount argv for mount `index`.
    pub fn mount_argv(&self, index: usize) -> Result<Vec<String>, NinepError> {
        let mount = self
            .mounts
            .get(index)
            .ok_or_else(|| NinepError::new("EINVAL", format!("no mount at index {index}")))?;
        let export = self
            .export_names
            .get(index)
            .ok_or_else(|| NinepError::new("EINVAL", format!("no export name at index {index}")))?;
        Ok(mount.mount_argv(export))
    }

    /// The copy plan for put `index`.
    pub fn put_argv(&self, index: usize) -> Result<Vec<Vec<String>>, NinepError> {
        let put = self
            .puts
            .get(index)
            .ok_or_else(|| NinepError::new("EINVAL", format!("no put at index {index}")))?;
        put.copy_argv(index)
    }

    /// The read-only mounts the puts need (one per put, by index).
    pub fn put_mounts(&self) -> Result<Vec<MountSpec>, NinepError> {
        self.puts
            .iter()
            .enumerate()
            .map(|(index, put)| put.mount_spec(index))
            .collect()
    }
}
