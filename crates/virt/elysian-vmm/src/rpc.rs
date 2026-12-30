//! Authenticated Unix-socket control RPC protocol and bounded server.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use crate::backend::is_safe_rpc_socket_path;
use crate::lifecycle::AtomicVmmState;
use crate::machine::ElysianVmm;

/// Length of the binary RPC bearer token in bytes.
pub const RPC_TOKEN_BYTES: usize = 32;
/// Length of the lowercase/uppercase hex-encoded bearer token.
pub const RPC_TOKEN_HEX_LEN: usize = RPC_TOKEN_BYTES * 2;
/// Maximum byte length of a single RPC request line (prevents OOM DoS).
pub const MAX_RPC_LINE_BYTES: usize = 1024;
/// Maximum RPC requests handled per single Unix-socket connection.
pub const MAX_REQUESTS_PER_CONN: usize = 16;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0o100_000 | 0o4000;
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0o400_000 | 0o4000;
#[cfg(not(target_os = "linux"))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0;

/// Opens a regular non-symlink file with `O_NOFOLLOW | O_NONBLOCK`, verifies
/// `(dev, ino)` and regular file type after open, and reads at most `max_bytes`.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    allowed_modes: Option<&[u32]>,
) -> Result<String, RpcError> {
    let meta = fs::symlink_metadata(path).map_err(|_| RpcError::TokenFileInvalid)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RpcError::TokenFileInvalid);
    }
    let mode = meta.permissions().mode() & 0o777;
    if let Some(modes) = allowed_modes
        && !modes.contains(&mode)
    {
        return Err(RpcError::InsecureTokenPermissions);
    }
    if meta.len() > max_bytes {
        return Err(RpcError::InvalidToken);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_NOFOLLOW_NONBLOCK)
        .open(path)
        .map_err(|_| RpcError::TokenFileInvalid)?;
    let fmeta = file.metadata().map_err(|_| RpcError::TokenFileInvalid)?;
    if !fmeta.file_type().is_file()
        || fmeta.dev() != meta.dev()
        || fmeta.ino() != meta.ino()
        || (fmeta.permissions().mode() & 0o777) != mode
    {
        return Err(RpcError::TokenFileInvalid);
    }
    if fmeta.len() > max_bytes {
        return Err(RpcError::InvalidToken);
    }
    let mut buf = String::new();
    let read_len = file
        .take(max_bytes.saturating_add(1))
        .read_to_string(&mut buf)
        .map_err(|_| RpcError::TokenFileInvalid)?;
    if (read_len as u64) > max_bytes {
        return Err(RpcError::InvalidToken);
    }
    Ok(buf)
}

/// Loads a seed `authorized_keys` file safely with `O_NOFOLLOW | O_NONBLOCK`,
/// post-open `(dev, ino)` verification, and `MAX_AUTHORIZED_KEYS_BYTES` size cap.
pub fn load_seed_authorized_keys(path: &Path) -> Result<String, RpcError> {
    read_regular_file_bounded(
        path,
        elysian_vmm_seedfat::MAX_AUTHORIZED_KEYS_BYTES as u64,
        None,
    )
}

/// Constant-time comparison of two fixed-length 32-byte tokens.
#[must_use]
pub fn constant_time_eq(a: &[u8; RPC_TOKEN_BYTES], b: &[u8; RPC_TOKEN_BYTES]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < RPC_TOKEN_BYTES {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a 64-character hex bearer token into a 32-byte array.
pub fn decode_hex_token(raw: &str) -> Result<[u8; RPC_TOKEN_BYTES], RpcError> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != RPC_TOKEN_HEX_LEN {
        return Err(RpcError::InvalidToken);
    }
    let mut out = [0u8; RPC_TOKEN_BYTES];
    let mut i = 0;
    while i < RPC_TOKEN_BYTES {
        let hi = hex_nibble(bytes[i * 2]).ok_or(RpcError::InvalidToken)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(RpcError::InvalidToken)?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(out)
}

/// Authentication policy holding the expected 32-byte bearer token.
#[derive(Clone)]
pub struct RpcAuthPolicy {
    expected: [u8; RPC_TOKEN_BYTES],
}

impl core::fmt::Debug for RpcAuthPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RpcAuthPolicy")
            .field("expected", &"<redacted>")
            .finish()
    }
}

impl RpcAuthPolicy {
    /// Constructs a policy from a raw 32-byte bearer token.
    #[must_use]
    pub const fn new(expected: [u8; RPC_TOKEN_BYTES]) -> Self {
        Self { expected }
    }

    /// Reads a hex bearer token from a regular, non-symlink file with strict
    /// `0600` or `0400` permissions (no group/world access), using
    /// `O_NOFOLLOW | O_NONBLOCK` and post-open `(dev, ino)` verification.
    pub fn load_from_file(path: &Path) -> Result<Self, RpcError> {
        let buf = read_regular_file_bounded(
            path,
            (RPC_TOKEN_HEX_LEN as u64) + 16,
            Some(&[0o600, 0o400]),
        )?;
        let expected = decode_hex_token(&buf)?;
        Ok(Self { expected })
    }

    /// Verifies a presented token in constant time and updates failure/lockout state.
    pub fn verify(
        &self,
        presented: &[u8; RPC_TOKEN_BYTES],
        state: &AtomicVmmState,
    ) -> Result<(), RpcError> {
        if state.snapshot().is_auth_locked() {
            return Err(RpcError::AuthLocked);
        }
        if constant_time_eq(&self.expected, presented) {
            state
                .reset_auth_failures()
                .map_err(|_| RpcError::AuthLocked)?;
            Ok(())
        } else {
            let next = state.record_auth_failure();
            if next.is_auth_locked() {
                Err(RpcError::AuthLocked)
            } else {
                Err(RpcError::Unauthorized)
            }
        }
    }
}

/// Supported authenticated control RPC operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcCommand {
    /// Liveness check returning current epoch and phase.
    Ping,
    /// Reports lifecycle state, NVMe detach/poison bits, aborted DMA writes, and net flows.
    Status,
    /// Injects `0xFFFF_FFFF` BAR0 MMIO poison reads on the virtual NVMe controller.
    NvmePoison,
    /// Clears BAR0 MMIO poison when the controller is still attached.
    NvmeClearPoison,
    /// Performs an immediate surprise-pull abort guaranteeing zero post-detach DMA writes.
    NvmeSurprisePull,
    /// Performs an idempotent NVMe hot-unplug detach.
    NvmeHotUnplug,
    /// Triggers a simulated hard power-cut rollback on the `faultblk` backend.
    FaultPowerCut,
    /// Transitions the VMM cleanly to `Stopped` (preserving absorbing `Detached`).
    Shutdown,
}

impl RpcCommand {
    /// Parses a single uppercase command token (rejects unknown tokens).
    pub fn parse(raw: &str) -> Result<Self, RpcError> {
        match raw {
            "PING" => Ok(Self::Ping),
            "STATUS" => Ok(Self::Status),
            "NVME_POISON" => Ok(Self::NvmePoison),
            "NVME_CLEAR_POISON" => Ok(Self::NvmeClearPoison),
            "NVME_SURPRISE_PULL" => Ok(Self::NvmeSurprisePull),
            "NVME_HOT_UNPLUG" => Ok(Self::NvmeHotUnplug),
            "FAULT_POWER_CUT" => Ok(Self::FaultPowerCut),
            "SHUTDOWN" => Ok(Self::Shutdown),
            _ => Err(RpcError::UnknownCommand),
        }
    }
}

/// Parsed authenticated RPC request (`<64-hex-token> <COMMAND>\n`).
#[derive(Clone, PartialEq, Eq)]
pub struct RpcRequest {
    /// Presented 32-byte bearer token (redacted from `Debug`).
    pub token: [u8; RPC_TOKEN_BYTES],
    /// Requested control command.
    pub command: RpcCommand,
}

impl core::fmt::Debug for RpcRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RpcRequest")
            .field("token", &"<redacted>")
            .field("command", &self.command)
            .finish()
    }
}

impl RpcRequest {
    /// Parses one raw ASCII line (strictly bounded by [`MAX_RPC_LINE_BYTES`]).
    pub fn parse_line(raw: &str) -> Result<Self, RpcError> {
        if raw.len() > MAX_RPC_LINE_BYTES {
            return Err(RpcError::LineTooLong);
        }
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            return Err(RpcError::MalformedRequest);
        }
        if line.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(RpcError::MalformedRequest);
        }
        let mut parts = line.split_ascii_whitespace();
        let tok_hex = parts.next().ok_or(RpcError::MalformedRequest)?;
        let cmd_str = parts.next().ok_or(RpcError::MalformedRequest)?;
        if parts.next().is_some() {
            return Err(RpcError::MalformedRequest);
        }
        let token = decode_hex_token(tok_hex)?;
        let command = RpcCommand::parse(cmd_str)?;
        Ok(Self { token, command })
    }
}

/// Structured RPC response encoded as a single ASCII line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcResponse {
    /// Whether the command succeeded.
    pub ok: bool,
    /// Single-line status payload (never contains bearer tokens).
    pub message: String,
}

impl RpcResponse {
    /// Constructs a success response.
    #[must_use]
    pub fn ok(message: impl Into<String>) -> Self {
        Self {
            ok: true,
            message: message.into(),
        }
    }

    /// Constructs an error response.
    #[must_use]
    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
        }
    }

    /// Encodes the response as `<OK|ERR> <message>\n`.
    #[must_use]
    pub fn encode_line(&self) -> String {
        if self.ok {
            format!("OK {}\n", self.message)
        } else {
            format!("ERR {}\n", self.message)
        }
    }
}

/// Errors produced by the RPC parser, authenticator, or Unix-socket server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcError {
    /// Line exceeded [`MAX_RPC_LINE_BYTES`].
    LineTooLong,
    /// Empty line, control bytes, or unexpected arity.
    MalformedRequest,
    /// Command token was not recognized.
    UnknownCommand,
    /// Token was missing, wrong length, or non-hex.
    InvalidToken,
    /// Token file was missing, a symlink, or not a regular file.
    TokenFileInvalid,
    /// Token file permissions allowed group or world access.
    InsecureTokenPermissions,
    /// Presented token did not match the expected policy token.
    Unauthorized,
    /// Too many failed authentication attempts triggered lockout.
    AuthLocked,
    /// Socket path failed safety checks or was a symlink.
    InvalidSocketPath,
    /// Underlying Unix-socket I/O failure.
    Io,
}

impl RpcError {
    /// Short stable error code suitable for wire responses.
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::LineTooLong => "LINE_TOO_LONG",
            Self::MalformedRequest => "MALFORMED_REQUEST",
            Self::UnknownCommand => "UNKNOWN_COMMAND",
            Self::InvalidToken => "INVALID_TOKEN",
            Self::TokenFileInvalid => "TOKEN_FILE_INVALID",
            Self::InsecureTokenPermissions => "INSECURE_TOKEN_PERMISSIONS",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::AuthLocked => "AUTH_LOCKED",
            Self::InvalidSocketPath => "INVALID_SOCKET_PATH",
            Self::Io => "IO_ERROR",
        }
    }
}

/// Bounded `0600` Unix-socket control server for [`ElysianVmm`].
pub struct RpcServer {
    listener: UnixListener,
    socket_path: std::path::PathBuf,
    auth: RpcAuthPolicy,
}

impl RpcServer {
    /// Binds a Unix stream socket at `path` with strict `0600` permissions.
    ///
    /// Refuses symlinks and non-socket existing files, and enforces the parent
    /// directory has no world access bits (`mode & 0o007 == 0`) so no local
    /// unprivileged user can connect before `chmod 0600` completes.
    /// If `skip_prefix_check` is `false`, requires `/run/elysian-subhost/` or
    /// `/agents/elysian/vms/`.
    pub fn bind(
        path: &Path,
        auth: RpcAuthPolicy,
        skip_prefix_check: bool,
    ) -> Result<Self, RpcError> {
        let path_str = path.to_str().ok_or(RpcError::InvalidSocketPath)?;
        if path_str.len() > crate::backend::MAX_RPC_SOCKET_BYTES {
            return Err(RpcError::InvalidSocketPath);
        }
        if !skip_prefix_check && !is_safe_rpc_socket_path(path_str) {
            return Err(RpcError::InvalidSocketPath);
        }
        if let Some(parent) = path.parent() {
            let pmeta = fs::symlink_metadata(parent).map_err(|_| RpcError::InvalidSocketPath)?;
            if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
                return Err(RpcError::InvalidSocketPath);
            }
            if (pmeta.permissions().mode() & 0o007) != 0 {
                return Err(RpcError::InvalidSocketPath);
            }
        }
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(RpcError::InvalidSocketPath);
            }
            fs::remove_file(path).map_err(|_| RpcError::Io)?;
        }
        let listener = UnixListener::bind(path).map_err(|_| RpcError::Io)?;
        if fs::set_permissions(path, fs::Permissions::from_mode(0o600)).is_err() {
            let _ = fs::remove_file(path);
            return Err(RpcError::Io);
        }
        Ok(Self {
            listener,
            socket_path: path.to_path_buf(),
            auth,
        })
    }

    /// Accepts and handles one client connection against `vmm`.
    pub fn serve_one(&self, vmm: &mut ElysianVmm) -> Result<usize, RpcError> {
        let (stream, _) = self.listener.accept().map_err(|_| RpcError::Io)?;
        self.handle_stream(stream, vmm)
    }

    fn handle_stream(&self, stream: UnixStream, vmm: &mut ElysianVmm) -> Result<usize, RpcError> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut writer = stream.try_clone().map_err(|_| RpcError::Io)?;
        let reader =
            BufReader::new(stream.take(((MAX_RPC_LINE_BYTES + 2) * MAX_REQUESTS_PER_CONN) as u64));
        let mut handled = 0usize;
        for line_res in reader.lines().take(MAX_REQUESTS_PER_CONN) {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => break,
            };
            let resp = match RpcRequest::parse_line(&line) {
                Ok(req) => match self.auth.verify(&req.token, vmm.state()) {
                    Ok(()) => vmm.dispatch_rpc_command(req.command),
                    Err(err) => RpcResponse::err(err.as_code()),
                },
                Err(err) => RpcResponse::err(err.as_code()),
            };
            let encoded = resp.encode_line();
            if writer.write_all(encoded.as_bytes()).is_err() || writer.flush().is_err() {
                break;
            }
            handled += 1;
            if vmm.shutdown_requested()
                || vmm.state().snapshot().phase == crate::lifecycle::VmmPhase::Stopped
            {
                break;
            }
        }
        Ok(handled)
    }

    /// Path of the bound Unix control socket.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for RpcServer {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path)
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}
