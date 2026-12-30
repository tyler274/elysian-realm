//! Nix multi-user daemon wire protocol (`1.35` and `1.37`) codec and handler.

use std::collections::BTreeSet;

use crate::db::{StoreDb, ValidPathInfo};
use crate::gc::{GcAction, collect_garbage};
use crate::{StoreError, StoreResult};

/// Client -> server handshake magic (`"nixc"` in LE).
pub const WORKER_MAGIC_1: u64 = 0x6e69_7863;
/// Server -> client handshake magic (`"dxio"` in LE).
pub const WORKER_MAGIC_2: u64 = 0x6478_696f;

/// Nix worker protocol version `1.35` (`(1 << 8) | 35`).
pub const PROTOCOL_VERSION_1_35: u64 = 0x0123;
/// Nix worker protocol version `1.37` (`(1 << 8) | 37`).
pub const PROTOCOL_VERSION_1_37: u64 = 0x0125;

/// `STDERR_NEXT` framed log message marker.
pub const STDERR_NEXT: u64 = 0x6f6c_6d67;
/// `STDERR_LAST` completion marker.
pub const STDERR_LAST: u64 = 0x616c_7473;
/// `STDERR_ERROR` failure marker.
pub const STDERR_ERROR: u64 = 0x6378_7470;

/// Opcode: `wopIsValidPath`.
pub const WOP_IS_VALID_PATH: u64 = 1;
/// Opcode: `wopCollectGarbage`.
pub const WOP_COLLECT_GARBAGE: u64 = 20;
/// Opcode: `wopQueryPathInfo`.
pub const WOP_QUERY_PATH_INFO: u64 = 26;
/// Opcode: `wopBuildDerivation`.
pub const WOP_BUILD_DERIVATION: u64 = 36;
/// Opcode: `wopAddToStoreNar`.
pub const WOP_ADD_TO_STORE_NAR: u64 = 39;

/// Maximum permitted single wire frame byte length (16 MiB).
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Structured error returned by the Nix daemon wire codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonError {
    /// Unexpected end of wire input.
    Truncated,
    /// Invalid handshake magic word.
    BadMagic(u64),
    /// Unsupported protocol version.
    UnsupportedVersion(u64),
    /// Frame exceeded [`MAX_FRAME_LEN`].
    FrameTooLarge(usize),
    /// Malformed UTF-8 string on wire.
    InvalidUtf8,
    /// Unknown or unsupported worker opcode.
    UnknownOpcode(u64),
    /// Store-level error wrapped for wire transport.
    Store(String),
}

impl From<DaemonError> for StoreError {
    fn from(err: DaemonError) -> Self {
        Self::Protocol(format!("{err:?}"))
    }
}

/// Negotiates the effective worker protocol version between client and server.
///
/// Only `1.35` (`0x0123`) and `1.37` (`0x0125`) are supported.
#[inline]
#[must_use]
pub const fn negotiate_protocol_version(client_version: u64) -> Option<u64> {
    if client_version >= PROTOCOL_VERSION_1_37 {
        Some(PROTOCOL_VERSION_1_37)
    } else if client_version >= PROTOCOL_VERSION_1_35 {
        Some(PROTOCOL_VERSION_1_35)
    } else {
        None
    }
}

/// Little-endian 64-bit padded wire writer matching Nix's worker protocol.
#[derive(Debug, Default, Clone)]
pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    /// Creates an empty wire writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes the writer and returns the encoded byte buffer.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Encodes a raw `u64` in little-endian byte order.
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Encodes a boolean as `0` or `1` (`u64` LE).
    pub fn write_bool(&mut self, v: bool) {
        self.write_u64(u64::from(v));
    }

    /// Encodes a byte slice with LE `u64` length prefix and zero-padding to 8 bytes.
    pub fn write_bytes(&mut self, data: &[u8]) {
        self.write_u64(data.len() as u64);
        self.buf.extend_from_slice(data);
        let pad = (8 - (data.len() % 8)) % 8;
        self.buf.resize(self.buf.len() + pad, 0);
    }

    /// Encodes a UTF-8 string using [`Self::write_bytes`].
    pub fn write_str(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    /// Encodes an optional string (`""` represents `None` in Nix worker wire format).
    pub fn write_opt_str(&mut self, s: Option<&str>) {
        self.write_str(s.unwrap_or(""));
    }

    /// Encodes a sorted set of strings.
    pub fn write_string_set(&mut self, set: &BTreeSet<String>) {
        self.write_u64(set.len() as u64);
        for item in set {
            self.write_str(item);
        }
    }

    /// Encodes a `STDERR_NEXT` log frame.
    pub fn write_stderr_next(&mut self, msg: &str) {
        self.write_u64(STDERR_NEXT);
        self.write_str(msg);
    }

    /// Encodes a `STDERR_LAST` completion frame.
    pub fn write_stderr_last(&mut self) {
        self.write_u64(STDERR_LAST);
    }

    /// Encodes a `STDERR_ERROR` frame (simplified 1.35/1.37 text payload).
    pub fn write_stderr_error(&mut self, msg: &str) {
        self.write_u64(STDERR_ERROR);
        self.write_str("Error");
        self.write_u64(0); // level
        self.write_str("Error"); // name
        self.write_str(msg);
        self.write_u64(0); // havePos
        self.write_u64(0); // trace count
    }

    /// Encodes the server handshake response for a valid client magic/version.
    pub fn write_server_handshake(
        &mut self,
        client_magic: u64,
        client_version: u64,
    ) -> Result<u64, DaemonError> {
        if client_magic != WORKER_MAGIC_1 {
            return Err(DaemonError::BadMagic(client_magic));
        }
        let version = negotiate_protocol_version(client_version)
            .ok_or(DaemonError::UnsupportedVersion(client_version))?;
        self.write_u64(WORKER_MAGIC_2);
        self.write_u64(version);
        Ok(version)
    }
}

/// Little-endian 64-bit padded wire reader matching Nix's worker protocol.
pub struct WireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    /// Creates a new reader over `bytes`.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Returns remaining unread bytes.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], DaemonError> {
        let end = self.pos.checked_add(n).ok_or(DaemonError::Truncated)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(DaemonError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    /// Reads an LE `u64`.
    pub fn read_u64(&mut self) -> Result<u64, DaemonError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads a boolean (`0` = false, non-zero = true).
    pub fn read_bool(&mut self) -> Result<bool, DaemonError> {
        Ok(self.read_u64()? != 0)
    }

    /// Reads a padded byte frame bounded by [`MAX_FRAME_LEN`].
    pub fn read_bytes(&mut self) -> Result<Vec<u8>, DaemonError> {
        let len_u64 = self.read_u64()?;
        let len = usize::try_from(len_u64).map_err(|_| DaemonError::FrameTooLarge(usize::MAX))?;
        if len > MAX_FRAME_LEN {
            return Err(DaemonError::FrameTooLarge(len));
        }
        let data = self.take(len)?.to_vec();
        let pad = (8 - (len % 8)) % 8;
        let _ = self.take(pad)?;
        Ok(data)
    }

    /// Reads a padded UTF-8 string frame.
    pub fn read_str(&mut self) -> Result<String, DaemonError> {
        let data = self.read_bytes()?;
        String::from_utf8(data).map_err(|_| DaemonError::InvalidUtf8)
    }

    /// Reads an optional string (`""` -> `None`).
    pub fn read_opt_str(&mut self) -> Result<Option<String>, DaemonError> {
        let s = self.read_str()?;
        if s.is_empty() { Ok(None) } else { Ok(Some(s)) }
    }

    /// Reads a set of UTF-8 strings.
    pub fn read_string_set(&mut self) -> Result<BTreeSet<String>, DaemonError> {
        let count = self.read_u64()?;
        let mut set = BTreeSet::new();
        for _ in 0..count {
            set.insert(self.read_str()?);
        }
        Ok(set)
    }
}

/// Decoded Nix worker request for the 5 supported opcodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonRequest {
    /// `wopIsValidPath` (`1`).
    IsValidPath {
        /// Store path to query.
        path: String,
    },
    /// `wopQueryPathInfo` (`26`).
    QueryPathInfo {
        /// Store path to query.
        path: String,
    },
    /// `wopAddToStoreNar` (`39`).
    AddToStoreNar {
        /// Metadata record for the path being registered.
        info: ValidPathInfo,
    },
    /// `wopBuildDerivation` (`36`).
    BuildDerivation {
        /// Derivation store path to build.
        drv_path: String,
    },
    /// `wopCollectGarbage` (`20`).
    CollectGarbage {
        /// Requested GC action.
        action: GcAction,
    },
}

/// Encoded Nix worker response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonResponse {
    /// Result of `wopIsValidPath`.
    IsValid(bool),
    /// Result of `wopQueryPathInfo`.
    PathInfo(Option<ValidPathInfo>),
    /// Ack for `wopAddToStoreNar`.
    Added,
    /// Status message for `wopBuildDerivation` (builder execution handled in Wave 41D).
    BuildStatus {
        /// Whether build succeeded.
        success: bool,
        /// Human-readable status message.
        message: String,
    },
    /// Result of `wopCollectGarbage`.
    GarbageCollected {
        /// Number of paths swept (or marked dead).
        paths_deleted: u64,
        /// Total NAR bytes freed.
        bytes_freed: u64,
    },
}

impl DaemonRequest {
    /// Decodes a request frame from `reader`.
    pub fn decode(reader: &mut WireReader<'_>) -> Result<Self, DaemonError> {
        let op = reader.read_u64()?;
        match op {
            WOP_IS_VALID_PATH => Ok(Self::IsValidPath {
                path: reader.read_str()?,
            }),
            WOP_QUERY_PATH_INFO => Ok(Self::QueryPathInfo {
                path: reader.read_str()?,
            }),
            WOP_ADD_TO_STORE_NAR => {
                let path = reader.read_str()?;
                let deriver = reader.read_opt_str()?;
                let hash_hex = reader.read_str()?;
                let nar_hash = elynix_compat::decode_hex(&hash_hex)
                    .ok()
                    .and_then(|v| <[u8; 32]>::try_from(v).ok())
                    .ok_or_else(|| DaemonError::Store("invalid 32-byte narHash hex".to_string()))?;
                let references = reader.read_string_set()?;
                let registration_time = reader.read_u64()?;
                let nar_size = reader.read_u64()?;
                let ultimate = reader.read_bool()?;
                let sigs_set = reader.read_string_set()?;
                let ca = reader.read_opt_str()?;
                Ok(Self::AddToStoreNar {
                    info: ValidPathInfo {
                        path,
                        deriver,
                        nar_hash,
                        nar_size,
                        registration_time,
                        references,
                        ultimate,
                        sigs: sigs_set.into_iter().collect(),
                        ca,
                    },
                })
            }
            WOP_BUILD_DERIVATION => Ok(Self::BuildDerivation {
                drv_path: reader.read_str()?,
            }),
            WOP_COLLECT_GARBAGE => {
                let action_code = reader.read_u64()?;
                let action = match action_code {
                    0 => GcAction::ReturnLive,
                    1 => GcAction::ReturnDead,
                    2 => GcAction::DeleteDead,
                    other => {
                        return Err(DaemonError::Store(format!("unknown GC action {other}")));
                    }
                };
                Ok(Self::CollectGarbage { action })
            }
            other => Err(DaemonError::UnknownOpcode(other)),
        }
    }

    /// Encodes this request into wire format.
    pub fn encode(&self, w: &mut WireWriter) {
        match self {
            Self::IsValidPath { path } => {
                w.write_u64(WOP_IS_VALID_PATH);
                w.write_str(path);
            }
            Self::QueryPathInfo { path } => {
                w.write_u64(WOP_QUERY_PATH_INFO);
                w.write_str(path);
            }
            Self::AddToStoreNar { info } => {
                w.write_u64(WOP_ADD_TO_STORE_NAR);
                w.write_str(&info.path);
                w.write_opt_str(info.deriver.as_deref());
                w.write_str(&elynix_compat::encode_hex(&info.nar_hash));
                w.write_string_set(&info.references);
                w.write_u64(info.registration_time);
                w.write_u64(info.nar_size);
                w.write_bool(info.ultimate);
                let sigs: BTreeSet<String> = info.sigs.iter().cloned().collect();
                w.write_string_set(&sigs);
                w.write_opt_str(info.ca.as_deref());
            }
            Self::BuildDerivation { drv_path } => {
                w.write_u64(WOP_BUILD_DERIVATION);
                w.write_str(drv_path);
            }
            Self::CollectGarbage { action } => {
                w.write_u64(WOP_COLLECT_GARBAGE);
                let code = match action {
                    GcAction::ReturnLive => 0,
                    GcAction::ReturnDead => 1,
                    GcAction::DeleteDead => 2,
                };
                w.write_u64(code);
            }
        }
    }
}

/// In-memory Nix multi-user daemon dispatcher wrapping a [`StoreDb`] and GC roots.
#[derive(Debug, Default)]
pub struct StoreDaemon {
    /// Backing valid-path database.
    pub db: StoreDb,
    /// Active GC root store paths.
    pub gc_roots: BTreeSet<String>,
}

impl StoreDaemon {
    /// Creates a new daemon over `db`.
    #[must_use]
    pub fn new(db: StoreDb) -> Self {
        Self {
            db,
            gc_roots: BTreeSet::new(),
        }
    }

    /// Adds a GC root store path.
    pub fn add_gc_root(&mut self, path: impl Into<String>) {
        self.gc_roots.insert(path.into());
    }

    /// Handles a decoded [`DaemonRequest`] and frames the reply with `STDERR_NEXT`/`STDERR_LAST`.
    pub fn handle_request(
        &mut self,
        req: DaemonRequest,
        w: &mut WireWriter,
    ) -> StoreResult<DaemonResponse> {
        match req {
            DaemonRequest::IsValidPath { path } => {
                let valid = self.db.is_valid_path(&path);
                w.write_stderr_last();
                w.write_bool(valid);
                Ok(DaemonResponse::IsValid(valid))
            }
            DaemonRequest::QueryPathInfo { path } => {
                let info = self.db.query_path_info(&path).cloned();
                w.write_stderr_last();
                match &info {
                    Some(pi) => {
                        w.write_bool(true);
                        w.write_opt_str(pi.deriver.as_deref());
                        w.write_str(&elynix_compat::encode_hex(&pi.nar_hash));
                        w.write_string_set(&pi.references);
                        w.write_u64(pi.registration_time);
                        w.write_u64(pi.nar_size);
                        w.write_bool(pi.ultimate);
                        let sigs: BTreeSet<String> = pi.sigs.iter().cloned().collect();
                        w.write_string_set(&sigs);
                        w.write_opt_str(pi.ca.as_deref());
                    }
                    None => w.write_bool(false),
                }
                Ok(DaemonResponse::PathInfo(info))
            }
            DaemonRequest::AddToStoreNar { info } => {
                w.write_stderr_next(&format!("registering {}", info.path));
                self.db.register_valid_path(info)?;
                w.write_stderr_last();
                Ok(DaemonResponse::Added)
            }
            DaemonRequest::BuildDerivation { drv_path } => {
                let _ = self.db.validate_path(&drv_path)?;
                let msg = "sandbox builder execution deferred to Wave 41D".to_string();
                w.write_stderr_next(&msg);
                w.write_stderr_last();
                w.write_bool(false);
                w.write_str(&msg);
                Ok(DaemonResponse::BuildStatus {
                    success: false,
                    message: msg,
                })
            }
            DaemonRequest::CollectGarbage { action } => {
                w.write_stderr_next("running mark-and-sweep garbage collection");
                let report = collect_garbage(&mut self.db, &self.gc_roots, action)?;
                let paths_deleted = report.dead_paths.len() as u64;
                let bytes_freed = report.freed_bytes;
                w.write_stderr_last();
                w.write_u64(paths_deleted);
                w.write_u64(bytes_freed);
                Ok(DaemonResponse::GarbageCollected {
                    paths_deleted,
                    bytes_freed,
                })
            }
        }
    }
}
