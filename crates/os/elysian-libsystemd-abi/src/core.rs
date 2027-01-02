//! Pure-safe handle table and runtime state backing `elysian-libsystemd-abi`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, OnceLock};

#[cfg(unix)]
use std::io::{ErrorKind, PipeReader, PipeWriter};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::net::UnixDatagram;
#[cfg(unix)]
use std::time::Duration;

use elysian_systemd_client::{
    AtomicClientState, ClientError, JournalClient, JournalPriority, LoginSnapshot,
    MAX_JOURNAL_FIELD_BYTES, MAX_JOURNAL_FIELDS, NotifyClient, SdBus, SdEvent, is_valid_bus_name,
    is_valid_journal_key, parse_notify_state,
};

/// Maximum concurrent handles per kind (`journal`, `bus`, `event`, `source`) (`CWE-400`).
pub const MAX_ABI_HANDLES: usize = 256;
/// Maximum owned D-Bus well-known names per bus connection (`CWE-400`).
pub const MAX_BUS_OWNED_NAMES: usize = 64;
/// Maximum match expressions per journal handle (`CWE-400`).
pub const MAX_JOURNAL_MATCHES: usize = 64;
/// Default `sd_journal` data threshold matching systemd (`64 KiB`).
pub const DEFAULT_JOURNAL_DATA_THRESHOLD: usize = 65_536;
/// Environment variable naming the `sd_notify` Unix domain datagram socket.
pub const NOTIFY_SOCKET_ENV: &str = "NOTIFY_SOCKET";
/// Environment variable naming the optional native journald Unix datagram socket.
pub const ELYSIAN_JOURNAL_SOCKET_ENV: &str = "ELYSIAN_JOURNAL_SOCKET";
/// Maximum accepted Unix domain socket path length (`sun_path` minus NUL terminator).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
/// Maximum serialized native journald datagram payload size in bytes (`CWE-400`).
pub const MAX_JOURNAL_DATAGRAM_BYTES: usize = 65_536;

/// Negative POSIX `ENOENT` return value matching `libsystemd`.
pub const SD_ERR_NOENT: i32 = -2;
/// Negative POSIX `EIO` return value matching `libsystemd`.
pub const SD_ERR_IO: i32 = -5;
/// Negative POSIX `EBADF` return value matching `libsystemd`.
pub const SD_ERR_BADF: i32 = -9;
/// Negative POSIX `EAGAIN` return value matching `libsystemd`.
pub const SD_ERR_AGAIN: i32 = -11;
/// Negative POSIX `ENOMEM` / limit-exceeded return value matching `libsystemd`.
pub const SD_ERR_NOMEM: i32 = -12;
/// Negative POSIX `EFAULT` return value matching `libsystemd`.
pub const SD_ERR_FAULT: i32 = -14;
/// Negative POSIX `EBUSY` return value matching `libsystemd`.
pub const SD_ERR_BUSY: i32 = -16;
/// Negative POSIX `EINVAL` return value matching `libsystemd`.
pub const SD_ERR_INVAL: i32 = -22;
/// Negative POSIX `ENOSYS` return value matching `libsystemd`.
pub const SD_ERR_NOSYS: i32 = -38;
/// Negative POSIX `EOPNOTSUPP` return value matching `libsystemd`.
pub const SD_ERR_OPNOTSUPP: i32 = -95;
/// Negative POSIX `ENOBUFS` return value matching `libsystemd`.
pub const SD_ERR_NOBUFS: i32 = -105;

/// `sd_event_get_state` return values matching `libsystemd`.
pub const SD_EVENT_INITIAL: i32 = 0;
/// Event loop is armed waiting for poll/timer events.
pub const SD_EVENT_ARMED: i32 = 1;
/// Event loop has pending sources ready to dispatch.
pub const SD_EVENT_PENDING: i32 = 2;
/// Event loop is actively running a source callback.
pub const SD_EVENT_RUNNING: i32 = 3;
/// Event loop exit was requested via `sd_event_exit`.
pub const SD_EVENT_EXITING: i32 = 4;
/// Event loop has finished exiting.
pub const SD_EVENT_FINISHED: i32 = 5;
/// Event loop is executing prepare callbacks.
pub const SD_EVENT_PREPARING: i32 = 6;

/// `sd_event_source_set_enabled` modes.
pub const SD_EVENT_OFF: i32 = 0;
/// Event source enabled persistently.
pub const SD_EVENT_ON: i32 = 1;
/// Event source enabled for a single firing.
pub const SD_EVENT_ONESHOT: i32 = -1;

/// Maps a [`ClientError`] into a negative Linux errno value.
#[must_use]
pub const fn client_err_to_errno(err: ClientError) -> i32 {
    match err {
        ClientError::InvalidInput(_) => SD_ERR_INVAL,
        ClientError::LimitExceeded(_) => SD_ERR_NOMEM,
        ClientError::Closed(_) => SD_ERR_BADF,
    }
}

/// Normalizes a POSIX errno passed to `sd_bus_error_set_errno` into negative form
/// (`0` remains `0`, positive values negate, negative values stay negative).
#[must_use]
pub const fn normalize_bus_error_errno(error: i32) -> i32 {
    if error > 0 { -error } else { error }
}

/// Static NUL-terminated D-Bus error name for a Linux errno value.
#[must_use]
pub const fn bus_error_name_for_errno(errno: i32) -> &'static [u8] {
    let abs = if errno < 0 {
        errno.unsigned_abs()
    } else {
        errno as u32
    };
    match abs {
        2 => b"System.Error.ENOENT\0",
        5 => b"System.Error.EIO\0",
        9 => b"System.Error.EBADF\0",
        11 => b"System.Error.EAGAIN\0",
        12 => b"org.freedesktop.DBus.Error.NoMemory\0",
        13 => b"org.freedesktop.DBus.Error.AccessDenied\0",
        14 => b"System.Error.EFAULT\0",
        16 => b"System.Error.EBUSY\0",
        22 => b"org.freedesktop.DBus.Error.InvalidArgs\0",
        38 => b"System.Error.ENOSYS\0",
        95 => b"org.freedesktop.DBus.Error.NotSupported\0",
        105 => b"System.Error.ENOBUFS\0",
        _ => b"org.freedesktop.DBus.Error.Failed\0",
    }
}

/// Maps a static D-Bus error name back to a positive Linux errno code.
#[must_use]
pub fn bus_error_name_to_errno(name: &str) -> i32 {
    match name {
        "System.Error.ENOENT" => 2,
        "System.Error.EIO" => 5,
        "System.Error.EBADF" => 9,
        "System.Error.EAGAIN" => 11,
        "org.freedesktop.DBus.Error.NoMemory" => 12,
        "org.freedesktop.DBus.Error.AccessDenied" => 13,
        "System.Error.EFAULT" => 14,
        "System.Error.EBUSY" => 16,
        "org.freedesktop.DBus.Error.InvalidArgs" => 22,
        "System.Error.ENOSYS" => 38,
        "org.freedesktop.DBus.Error.NotSupported" => 95,
        "System.Error.ENOBUFS" => 105,
        _ => 5,
    }
}

/// Auxiliary state tracked per `sd_bus` handle without modifying `SdBus`.
pub struct BusExt {
    /// Immutable NUL-terminated unique bus name (e.g. `":1.1\0"`).
    pub unique_name: Box<[u8]>,
    /// Owned well-known bus names requested on this connection.
    pub owned_names: BTreeSet<String>,
    /// Lazily allocated pure-safe wake pipe backing `sd_bus_get_fd`.
    #[cfg(unix)]
    pub wake_pipe: Option<(PipeReader, PipeWriter)>,
}

/// Auxiliary state tracked per `sd_event` handle.
pub struct EventExt {
    /// Current `SD_EVENT_*` lifecycle state.
    pub state: i32,
    /// Lazily allocated pure-safe wake pipe backing `sd_event_get_fd`.
    #[cfg(unix)]
    pub wake_pipe: Option<(PipeReader, PipeWriter)>,
}

/// Refcounted `sd_event_source` entry.
pub struct EventSourceEntry {
    /// Active reference count.
    pub refs: u32,
    /// `SD_EVENT_OFF`, `SD_EVENT_ON`, or `SD_EVENT_ONESHOT`.
    pub enabled: i32,
    /// Dispatch priority (`0` = normal, lower = higher priority).
    pub priority: i64,
}

/// Auxiliary state tracked per `sd_journal` handle.
pub struct JournalExt {
    /// Configured `KEY=VALUE` / disjunction / conjunction filters.
    pub matches: Vec<String>,
    /// Maximum returned field byte length (`sd_journal_get_data_threshold`).
    pub data_threshold: usize,
    /// Field index cursor for `sd_journal_enumerate_data`.
    pub enum_idx: usize,
    /// Lazily allocated pure-safe wake pipe backing `sd_journal_get_fd`.
    #[cfg(unix)]
    pub wake_pipe: Option<(PipeReader, PipeWriter)>,
}

impl Default for JournalExt {
    fn default() -> Self {
        Self {
            matches: Vec::new(),
            data_threshold: DEFAULT_JOURNAL_DATA_THRESHOLD,
            enum_idx: 0,
            #[cfg(unix)]
            wake_pipe: None,
        }
    }
}

#[cfg(unix)]
fn ensure_wake_fd(slot: &mut Option<(PipeReader, PipeWriter)>) -> Result<i32, i32> {
    if let Some((reader, _)) = slot.as_ref() {
        return Ok(reader.as_raw_fd());
    }
    let pair = std::io::pipe().map_err(|_| SD_ERR_IO)?;
    #[cfg(unix)]
    let fd = pair.0.as_raw_fd();
    *slot = Some(pair);
    Ok(fd)
}

/// Outcome of attempting to deliver a datagram to an optional Unix socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramSendStatus {
    /// Datagram delivered to the configured socket endpoint.
    Sent,
    /// Environment variable was unset or no listener was present.
    Skipped,
}

/// Validates a filesystem (`/...`) or Linux abstract (`@...`) Unix socket path.
pub fn validate_datagram_socket_path(path: &str) -> Result<(), i32> {
    if path.is_empty() || path.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(SD_ERR_INVAL);
    }
    if path.as_bytes().contains(&0) {
        return Err(SD_ERR_INVAL);
    }
    if path.starts_with('/') {
        if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(SD_ERR_INVAL);
        }
        return Ok(());
    }
    if path.starts_with('@') && path.len() > 1 {
        return Ok(());
    }
    Err(SD_ERR_INVAL)
}

/// Parses newline-separated `KEY=VALUE` journal fields into validated pairs.
pub fn parse_journal_fields_text(text: &str) -> Result<Vec<(&str, &str)>, i32> {
    if text.is_empty() {
        return Err(SD_ERR_INVAL);
    }
    if text.as_bytes().contains(&0) {
        return Err(SD_ERR_INVAL);
    }
    let mut pairs = Vec::new();
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            return Err(SD_ERR_INVAL);
        };
        if !is_valid_journal_key(key) {
            return Err(SD_ERR_INVAL);
        }
        if val.len() > MAX_JOURNAL_FIELD_BYTES {
            return Err(SD_ERR_NOMEM);
        }
        if pairs.len() >= MAX_JOURNAL_FIELDS {
            return Err(SD_ERR_NOMEM);
        }
        pairs.push((key, val));
    }
    if pairs.is_empty() {
        return Err(SD_ERR_INVAL);
    }
    Ok(pairs)
}

/// Encodes structured journal fields into native systemd journald datagram framing.
///
/// Single-line values serialize as `KEY=VALUE\n`. Values containing `\n` serialize
/// as `KEY\n<u64 LE length><VALUE>\n`. A `PRIORITY=<n>\n` line is prepended when
/// the caller did not already include a `PRIORITY` field.
pub fn format_journal_datagram(
    priority: JournalPriority,
    fields: &[(&str, &str)],
) -> Result<Vec<u8>, i32> {
    if fields.len() > MAX_JOURNAL_FIELDS {
        return Err(SD_ERR_NOMEM);
    }
    let mut out = Vec::new();
    let has_priority = fields.iter().any(|(k, _)| *k == "PRIORITY");
    if !has_priority {
        let prio_line = format!("PRIORITY={}\n", priority as u8);
        out.extend_from_slice(prio_line.as_bytes());
    }
    for &(key, val) in fields {
        if !is_valid_journal_key(key) {
            return Err(SD_ERR_INVAL);
        }
        if val.len() > MAX_JOURNAL_FIELD_BYTES {
            return Err(SD_ERR_NOMEM);
        }
        if val.as_bytes().contains(&0) {
            return Err(SD_ERR_INVAL);
        }
        let extra = if val.as_bytes().contains(&b'\n') {
            key.len()
                .saturating_add(1)
                .saturating_add(8)
                .saturating_add(val.len())
                .saturating_add(1)
        } else {
            key.len()
                .saturating_add(1)
                .saturating_add(val.len())
                .saturating_add(1)
        };
        if out.len().saturating_add(extra) > MAX_JOURNAL_DATAGRAM_BYTES {
            return Err(SD_ERR_NOBUFS);
        }
        if val.as_bytes().contains(&b'\n') {
            out.extend_from_slice(key.as_bytes());
            out.push(b'\n');
            out.extend_from_slice(&(val.len() as u64).to_le_bytes());
            out.extend_from_slice(val.as_bytes());
            out.push(b'\n');
        } else {
            out.extend_from_slice(key.as_bytes());
            out.push(b'=');
            out.extend_from_slice(val.as_bytes());
            out.push(b'\n');
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn send_unix_datagram(socket_path: &str, bytes: &[u8]) -> Result<DatagramSendStatus, i32> {
    validate_datagram_socket_path(socket_path)?;
    let sock = UnixDatagram::unbound().map_err(|_| SD_ERR_IO)?;
    let _ = sock.set_write_timeout(Some(Duration::from_millis(250)));
    let send_res = if let Some(name) = socket_path.strip_prefix('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                .map_err(|_| SD_ERR_INVAL)?;
            sock.send_to_addr(bytes, &addr)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = name;
            return Err(SD_ERR_OPNOTSUPP);
        }
    } else {
        let meta = match std::fs::symlink_metadata(socket_path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(DatagramSendStatus::Skipped),
            Err(_) => return Err(SD_ERR_IO),
        };
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_socket() {
            return Err(SD_ERR_INVAL);
        }
        sock.send_to(bytes, socket_path)
    };
    match send_res {
        Ok(n) if n == bytes.len() => Ok(DatagramSendStatus::Sent),
        Ok(_) => Err(SD_ERR_IO),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            Ok(DatagramSendStatus::Skipped)
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            Err(SD_ERR_AGAIN)
        }
        Err(_) => Err(SD_ERR_IO),
    }
}

/// Validates and sends an `sd_notify` payload to an explicit Unix datagram socket.
pub fn send_notify_datagram(socket_path: &str, payload: &str) -> Result<DatagramSendStatus, i32> {
    let _ = parse_notify_state(payload).map_err(client_err_to_errno)?;
    #[cfg(unix)]
    {
        send_unix_datagram(socket_path, payload.as_bytes())
    }
    #[cfg(not(unix))]
    {
        validate_datagram_socket_path(socket_path)?;
        Ok(DatagramSendStatus::Skipped)
    }
}

/// Formats and sends structured journal fields to an explicit Unix datagram socket.
pub fn send_journal_datagram(
    socket_path: &str,
    priority: JournalPriority,
    fields: &[(&str, &str)],
) -> Result<DatagramSendStatus, i32> {
    let wire = format_journal_datagram(priority, fields)?;
    #[cfg(unix)]
    {
        send_unix_datagram(socket_path, &wire)
    }
    #[cfg(not(unix))]
    {
        let _ = wire;
        validate_datagram_socket_path(socket_path)?;
        Ok(DatagramSendStatus::Skipped)
    }
}

/// Sends an `sd_notify` payload to `$NOTIFY_SOCKET` when configured.
pub fn send_notify_env_datagram(payload: &str) -> Result<DatagramSendStatus, i32> {
    #[cfg(all(unix, not(miri)))]
    {
        if let Some(path) = std::env::var(NOTIFY_SOCKET_ENV)
            .ok()
            .filter(|s| !s.is_empty())
        {
            return send_notify_datagram(&path, payload);
        }
    }
    let _ = payload;
    Ok(DatagramSendStatus::Skipped)
}

/// Sends structured journal fields to `$ELYSIAN_JOURNAL_SOCKET` when configured.
pub fn send_journal_env_datagram(
    priority: JournalPriority,
    fields: &[(&str, &str)],
) -> Result<DatagramSendStatus, i32> {
    #[cfg(all(unix, not(miri)))]
    {
        if let Some(path) = std::env::var(ELYSIAN_JOURNAL_SOCKET_ENV)
            .ok()
            .filter(|s| !s.is_empty())
        {
            return send_journal_datagram(&path, priority, fields);
        }
    }
    let _ = (priority, fields);
    Ok(DatagramSendStatus::Skipped)
}

/// Validates and records an `sd_pid_notify` payload, then forwards to `$NOTIFY_SOCKET`.
pub fn dispatch_pid_notify(pid: u32, unset_environment: bool, text: &str) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let rc = match global_runtime().lock() {
            Ok(mut rt) => match rt.notify.sd_pid_notify(pid, unset_environment, text) {
                Ok(true) => 1,
                Ok(false) => 0,
                Err(e) => client_err_to_errno(e),
            },
            Err(_) => SD_ERR_FAULT,
        };
        if rc <= 0 {
            return rc;
        }
        match send_notify_env_datagram(text) {
            Ok(DatagramSendStatus::Sent | DatagramSendStatus::Skipped) => 1,
            Err(e) => e,
        }
    }))
    .unwrap_or(SD_ERR_FAULT)
}

/// Records a journal message in memory, then forwards a native datagram if configured.
pub fn dispatch_journal_print(priority: JournalPriority, text: &str) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let rc = match global_runtime().lock() {
            Ok(mut rt) => {
                if let Some((_, j)) = rt.journals.iter_mut().next() {
                    match j.print(priority, text) {
                        Ok(_) => 0,
                        Err(e) => client_err_to_errno(e),
                    }
                } else {
                    0
                }
            }
            Err(_) => SD_ERR_FAULT,
        };
        if rc != 0 {
            return rc;
        }
        match send_journal_env_datagram(priority, &[("MESSAGE", text)]) {
            Ok(DatagramSendStatus::Sent | DatagramSendStatus::Skipped) => 0,
            Err(e) => e,
        }
    }))
    .unwrap_or(SD_ERR_FAULT)
}

/// Records newline-separated structured journal fields and forwards them if configured.
pub fn dispatch_journal_send(priority: JournalPriority, text: &str) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let pairs = match parse_journal_fields_text(text) {
            Ok(p) => p,
            Err(rc) => return rc,
        };
        let rc = match global_runtime().lock() {
            Ok(mut rt) => {
                if let Some((_, j)) = rt.journals.iter_mut().next() {
                    let mut map = BTreeMap::new();
                    for &(k, v) in &pairs {
                        map.insert(k.to_owned(), v.to_owned());
                    }
                    if !map.contains_key("PRIORITY") {
                        if map.len() >= MAX_JOURNAL_FIELDS {
                            return SD_ERR_NOMEM;
                        }
                        map.insert("PRIORITY".to_owned(), (priority as u8).to_string());
                    }
                    match j.send_fields(priority, map) {
                        Ok(_) => 0,
                        Err(e) => client_err_to_errno(e),
                    }
                } else {
                    0
                }
            }
            Err(_) => SD_ERR_FAULT,
        };
        if rc != 0 {
            return rc;
        }
        match send_journal_env_datagram(priority, &pairs) {
            Ok(DatagramSendStatus::Sent | DatagramSendStatus::Skipped) => 0,
            Err(e) => e,
        }
    }))
    .unwrap_or(SD_ERR_FAULT)
}

/// Global safe runtime backing the `libsystemd.so.0` C-ABI handle IDs.
pub struct AbiRuntime {
    /// Active `sd_notify` state tracker.
    pub notify: NotifyClient,
    /// Active `sd_login` snapshot.
    pub login: LoginSnapshot,
    /// Open `sd_journal` handles keyed by non-zero integer ID.
    pub journals: BTreeMap<usize, JournalClient>,
    /// Auxiliary `sd_journal` metadata keyed by handle ID.
    pub journal_ext: BTreeMap<usize, JournalExt>,
    /// Open `sd_bus` handles keyed by non-zero integer ID.
    pub buses: BTreeMap<usize, SdBus>,
    /// Auxiliary `sd_bus` metadata keyed by handle ID.
    pub bus_ext: BTreeMap<usize, BusExt>,
    /// Default bus singleton IDs (`default`, `system`, `user`).
    pub default_bus_id: Option<usize>,
    /// Default system bus singleton ID.
    pub default_system_bus_id: Option<usize>,
    /// Default user bus singleton ID.
    pub default_user_bus_id: Option<usize>,
    /// Open `sd_event` handles keyed by non-zero integer ID.
    pub events: BTreeMap<usize, SdEvent>,
    /// Auxiliary `sd_event` metadata keyed by handle ID.
    pub event_ext: BTreeMap<usize, EventExt>,
    /// Default event loop singleton ID.
    pub default_event_id: Option<usize>,
    /// Open `sd_event_source` handles keyed by non-zero integer ID.
    pub event_sources: BTreeMap<usize, EventSourceEntry>,
    /// Monotonic non-zero handle allocator.
    pub next_id: usize,
    /// Per-journal immutable `Box<[u8]>` cache keeping `sd_journal_get_data`
    /// pointers valid until the next cursor move or `sd_journal_close(j)`.
    pub journal_data_cache: BTreeMap<usize, BTreeMap<String, Box<[u8]>>>,
}

impl Default for AbiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl AbiRuntime {
    /// Creates an empty ABI runtime starting handle IDs at `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            notify: NotifyClient {
                sent_count: 0,
                last_message: None,
                last_pid: 0,
                barrier_seq: 0,
                socket_env: None,
            },
            login: LoginSnapshot::new(),
            journals: BTreeMap::new(),
            journal_ext: BTreeMap::new(),
            buses: BTreeMap::new(),
            bus_ext: BTreeMap::new(),
            default_bus_id: None,
            default_system_bus_id: None,
            default_user_bus_id: None,
            events: BTreeMap::new(),
            event_ext: BTreeMap::new(),
            default_event_id: None,
            event_sources: BTreeMap::new(),
            next_id: 1,
            journal_data_cache: BTreeMap::new(),
        }
    }

    /// Allocates the next non-zero integer handle ID.
    pub fn alloc_id(&mut self) -> Result<usize, ClientError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(ClientError::LimitExceeded("handle id overflow"))?;
        Ok(id)
    }

    /// Opens a new `sd_journal` handle and returns its ID (`>= 1`).
    pub fn open_journal(&mut self) -> Result<usize, ClientError> {
        if self.journals.len() >= MAX_ABI_HANDLES {
            return Err(ClientError::LimitExceeded("journal handle limit reached"));
        }
        let id = self.alloc_id()?;
        self.journals.insert(id, JournalClient::new());
        self.journal_ext.insert(id, JournalExt::default());
        GLOBAL_LATCH.acquire_handle();
        Ok(id)
    }

    /// Closes a `sd_journal` handle ID (idempotent on invalid/closed IDs).
    pub fn close_journal(&mut self, id: usize) -> bool {
        self.journal_data_cache.remove(&id);
        self.journal_ext.remove(&id);
        let removed = self.journals.remove(&id).is_some();
        if removed {
            GLOBAL_LATCH.release_handle();
        }
        removed
    }

    /// Invalidates cached field pointers and resets enumeration cursor for `id`.
    pub fn reset_journal_cursor_cache(&mut self, id: usize) {
        self.journal_data_cache.remove(&id);
        if let Some(ext) = self.journal_ext.get_mut(&id) {
            ext.enum_idx = 0;
        }
    }

    /// Caches `key=val` inside journal `id`'s immutable `Box<[u8]>` map.
    fn cache_journal_kv(
        &mut self,
        id: usize,
        key: &str,
        val: &str,
        cap: usize,
    ) -> Result<(*const u8, usize), i32> {
        let slice_len = val.len().min(cap);
        let truncated = &val.as_bytes()[..slice_len];
        let per_j = self.journal_data_cache.entry(id).or_default();
        if let Some(existing) = per_j.get(key) {
            return Ok((existing.as_ptr(), existing.len()));
        }
        if per_j.len() >= elysian_systemd_client::MAX_JOURNAL_FIELDS {
            return Err(SD_ERR_NOMEM);
        }
        let mut buf = Vec::with_capacity(key.len() + 1 + truncated.len());
        buf.extend_from_slice(key.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(truncated);
        let slot = per_j
            .entry(key.to_owned())
            .or_insert_with(|| buf.into_boxed_slice());
        Ok((slot.as_ptr(), slot.len()))
    }

    /// Returns a stable immutable heap slice (`KEY=VAL`) scoped to journal `id`
    /// until the next cursor move or `sd_journal_close(id)`.
    pub fn get_journal_data(&mut self, id: usize, key: &str) -> Result<(*const u8, usize), i32> {
        let threshold = self
            .journal_ext
            .get(&id)
            .map_or(DEFAULT_JOURNAL_DATA_THRESHOLD, |e| e.data_threshold);
        let (owned_val, is_present) = match self.journals.get(&id) {
            Some(journal) => match journal.get_data(key) {
                Some(v) => (v.to_owned(), true),
                None => (String::new(), false),
            },
            None => return Err(SD_ERR_BADF),
        };
        if !is_present {
            return Err(SD_ERR_NOENT);
        }
        self.cache_journal_kv(id, key, &owned_val, threshold)
    }

    /// Enumerates the next field of the current entry on journal `id`.
    /// Returns `Ok(Some((ptr, len)))`, `Ok(None)` at end of entry, or `Err(errno)`.
    pub fn enumerate_journal_data(
        &mut self,
        id: usize,
        respect_threshold: bool,
    ) -> Result<Option<(*const u8, usize)>, i32> {
        let (idx, threshold) = match self.journal_ext.get(&id) {
            Some(ext) => (
                ext.enum_idx,
                if respect_threshold {
                    ext.data_threshold
                } else {
                    usize::MAX
                },
            ),
            None => return Err(SD_ERR_BADF),
        };
        let kv = match self.journals.get(&id) {
            Some(j) => j
                .current_field_at(idx)
                .map(|(k, v)| (k.to_owned(), v.to_owned())),
            None => return Err(SD_ERR_BADF),
        };
        let Some((k, v)) = kv else {
            return Ok(None);
        };
        if let Some(ext) = self.journal_ext.get_mut(&id) {
            ext.enum_idx = idx.saturating_add(1);
        }
        self.cache_journal_kv(id, &k, &v, threshold).map(Some)
    }

    /// Validates and appends a `KEY=VAL` match expression to journal `id`.
    pub fn add_journal_match(&mut self, id: usize, expr: &str) -> Result<(), i32> {
        let Some((k, _v)) = expr.split_once('=') else {
            return Err(SD_ERR_INVAL);
        };
        if !is_valid_journal_key(k) {
            return Err(SD_ERR_INVAL);
        }
        let Some(ext) = self.journal_ext.get_mut(&id) else {
            return Err(SD_ERR_BADF);
        };
        if ext.matches.len() >= MAX_JOURNAL_MATCHES {
            return Err(SD_ERR_NOMEM);
        }
        ext.matches.push(expr.to_owned());
        Ok(())
    }

    /// Opens a new `sd_bus` handle and returns its ID (`>= 1`).
    pub fn open_bus(&mut self) -> Result<usize, ClientError> {
        if self.buses.len() >= MAX_ABI_HANDLES {
            return Err(ClientError::LimitExceeded("bus handle limit reached"));
        }
        let id = self.alloc_id()?;
        let uname = format!(":1.{id}\0").into_bytes().into_boxed_slice();
        self.buses.insert(id, SdBus::new_open());
        self.bus_ext.insert(
            id,
            BusExt {
                unique_name: uname,
                owned_names: BTreeSet::new(),
                #[cfg(unix)]
                wake_pipe: None,
            },
        );
        GLOBAL_LATCH.acquire_handle();
        Ok(id)
    }

    /// Returns or creates a refcounted default bus handle (`0=default, 1=system, 2=user`).
    pub fn default_bus(&mut self, kind: u8) -> Result<usize, ClientError> {
        let existing = match kind {
            1 => self.default_system_bus_id,
            2 => self.default_user_bus_id,
            _ => self.default_bus_id,
        };
        if let Some(id) = existing
            && let Some(bus) = self.buses.get_mut(&id)
            && bus.is_open()
        {
            bus.add_ref()?;
            return Ok(id);
        }
        let id = self.open_bus()?;
        match kind {
            1 => self.default_system_bus_id = Some(id),
            2 => self.default_user_bus_id = Some(id),
            _ => self.default_bus_id = Some(id),
        }
        Ok(id)
    }

    /// Removes a bus handle and clears any default singleton slot referencing it.
    pub fn drop_bus(&mut self, id: usize) {
        self.buses.remove(&id);
        self.bus_ext.remove(&id);
        if self.default_bus_id == Some(id) {
            self.default_bus_id = None;
        }
        if self.default_system_bus_id == Some(id) {
            self.default_system_bus_id = None;
        }
        if self.default_user_bus_id == Some(id) {
            self.default_user_bus_id = None;
        }
        GLOBAL_LATCH.release_handle();
    }

    /// Claims a validated well-known name on bus `id`.
    pub fn request_bus_name(&mut self, id: usize, name: &str) -> Result<(), i32> {
        if !is_valid_bus_name(name) || name.starts_with(':') {
            return Err(SD_ERR_INVAL);
        }
        let Some(bus) = self.buses.get(&id) else {
            return Err(SD_ERR_BADF);
        };
        if !bus.is_open() {
            return Err(SD_ERR_BADF);
        }
        let Some(ext) = self.bus_ext.get_mut(&id) else {
            return Err(SD_ERR_BADF);
        };
        if ext.owned_names.contains(name) {
            return Ok(());
        }
        if ext.owned_names.len() >= MAX_BUS_OWNED_NAMES {
            return Err(SD_ERR_NOMEM);
        }
        ext.owned_names.insert(name.to_owned());
        Ok(())
    }

    /// Releases a previously claimed well-known name on bus `id`.
    pub fn release_bus_name(&mut self, id: usize, name: &str) -> Result<(), i32> {
        if !is_valid_bus_name(name) || name.starts_with(':') {
            return Err(SD_ERR_INVAL);
        }
        let Some(bus) = self.buses.get(&id) else {
            return Err(SD_ERR_BADF);
        };
        if !bus.is_open() {
            return Err(SD_ERR_BADF);
        }
        let Some(ext) = self.bus_ext.get_mut(&id) else {
            return Err(SD_ERR_BADF);
        };
        if ext.owned_names.remove(name) {
            Ok(())
        } else {
            Err(SD_ERR_NOENT)
        }
    }

    /// Opens a new `sd_event` handle and returns its ID (`>= 1`).
    pub fn new_event(&mut self) -> Result<usize, ClientError> {
        if self.events.len() >= MAX_ABI_HANDLES {
            return Err(ClientError::LimitExceeded("event handle limit reached"));
        }
        let id = self.alloc_id()?;
        self.events.insert(id, SdEvent::new());
        self.event_ext.insert(
            id,
            EventExt {
                state: SD_EVENT_INITIAL,
                #[cfg(unix)]
                wake_pipe: None,
            },
        );
        GLOBAL_LATCH.acquire_handle();
        Ok(id)
    }

    /// Returns or creates the refcounted default `sd_event` loop.
    pub fn default_event(&mut self) -> Result<usize, ClientError> {
        if let Some(id) = self.default_event_id
            && let Some(ev) = self.events.get_mut(&id)
        {
            ev.add_ref()?;
            return Ok(id);
        }
        let id = self.new_event()?;
        self.default_event_id = Some(id);
        Ok(id)
    }

    /// Removes an event handle and clears the default singleton slot if matching.
    pub fn drop_event(&mut self, id: usize) {
        self.events.remove(&id);
        self.event_ext.remove(&id);
        if self.default_event_id == Some(id) {
            self.default_event_id = None;
        }
        GLOBAL_LATCH.release_handle();
    }

    /// Creates a refcounted `sd_event_source` entry for tests/internal wiring.
    pub fn create_event_source(&mut self) -> Result<usize, ClientError> {
        if self.event_sources.len() >= MAX_ABI_HANDLES {
            return Err(ClientError::LimitExceeded("event source limit reached"));
        }
        let id = self.alloc_id()?;
        self.event_sources.insert(
            id,
            EventSourceEntry {
                refs: 1,
                enabled: SD_EVENT_ON,
                priority: 0,
            },
        );
        GLOBAL_LATCH.acquire_handle();
        Ok(id)
    }

    /// Returns a live wake pipe read fd for journal handle `id`, allocating lazily.
    pub fn journal_fd(&mut self, id: usize) -> Result<i32, i32> {
        let Some(ext) = self.journal_ext.get_mut(&id) else {
            return Err(SD_ERR_BADF);
        };
        #[cfg(unix)]
        {
            ensure_wake_fd(&mut ext.wake_pipe)
        }
        #[cfg(not(unix))]
        {
            let _ = ext;
            Err(SD_ERR_OPNOTSUPP)
        }
    }

    /// Returns a live wake pipe read fd for bus handle `id`, allocating lazily.
    pub fn bus_fd(&mut self, id: usize) -> Result<i32, i32> {
        let Some(ext) = self.bus_ext.get_mut(&id) else {
            return Err(SD_ERR_BADF);
        };
        #[cfg(unix)]
        {
            ensure_wake_fd(&mut ext.wake_pipe)
        }
        #[cfg(not(unix))]
        {
            let _ = ext;
            Err(SD_ERR_OPNOTSUPP)
        }
    }

    /// Returns a live wake pipe read fd for event handle `id`, allocating lazily.
    pub fn event_fd(&mut self, id: usize) -> Result<i32, i32> {
        let Some(ext) = self.event_ext.get_mut(&id) else {
            return Err(SD_ERR_BADF);
        };
        #[cfg(unix)]
        {
            ensure_wake_fd(&mut ext.wake_pipe)
        }
        #[cfg(not(unix))]
        {
            let _ = ext;
            Err(SD_ERR_OPNOTSUPP)
        }
    }

    /// Looks up the owning UID for `pid` from active session metadata.
    #[must_use]
    pub fn pid_owner_uid(&self, pid: u32) -> Option<u32> {
        let sid = self.login.pid_get_session(pid)?;
        self.login.session_info(sid).map(|s| s.uid)
    }

    /// Looks up the UID owning `session`.
    #[must_use]
    pub fn session_uid(&self, session: &str) -> Option<u32> {
        self.login.session_info(session).map(|s| s.uid)
    }

    /// Looks up the leader PID owning `session`.
    #[must_use]
    pub fn session_leader(&self, session: &str) -> Option<u32> {
        self.login.session_info(session).map(|s| s.pid)
    }

    /// Returns the cgroup path for `pid` when present in `login`.
    #[must_use]
    pub fn pid_cgroup(&self, pid: u32) -> Option<String> {
        let slice = self.login.pid_get_slice(pid)?;
        let unit = self.login.pid_get_unit(pid)?;
        Some(format!("/{slice}/{unit}"))
    }

    /// Returns the session state string (`"active"` or `"online"`).
    #[must_use]
    pub fn session_state(&self, session: &str) -> Option<&'static str> {
        match self.login.session_is_active(session)? {
            true => Some("active"),
            false => Some("online"),
        }
    }

    /// Returns the user state string (`"active"` or `"online"`).
    #[must_use]
    pub fn uid_state(&self, uid: u32) -> Option<&'static str> {
        match self.login.uid_has_session(uid)? {
            true => Some("active"),
            false => Some("online"),
        }
    }
}

/// Global atomic handle/epoch latch shared across ABI calls.
pub static GLOBAL_LATCH: AtomicClientState = AtomicClientState::new(0, 0);

static GLOBAL_RUNTIME: OnceLock<Mutex<AbiRuntime>> = OnceLock::new();

/// Returns the process-global synchronized [`AbiRuntime`].
pub fn global_runtime() -> &'static Mutex<AbiRuntime> {
    GLOBAL_RUNTIME.get_or_init(|| Mutex::new(AbiRuntime::new()))
}
