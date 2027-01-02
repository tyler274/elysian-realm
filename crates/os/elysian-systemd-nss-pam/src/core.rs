//! Pure-safe NSS/PAM state, status constants, validation, and latch kernel.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

#[cfg(unix)]
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::time::Duration;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysian_logind::{LogindManager, SessionKind};
use elysian_sysdaemons::is_valid_account_name;

/// glibc `<nss.h>`: buffer too small, retry (`ERANGE`).
pub const NSS_STATUS_TRYAGAIN: i32 = -2;
/// glibc `<nss.h>`: service unavailable.
pub const NSS_STATUS_UNAVAIL: i32 = -1;
/// glibc `<nss.h>`: entry not found.
pub const NSS_STATUS_NOTFOUND: i32 = 0;
/// glibc `<nss.h>`: entry found.
pub const NSS_STATUS_SUCCESS: i32 = 1;
/// glibc `<nss.h>`: return immediately.
pub const NSS_STATUS_RETURN: i32 = 2;

/// POSIX `EINVAL`.
pub const ERRNO_INVAL: i32 = 22;
/// POSIX `ERANGE`.
pub const ERRNO_RANGE: i32 = 34;

/// Linux-PAM: success.
pub const PAM_SUCCESS: i32 = 0;
/// Linux-PAM: service error.
pub const PAM_SERVICE_ERR: i32 = 3;
/// Linux-PAM: user unknown.
pub const PAM_USER_UNKNOWN: i32 = 10;
/// Linux-PAM: session open/close error.
pub const PAM_SESSION_ERR: i32 = 14;
/// Linux-PAM: ignore module result.
pub const PAM_IGNORE: i32 = 25;

/// Maximum dynamic/sysusers accounts retained in the NSS table.
pub const MAX_NSS_ACCOUNTS: usize = 512;
/// Maximum supplementary group members stored per group record.
pub const MAX_GROUP_MEMBERS: usize = 64;
/// Maximum concurrent PAM session handles.
pub const MAX_PAM_HANDLES: usize = 256;
/// Maximum length of a single account/gecos/dir/shell string field.
pub const MAX_NSS_FIELD_BYTES: usize = 255;
/// Environment variable specifying the optional live `elysian-logind` Unix stream socket.
pub const ELYSIAN_LOGIND_SOCKET_ENV: &str = "ELYSIAN_LOGIND_SOCKET";
/// Maximum accepted Unix domain socket path length (`sun_path` minus NUL terminator).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
/// Maximum response line length accepted from `elysian-logind` IPC (`CWE-400`).
pub const MAX_LOGIND_REPLY_BYTES: usize = 1024;

/// Inclusive lower bound for systemd dynamic UID/GID range.
pub const DYNAMIC_UID_MIN: u32 = 61_184;
/// Inclusive upper bound for systemd dynamic UID/GID range.
pub const DYNAMIC_UID_MAX: u32 = 65_519;

/// Latch bit: irreversible fault latch (MSB).
pub const NSS_PAM_FAULT_BIT: u64 = 0x8000_0000_0000_0000;
/// Mask for saturating active session count (low 32 bits).
pub const NSS_PAM_SESSIONS_MASK: u64 = 0xFFFF_FFFF;

/// Pack `(faulted, active_sessions)` into one 64-bit word.
#[must_use]
pub const fn pack_nss_pam_state(faulted: bool, sessions: u32) -> u64 {
    let f = if faulted { NSS_PAM_FAULT_BIT } else { 0 };
    f | ((sessions as u64) & NSS_PAM_SESSIONS_MASK)
}

/// Unpack a 64-bit word into `(faulted, active_sessions)`.
#[must_use]
pub const fn unpack_nss_pam_state(word: u64) -> (bool, u32) {
    (
        (word & NSS_PAM_FAULT_BIT) != 0,
        (word & NSS_PAM_SESSIONS_MASK) as u32,
    )
}

/// Single-word lock-free absorbing fault latch and session counter.
pub struct AtomicNssPamState {
    word: AtomicU64,
}

impl AtomicNssPamState {
    /// Construct a clean unfaulted latch with zero active sessions.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Return current `(faulted, active_sessions)`.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u32) {
        unpack_nss_pam_state(self.word.load(Ordering::Acquire))
    }

    /// Increment active sessions unless faulted or saturated.
    pub fn try_open(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, sessions) = unpack_nss_pam_state(cur);
            if faulted || sessions == u32::MAX {
                return false;
            }
            let next = pack_nss_pam_state(false, sessions + 1);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Decrement active sessions saturating at zero.
    pub fn close_one(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (faulted, sessions) = unpack_nss_pam_state(cur);
            let next = pack_nss_pam_state(faulted, sessions.saturating_sub(1));
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Latch the irreversible fault bit.
    pub fn latch_fault(&self) {
        self.word.fetch_or(NSS_PAM_FAULT_BIT, Ordering::AcqRel);
    }
}

impl Default for AtomicNssPamState {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` when `b` is legal inside a passwd/group text field.
#[must_use]
pub const fn is_safe_field_byte(b: u8) -> bool {
    b >= 0x20 && b != 0x7f && b != b':'
}

/// Returns `true` when `s` is non-empty, bounded, and free of `:`, NUL, and control chars.
#[must_use]
pub fn is_safe_nss_field(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NSS_FIELD_BYTES && s.bytes().all(is_safe_field_byte)
}

/// Format canonical per-user runtime directory `/run/user/<uid>`.
#[must_use]
pub fn format_runtime_dir(uid: u32) -> String {
    format!("/run/user/{uid}")
}

/// Validates an absolute filesystem Unix domain socket path before connecting.
pub fn validate_unix_socket_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err("invalid unix socket path length");
    }
    if !path.starts_with('/') {
        return Err("unix socket path must be absolute");
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("control byte in unix socket path");
    }
    Ok(())
}

#[cfg(unix)]
fn is_valid_seat_name(seat: &str) -> bool {
    !seat.is_empty()
        && seat.len() <= 64
        && seat
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(unix)]
enum SocketConnectError {
    Unavailable,
    Rejected(&'static str),
}

#[cfg(unix)]
fn connect_logind_socket(path: &str) -> Result<UnixStream, SocketConnectError> {
    validate_unix_socket_path(path).map_err(SocketConnectError::Rejected)?;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied | ErrorKind::Unsupported
            ) =>
        {
            return Err(SocketConnectError::Unavailable);
        }
        Err(_) => return Err(SocketConnectError::Rejected("logind socket stat failed")),
    };
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_socket() {
        return Err(SocketConnectError::Rejected(
            "logind socket path is not a socket",
        ));
    }
    let stream = match UnixStream::connect(path) {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::NotFound
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::PermissionDenied
                    | ErrorKind::Unsupported
            ) =>
        {
            return Err(SocketConnectError::Unavailable);
        }
        Err(_) => return Err(SocketConnectError::Rejected("logind socket connect failed")),
    };
    let timeout = Some(Duration::from_millis(250));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    Ok(stream)
}

#[cfg(unix)]
fn send_logind_command_on(mut stream: UnixStream, cmd: &str) -> Result<String, &'static str> {
    stream
        .write_all(cmd.as_bytes())
        .map_err(|_| "logind write failed")?;
    stream.flush().map_err(|_| "logind flush failed")?;
    let mut reader = BufReader::new(stream).take((MAX_LOGIND_REPLY_BYTES as u64) + 1);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|_| "logind read failed")?;
    if n == 0 {
        return Err("empty logind reply");
    }
    if line.len() > MAX_LOGIND_REPLY_BYTES {
        return Err("logind reply too large");
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn parse_json_string_span(bytes: &[u8], i: &mut usize) -> Result<(usize, usize), &'static str> {
    if bytes.get(*i) != Some(&b'"') {
        return Err("expected json string");
    }
    *i += 1;
    let start = *i;
    while *i < bytes.len() {
        match bytes[*i] {
            b'\\' => {
                *i += 1;
                if *i >= bytes.len() {
                    return Err("truncated json escape");
                }
                *i += 1;
            }
            b'"' => {
                let end = *i;
                *i += 1;
                return Ok((start, end));
            }
            b if b < 0x20 => return Err("control byte in json string"),
            _ => *i += 1,
        }
    }
    Err("unterminated json string")
}

fn skip_json_value<'a>(src: &'a str, i: &mut usize) -> Result<&'a str, &'static str> {
    let bytes = src.as_bytes();
    skip_ws(bytes, i);
    let start = *i;
    let Some(&first) = bytes.get(*i) else {
        return Err("missing json value");
    };
    match first {
        b'"' => {
            let _ = parse_json_string_span(bytes, i)?;
        }
        b'{' | b'[' => {
            let mut depth = 0usize;
            while *i < bytes.len() {
                match bytes[*i] {
                    b'"' => {
                        let _ = parse_json_string_span(bytes, i)?;
                    }
                    b'{' | b'[' => {
                        depth = depth.checked_add(1).ok_or("json nesting overflow")?;
                        *i += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1).ok_or("unmatched json closer")?;
                        *i += 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => *i += 1,
                }
            }
            if depth != 0 {
                return Err("unterminated json container");
            }
        }
        _ => {
            while *i < bytes.len()
                && !matches!(bytes[*i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                *i += 1;
            }
            if *i == start {
                return Err("empty json value");
            }
        }
    }
    src.get(start..*i).ok_or("invalid json utf8 slice")
}

fn find_json_object_field<'a>(
    reply: &'a str,
    target_key: &str,
) -> Result<Option<&'a str>, &'static str> {
    let trimmed = reply.trim();
    let bytes = trimmed.as_bytes();
    if bytes.first() != Some(&b'{') {
        return Err("expected json object");
    }
    let mut i = 1usize;
    let mut found = None;
    skip_ws(bytes, &mut i);
    if bytes.get(i) == Some(&b'}') {
        i += 1;
        skip_ws(bytes, &mut i);
        return if i == bytes.len() {
            Ok(None)
        } else {
            Err("trailing bytes after json object")
        };
    }
    loop {
        skip_ws(bytes, &mut i);
        let (ks, ke) = parse_json_string_span(bytes, &mut i)?;
        let key = trimmed.get(ks..ke).ok_or("invalid json key slice")?;
        skip_ws(bytes, &mut i);
        if bytes.get(i) != Some(&b':') {
            return Err("expected ':' in json object");
        }
        i += 1;
        let val = skip_json_value(trimmed, &mut i)?;
        if key == target_key {
            if found.is_some() {
                return Err("duplicate json key");
            }
            found = Some(val);
        }
        skip_ws(bytes, &mut i);
        match bytes.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => {
                i += 1;
                break;
            }
            _ => return Err("expected ',' or '}' in json object"),
        }
    }
    skip_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err("trailing bytes after json object");
    }
    Ok(found)
}

fn parse_json_ok(reply: &str) -> Result<bool, &'static str> {
    match find_json_object_field(reply, "ok")? {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err("invalid json ok field"),
        None => Err("missing json ok field"),
    }
}

/// Parses an `elysian-logind` `create-session` reply (single-line JSON or legacy `OK <sid>`).
pub fn parse_open_session_reply(reply: &str) -> Result<u64, &'static str> {
    let trimmed = reply.trim();
    if trimmed.starts_with('{') {
        if !parse_json_ok(trimmed)? {
            return Err("logind rejected create-session");
        }
        let raw_sid = find_json_object_field(trimmed, "session_id")?
            .ok_or("missing session_id in json reply")?;
        if raw_sid.is_empty() || !raw_sid.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid session_id in json reply");
        }
        let sid = raw_sid
            .parse::<u64>()
            .map_err(|_| "invalid logind session id")?;
        if sid == 0 {
            return Err("zero logind session id");
        }
        return Ok(sid);
    }
    let rest = trimmed
        .strip_prefix("OK ")
        .ok_or("logind rejected create-session")?;
    let sid = rest
        .trim()
        .parse::<u64>()
        .map_err(|_| "invalid logind session id")?;
    if sid == 0 {
        return Err("zero logind session id");
    }
    Ok(sid)
}

/// Parses an `elysian-logind` `terminate-session` reply (single-line JSON or legacy `OK`).
pub fn parse_close_session_reply(reply: &str) -> Result<(), &'static str> {
    let trimmed = reply.trim();
    if trimmed.starts_with('{') {
        return if parse_json_ok(trimmed)? {
            Ok(())
        } else {
            Err("logind rejected terminate-session")
        };
    }
    if trimmed == "OK" || trimmed.starts_with("OK ") {
        Ok(())
    } else {
        Err("logind rejected terminate-session")
    }
}

/// Formats a `create-session` command matching `elysian-logind`'s key=value IPC syntax.
#[must_use]
pub fn format_open_session_command(uid: u32, seat: &str) -> String {
    format!("create-session uid={uid} seat={seat} kind=tty\n")
}

/// Formats a `terminate-session` command matching `elysian-logind`'s key=value IPC syntax.
#[must_use]
pub fn format_close_session_command(sid: u64, uid: u32) -> String {
    format!("terminate-session id={sid} caller_uid={uid}\n")
}

/// Requests session creation over a live `elysian-logind` Unix stream socket.
///
/// Wire protocol: sends `create-session uid=<uid> seat=<seat> kind=tty\n` and accepts
/// either `elysian-logind` JSON (`{"ok":true,"session_id":<sid>,...}`) or legacy `OK <sid>`.
#[cfg(unix)]
pub fn logind_ipc_open_session(path: &str, uid: u32, seat: &str) -> Result<u64, &'static str> {
    if !is_valid_seat_name(seat) {
        return Err("invalid seat name");
    }
    let stream = connect_logind_socket(path).map_err(|e| match e {
        SocketConnectError::Unavailable => "logind socket unavailable",
        SocketConnectError::Rejected(msg) => msg,
    })?;
    let reply = send_logind_command_on(stream, &format_open_session_command(uid, seat))?;
    parse_open_session_reply(&reply)
}

/// Requests session termination over a live `elysian-logind` Unix stream socket.
///
/// Wire protocol: sends `terminate-session id=<sid> caller_uid=<uid>\n` and accepts
/// either `elysian-logind` JSON (`{"ok":true,...}`) or legacy `OK`.
#[cfg(unix)]
pub fn logind_ipc_close_session(path: &str, sid: u64, uid: u32) -> Result<(), &'static str> {
    if sid == 0 {
        return Err("zero logind session id");
    }
    let stream = connect_logind_socket(path).map_err(|e| match e {
        SocketConnectError::Unavailable => "logind socket unavailable",
        SocketConnectError::Rejected(msg) => msg,
    })?;
    let reply = send_logind_command_on(stream, &format_close_session_command(sid, uid))?;
    parse_close_session_reply(&reply)
}

#[cfg(all(unix, not(miri)))]
fn try_open_logind_ipc(path: &str, uid: u32, seat: &str) -> Result<Option<u64>, ()> {
    if !is_valid_seat_name(seat) {
        return Err(());
    }
    let stream = match connect_logind_socket(path) {
        Ok(s) => s,
        Err(SocketConnectError::Unavailable) => return Ok(None),
        Err(SocketConnectError::Rejected(_)) => return Err(()),
    };
    let reply =
        send_logind_command_on(stream, &format_open_session_command(uid, seat)).map_err(|_| ())?;
    parse_open_session_reply(&reply).map(Some).map_err(|_| ())
}

#[cfg(not(all(unix, not(miri))))]
fn try_open_logind_ipc(_path: &str, _uid: u32, _seat: &str) -> Result<Option<u64>, ()> {
    Ok(None)
}

#[cfg(all(unix, not(miri)))]
fn try_close_logind_ipc(path: &str, sid: u64, uid: u32) -> bool {
    logind_ipc_close_session(path, sid, uid).is_ok()
}

#[cfg(not(all(unix, not(miri))))]
fn try_close_logind_ipc(_path: &str, _sid: u64, _uid: u32) -> bool {
    false
}

/// Stored NSS `passwd` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswdRecord {
    /// Login name.
    pub name: String,
    /// Numeric UID.
    pub uid: u32,
    /// Primary numeric GID.
    pub gid: u32,
    /// GECOS display description.
    pub gecos: String,
    /// Home directory.
    pub dir: String,
    /// Login shell.
    pub shell: String,
}

/// Stored NSS `group` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRecord {
    /// Group name.
    pub name: String,
    /// Numeric GID.
    pub gid: u32,
    /// Member account names.
    pub members: Vec<String>,
}

/// Opaque PAM session handle slot tracked purely by integer ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PamHandleState {
    /// Bound username.
    pub user: String,
    /// Bound UID.
    pub uid: u32,
    /// Registered `elysian-logind` session ID, if currently open.
    pub session_id: Option<u64>,
    /// Exported session environment variables (`XDG_RUNTIME_DIR`, `XDG_SESSION_ID`).
    pub env: BTreeMap<String, String>,
}

/// Shared pure-safe NSS and PAM runtime state.
pub struct NssPamRuntime {
    passwd_by_name: BTreeMap<String, PasswdRecord>,
    uid_to_name: BTreeMap<u32, String>,
    group_by_name: BTreeMap<String, GroupRecord>,
    gid_to_name: BTreeMap<u32, String>,
    logind: LogindManager,
    logind_socket: Option<String>,
    ipc_sessions: BTreeMap<usize, (String, u64)>,
    pam_handles: BTreeMap<usize, PamHandleState>,
    next_handle_id: usize,
    latch: AtomicNssPamState,
}

impl NssPamRuntime {
    /// Create a new empty runtime with `seat0` registered in `elysian-logind`.
    #[must_use]
    pub fn new() -> Self {
        let mut logind = LogindManager::new();
        let _ = logind.add_seat("seat0");
        Self {
            passwd_by_name: BTreeMap::new(),
            uid_to_name: BTreeMap::new(),
            group_by_name: BTreeMap::new(),
            gid_to_name: BTreeMap::new(),
            logind,
            logind_socket: None,
            ipc_sessions: BTreeMap::new(),
            pam_handles: BTreeMap::new(),
            next_handle_id: 1,
            latch: AtomicNssPamState::new(),
        }
    }

    /// Configures an explicit `elysian-logind` Unix stream socket override.
    pub fn set_logind_socket(&mut self, path: Option<String>) -> Result<(), &'static str> {
        if let Some(ref p) = path {
            validate_unix_socket_path(p)?;
        }
        self.logind_socket = path;
        Ok(())
    }

    fn effective_logind_socket(&self) -> Option<String> {
        if let Some(ref p) = self.logind_socket {
            return Some(p.clone());
        }
        #[cfg(all(unix, not(miri)))]
        {
            std::env::var(ELYSIAN_LOGIND_SOCKET_ENV)
                .ok()
                .filter(|s| !s.is_empty())
        }
        #[cfg(not(all(unix, not(miri))))]
        {
            None
        }
    }

    /// Borrow the lock-free session/fault latch backing this runtime.
    #[must_use]
    pub fn latch(&self) -> &AtomicNssPamState {
        &self.latch
    }

    /// Returns `true` when the absorbing fault latch has been tripped.
    #[must_use]
    pub fn is_faulted(&self) -> bool {
        self.latch.snapshot().0
    }

    /// Insert or replace a validated `passwd` account record.
    pub fn register_passwd(&mut self, rec: PasswdRecord) -> Result<(), &'static str> {
        if self.is_faulted() {
            return Err("nss/pam latch faulted");
        }
        if !is_valid_account_name(&rec.name)
            || !is_safe_nss_field(&rec.gecos)
            || !is_safe_nss_field(&rec.dir)
            || !is_safe_nss_field(&rec.shell)
            || !rec.dir.starts_with('/')
            || !rec.shell.starts_with('/')
        {
            return Err("invalid passwd field");
        }
        if !self.passwd_by_name.contains_key(&rec.name)
            && self.passwd_by_name.len() >= MAX_NSS_ACCOUNTS
        {
            return Err("passwd table full");
        }
        if let Some(other) = self.uid_to_name.get(&rec.uid)
            && other != &rec.name
        {
            return Err("uid already bound");
        }
        if let Some(prev) = self.passwd_by_name.get(&rec.name) {
            self.uid_to_name.remove(&prev.uid);
        }
        self.uid_to_name.insert(rec.uid, rec.name.clone());
        self.passwd_by_name.insert(rec.name.clone(), rec);
        Ok(())
    }

    /// Insert or replace a validated `group` record.
    pub fn register_group(&mut self, rec: GroupRecord) -> Result<(), &'static str> {
        if self.is_faulted() {
            return Err("nss/pam latch faulted");
        }
        if !is_valid_account_name(&rec.name) || rec.members.len() > MAX_GROUP_MEMBERS {
            return Err("invalid group record");
        }
        for m in &rec.members {
            if !is_valid_account_name(m) {
                return Err("invalid group member");
            }
        }
        if !self.group_by_name.contains_key(&rec.name)
            && self.group_by_name.len() >= MAX_NSS_ACCOUNTS
        {
            return Err("group table full");
        }
        if let Some(other) = self.gid_to_name.get(&rec.gid)
            && other != &rec.name
        {
            return Err("gid already bound");
        }
        if let Some(prev) = self.group_by_name.get(&rec.name) {
            self.gid_to_name.remove(&prev.gid);
        }
        self.gid_to_name.insert(rec.gid, rec.name.clone());
        self.group_by_name.insert(rec.name.clone(), rec);
        Ok(())
    }

    /// Look up a `passwd` entry by account name.
    #[must_use]
    pub fn passwd_by_name(&self, name: &str) -> Option<&PasswdRecord> {
        if self.is_faulted() {
            return None;
        }
        self.passwd_by_name.get(name)
    }

    /// Look up a `passwd` entry by UID.
    #[must_use]
    pub fn passwd_by_uid(&self, uid: u32) -> Option<&PasswdRecord> {
        if self.is_faulted() {
            return None;
        }
        let name = self.uid_to_name.get(&uid)?;
        self.passwd_by_name.get(name)
    }

    /// Look up a `group` entry by name.
    #[must_use]
    pub fn group_by_name(&self, name: &str) -> Option<&GroupRecord> {
        if self.is_faulted() {
            return None;
        }
        self.group_by_name.get(name)
    }

    /// Look up a `group` entry by GID.
    #[must_use]
    pub fn group_by_gid(&self, gid: u32) -> Option<&GroupRecord> {
        if self.is_faulted() {
            return None;
        }
        let name = self.gid_to_name.get(&gid)?;
        self.group_by_name.get(name)
    }

    /// Return supplementary GIDs containing `user`, excluding `primary_gid`.
    #[must_use]
    pub fn supplementary_gids(&self, user: &str, primary_gid: u32) -> Vec<u32> {
        if self.is_faulted() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for grp in self.group_by_name.values() {
            if grp.gid != primary_gid && grp.members.iter().any(|m| m == user) {
                out.push(grp.gid);
            }
        }
        out
    }

    /// Allocate a PAM handle slot bound to `user`.
    pub fn create_pam_handle(&mut self, user: &str) -> Result<usize, i32> {
        if self.is_faulted() {
            return Err(PAM_SERVICE_ERR);
        }
        if !is_valid_account_name(user) {
            return Err(PAM_USER_UNKNOWN);
        }
        let Some(pw) = self.passwd_by_name.get(user) else {
            return Err(PAM_USER_UNKNOWN);
        };
        if self.pam_handles.len() >= MAX_PAM_HANDLES {
            return Err(PAM_SERVICE_ERR);
        }
        let id = self.next_handle_id;
        self.next_handle_id = self.next_handle_id.checked_add(1).ok_or(PAM_SERVICE_ERR)?;
        self.pam_handles.insert(
            id,
            PamHandleState {
                user: pw.name.clone(),
                uid: pw.uid,
                session_id: None,
                env: BTreeMap::new(),
            },
        );
        Ok(id)
    }

    /// Destroy a PAM handle slot, closing any still-open session first.
    pub fn destroy_pam_handle(&mut self, id: usize) -> i32 {
        let Some(state) = self.pam_handles.remove(&id) else {
            self.ipc_sessions.remove(&id);
            return PAM_SERVICE_ERR;
        };
        let ipc = self.ipc_sessions.remove(&id);
        if let Some(sid) = state.session_id {
            self.latch.close_one();
            let closed = if let Some((sock, remote_sid)) = ipc {
                try_close_logind_ipc(&sock, remote_sid, state.uid)
            } else {
                self.logind.terminate_session(sid, state.uid, true).is_ok()
            };
            if !closed {
                self.latch.latch_fault();
                return PAM_SESSION_ERR;
            }
        }
        PAM_SUCCESS
    }

    /// Open a `logind` session for handle `id` and populate `XDG_RUNTIME_DIR` + `XDG_SESSION_ID`.
    ///
    /// When [`ELYSIAN_LOGIND_SOCKET_ENV`] (or [`Self::set_logind_socket`]) points to a live
    /// Unix stream socket, session creation uses IPC; otherwise it falls back to the in-memory
    /// `LogindManager`.
    pub fn open_pam_session(&mut self, id: usize) -> i32 {
        if !self.latch.try_open() {
            return PAM_SESSION_ERR;
        }
        let uid = match self.pam_handles.get(&id) {
            Some(handle) if handle.session_id.is_none() => handle.uid,
            _ => {
                self.latch.close_one();
                return PAM_SESSION_ERR;
            }
        };
        let sock_opt = self.effective_logind_socket();
        let mut ipc_sock: Option<String> = None;
        let remote_sid = if let Some(sock) = sock_opt.as_deref() {
            match try_open_logind_ipc(sock, uid, "seat0") {
                Ok(Some(rsid)) => {
                    ipc_sock = Some(sock.to_string());
                    Some(rsid)
                }
                Ok(None) => None,
                Err(()) => {
                    self.latch.close_one();
                    return PAM_SESSION_ERR;
                }
            }
        } else {
            None
        };
        let sid = match remote_sid {
            Some(rsid) => rsid,
            None => match self.logind.open_session(uid, "seat0", SessionKind::Tty) {
                Ok(local_sid) => local_sid,
                Err(_) => {
                    self.latch.close_one();
                    return PAM_SESSION_ERR;
                }
            },
        };
        let Some(handle) = self.pam_handles.get_mut(&id) else {
            self.latch.close_one();
            return PAM_SESSION_ERR;
        };
        handle.session_id = Some(sid);
        handle
            .env
            .insert("XDG_RUNTIME_DIR".to_string(), format_runtime_dir(uid));
        handle
            .env
            .insert("XDG_SESSION_ID".to_string(), sid.to_string());
        if let Some(sock) = ipc_sock {
            self.ipc_sessions.insert(id, (sock, sid));
        }
        PAM_SUCCESS
    }

    /// Close the active `logind` session bound to handle `id`.
    pub fn close_pam_session(&mut self, id: usize) -> i32 {
        let (uid, sid) = {
            let Some(handle) = self.pam_handles.get_mut(&id) else {
                return PAM_SESSION_ERR;
            };
            let Some(sid) = handle.session_id.take() else {
                return PAM_SESSION_ERR;
            };
            handle.env.clear();
            (handle.uid, sid)
        };
        self.latch.close_one();
        let closed = if let Some((sock, remote_sid)) = self.ipc_sessions.remove(&id) {
            try_close_logind_ipc(&sock, remote_sid, uid)
        } else {
            self.logind.terminate_session(sid, uid, true).is_ok()
        };
        if closed {
            PAM_SUCCESS
        } else {
            self.latch.latch_fault();
            PAM_SESSION_ERR
        }
    }

    /// Read an exported PAM environment variable for handle `id`.
    #[must_use]
    pub fn pam_getenv(&self, id: usize, key: &str) -> Option<&str> {
        self.pam_handles.get(&id)?.env.get(key).map(String::as_str)
    }
}

impl Default for NssPamRuntime {
    fn default() -> Self {
        Self::new()
    }
}

/// Global mutex-guarded runtime shared by C-ABI shims.
#[must_use]
pub fn global_runtime() -> &'static Mutex<NssPamRuntime> {
    static RT: OnceLock<Mutex<NssPamRuntime>> = OnceLock::new();
    RT.get_or_init(|| Mutex::new(NssPamRuntime::new()))
}
