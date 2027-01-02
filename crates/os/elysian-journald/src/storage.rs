//! Wire parsers, CRC-32 append-only segment persistence, query protocol, and
//! hardened Unix socket daemon runtime for `elysian-journald`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    JournalEntry, JournalError, JournalRing, MAX_ENTRY_FIELDS, MAX_ENTRY_MESSAGE_BYTES,
    MAX_FIELD_BYTES, MAX_JOURNAL_ENTRIES, MAX_ROTATED_SEGMENTS, Priority, is_valid_field_key,
    sanitize_text,
};

/// Maximum accepted datagram payload size on native and syslog sockets.
pub const MAX_DATAGRAM_BYTES: usize = 64 * 1024;

/// Maximum accepted query request line size on the query IPC socket.
pub const MAX_QUERY_REQUEST_BYTES: usize = 4 * 1024;

/// Default maximum entry count returned by a single query when `limit` is omitted.
pub const DEFAULT_QUERY_LIMIT: usize = 1_000;

/// Maximum serialized payload size of one persisted segment record.
pub const MAX_PERSIST_RECORD_BYTES: usize = 16 * 1024;

/// Default maximum byte size of one on-disk segment file before rotation.
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 1024 * 1024;

/// Hard upper bound for a single on-disk segment file.
pub const MAX_SEGMENT_BYTES_LIMIT: u64 = 64 * 1024 * 1024;

/// Maximum Unix domain socket path length (`sun_path` minus NUL terminator).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;

/// Maximum concurrent client workers on the query IPC Unix stream socket.
pub const MAX_CONCURRENT_QUERY_CLIENTS: usize = 16;

/// Default per-operation socket I/O timeout.
pub const DEFAULT_SOCKET_TIMEOUT: Duration = Duration::from_secs(2);

/// Default socket poll interval for cooperative shutdown.
pub const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_millis(200);

const SEGMENT_MAGIC: &[u8; 4] = b"EJ01";
const RECORD_HEADER_BYTES: usize = 12;
const ACTIVE_SEGMENT_NAME: &str = "active.seg";
const SEGMENT_PREFIX: &str = "journal-";
const SEGMENT_SUFFIX: &str = ".seg";

/// Errors returned by parsers, segment storage, queries, and socket setup.
#[derive(Debug)]
pub enum StorageError {
    /// Underlying filesystem or socket I/O failure.
    Io(io::Error),
    /// Journal ring validation or configuration failure.
    Journal(JournalError),
    /// Invalid or oversized wire record or query request.
    MalformedRecord(&'static str),
    /// Unsafe path (symlink, non-socket, world-accessible dir, traversal, or too long).
    UnsafePath(&'static str),
    /// Invalid storage or daemon configuration parameter.
    InvalidConfig(&'static str),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "journal I/O error: {err}"),
            Self::Journal(err) => write!(f, "{err}"),
            Self::MalformedRecord(msg) => write!(f, "malformed journal record: {msg}"),
            Self::UnsafePath(msg) => write!(f, "unsafe journal path: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid journal storage config: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<io::Error> for StorageError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<JournalError> for StorageError {
    fn from(value: JournalError) -> Self {
        Self::Journal(value)
    }
}

/// Decoded record produced by the native journal or RFC 3164 syslog parser.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedJournalRecord {
    /// Parsed severity level.
    pub priority: Priority,
    /// Unit or syslog tag identifier.
    pub unit: String,
    /// Primary log message payload.
    pub message: String,
    /// Additional validated structured metadata fields.
    pub fields: Vec<(String, String)>,
}

/// Compute an IEEE 802.3 CRC-32 checksum over `data` using pure safe Rust.
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Parse a native journal datagram containing `KEY=VALUE\n` text fields and/or
/// binary length-prefixed `KEY\n<u64 LE len><bytes>\n` fields.
pub fn parse_native_datagram(raw: &[u8]) -> Result<ParsedJournalRecord, StorageError> {
    if raw.is_empty() {
        return Err(StorageError::MalformedRecord("empty native datagram"));
    }
    if raw.len() > MAX_DATAGRAM_BYTES {
        return Err(StorageError::MalformedRecord("native datagram too large"));
    }

    let mut offset = 0usize;
    let mut priority = Priority::Info;
    let mut message: Option<String> = None;
    let mut systemd_unit: Option<String> = None;
    let mut syslog_ident: Option<String> = None;
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut seen_any = false;

    while offset < raw.len() {
        if raw[offset] == b'\n' {
            offset += 1;
            continue;
        }
        let rest = &raw[offset..];
        let eq_pos = rest.iter().position(|&b| b == b'=');
        let nl_pos = rest.iter().position(|&b| b == b'\n');

        let (key_bytes, val_bytes, consumed) = match (eq_pos, nl_pos) {
            (Some(eq), nl) if nl.is_none_or(|n| eq < n) => {
                let end = nl.unwrap_or(rest.len());
                let consumed = if nl.is_some() { end + 1 } else { end };
                (&rest[..eq], &rest[eq + 1..end], consumed)
            }
            (_, Some(nl)) => {
                let key_bytes = &rest[..nl];
                let len_start = nl
                    .checked_add(1)
                    .ok_or(StorageError::MalformedRecord("length offset overflow"))?;
                let len_end = len_start
                    .checked_add(8)
                    .ok_or(StorageError::MalformedRecord("length header overflow"))?;
                let len_slice =
                    rest.get(len_start..len_end)
                        .ok_or(StorageError::MalformedRecord(
                            "truncated binary field length",
                        ))?;
                let mut len_buf = [0u8; 8];
                len_buf.copy_from_slice(len_slice);
                let payload_len_u64 = u64::from_le_bytes(len_buf);
                let payload_len = usize::try_from(payload_len_u64)
                    .map_err(|_| StorageError::MalformedRecord("binary field length overflow"))?;
                if payload_len > MAX_DATAGRAM_BYTES {
                    return Err(StorageError::MalformedRecord("binary field too large"));
                }
                let val_end = len_end
                    .checked_add(payload_len)
                    .ok_or(StorageError::MalformedRecord("binary field end overflow"))?;
                let val_bytes = rest
                    .get(len_end..val_end)
                    .ok_or(StorageError::MalformedRecord(
                        "truncated binary field value",
                    ))?;
                let consumed = if let Some(&trail) = rest.get(val_end) {
                    if trail != b'\n' {
                        return Err(StorageError::MalformedRecord(
                            "missing newline after binary field",
                        ));
                    }
                    val_end + 1
                } else {
                    val_end
                };
                (key_bytes, val_bytes, consumed)
            }
            (None, None) => {
                return Err(StorageError::MalformedRecord("incomplete native field"));
            }
        };
        offset += consumed;

        let key = std::str::from_utf8(key_bytes)
            .map_err(|_| StorageError::MalformedRecord("non-UTF-8 field key"))?;
        if !is_valid_field_key(key) {
            return Err(StorageError::MalformedRecord("invalid native field key"));
        }
        let val = std::str::from_utf8(val_bytes)
            .map_err(|_| StorageError::MalformedRecord("non-UTF-8 field value"))?;
        seen_any = true;

        match key {
            "MESSAGE" => message = Some(sanitize_text(val, MAX_ENTRY_MESSAGE_BYTES)),
            "PRIORITY" => {
                priority = Priority::parse(val.trim())
                    .ok_or(StorageError::MalformedRecord("invalid PRIORITY value"))?;
            }
            "_SYSTEMD_UNIT" => systemd_unit = Some(sanitize_text(val, MAX_FIELD_BYTES)),
            "SYSLOG_IDENTIFIER" => syslog_ident = Some(sanitize_text(val, MAX_FIELD_BYTES)),
            _ => {
                if fields.len() >= MAX_ENTRY_FIELDS {
                    return Err(StorageError::MalformedRecord("too many native fields"));
                }
                fields.push((key.to_string(), sanitize_text(val, MAX_FIELD_BYTES)));
            }
        }
    }

    if !seen_any {
        return Err(StorageError::MalformedRecord(
            "no fields in native datagram",
        ));
    }

    let unit = systemd_unit
        .or(syslog_ident)
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    Ok(ParsedJournalRecord {
        priority,
        unit,
        message: message.unwrap_or_default(),
        fields,
    })
}

fn is_rfc3164_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 16 {
        return false;
    }
    b[0..3].iter().all(u8::is_ascii_alphabetic)
        && b[3] == b' '
        && (b[4].is_ascii_digit() || b[4] == b' ')
        && b[5].is_ascii_digit()
        && b[6] == b' '
        && b[7].is_ascii_digit()
        && b[8].is_ascii_digit()
        && b[9] == b':'
        && b[10].is_ascii_digit()
        && b[11].is_ascii_digit()
        && b[12] == b':'
        && b[13].is_ascii_digit()
        && b[14].is_ascii_digit()
        && b[15] == b' '
}

fn is_syslog_tag_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/')
}

/// Parse an RFC 3164 syslog datagram with optional `<PRI>` header, timestamp,
/// and `TAG[PID]: ` prefix.
pub fn parse_syslog_datagram(raw: &[u8]) -> Result<ParsedJournalRecord, StorageError> {
    if raw.is_empty() {
        return Err(StorageError::MalformedRecord("empty syslog datagram"));
    }
    if raw.len() > MAX_DATAGRAM_BYTES {
        return Err(StorageError::MalformedRecord("syslog datagram too large"));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| StorageError::MalformedRecord("non-UTF-8 syslog datagram"))?
        .trim_end_matches(['\r', '\n']);
    if text.is_empty() {
        return Err(StorageError::MalformedRecord("blank syslog datagram"));
    }

    let (priority, facility, mut rest) = if let Some(after_lt) = text.strip_prefix('<') {
        let gt = after_lt
            .find('>')
            .ok_or(StorageError::MalformedRecord("unterminated syslog PRI"))?;
        if gt == 0 || gt > 3 {
            return Err(StorageError::MalformedRecord("invalid syslog PRI length"));
        }
        let pri_str = &after_lt[..gt];
        if !pri_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(StorageError::MalformedRecord("non-digit syslog PRI"));
        }
        let pri_val: u16 = pri_str
            .parse()
            .map_err(|_| StorageError::MalformedRecord("syslog PRI parse overflow"))?;
        if pri_val > 191 {
            return Err(StorageError::MalformedRecord("syslog PRI out of range"));
        }
        let sev = (pri_val & 0x07) as u8;
        let fac = (pri_val >> 3) as u8;
        let pri = Priority::from_u8(sev)
            .ok_or(StorageError::MalformedRecord("invalid syslog severity"))?;
        (pri, Some(fac), &after_lt[gt + 1..])
    } else {
        (Priority::Notice, None, text)
    };

    if is_rfc3164_timestamp(rest) {
        rest = &rest[16..];
    }

    let mut unit = "syslog".to_string();
    let mut fields = Vec::new();
    if let Some(fac) = facility {
        fields.push(("SYSLOG_FACILITY".to_string(), fac.to_string()));
    }

    if let Some(colon) = rest.find(':') {
        let prefix = &rest[..colon];
        let after_colon = rest[colon + 1..]
            .strip_prefix(' ')
            .unwrap_or(&rest[colon + 1..]);
        if let Some(bracket) = prefix.find('[')
            && let Some(pid_str) = prefix[bracket + 1..].strip_suffix(']')
        {
            let tag = &prefix[..bracket];
            if !tag.is_empty()
                && tag.bytes().all(is_syslog_tag_char)
                && !pid_str.is_empty()
                && pid_str.bytes().all(|b| b.is_ascii_digit())
            {
                unit = sanitize_text(tag, MAX_FIELD_BYTES);
                fields.push((
                    "SYSLOG_PID".to_string(),
                    sanitize_text(pid_str, MAX_FIELD_BYTES),
                ));
                rest = after_colon;
            }
        } else if !prefix.is_empty() && prefix.bytes().all(is_syslog_tag_char) {
            unit = sanitize_text(prefix, MAX_FIELD_BYTES);
            rest = after_colon;
        }
    }

    Ok(ParsedJournalRecord {
        priority,
        unit,
        message: sanitize_text(rest, MAX_ENTRY_MESSAGE_BYTES),
        fields,
    })
}

/// Encode one [`JournalEntry`] into a CRC-32 framed segment record.
pub fn encode_segment_record(entry: &JournalEntry) -> Result<Vec<u8>, StorageError> {
    if entry.fields.len() > MAX_ENTRY_FIELDS {
        return Err(StorageError::Journal(JournalError::TooManyFields));
    }
    let unit_bytes = entry.unit.as_bytes();
    let msg_bytes = entry.message.as_bytes();
    let unit_len = u16::try_from(unit_bytes.len())
        .map_err(|_| StorageError::MalformedRecord("unit exceeds u16 length"))?;
    let msg_len = u32::try_from(msg_bytes.len())
        .map_err(|_| StorageError::MalformedRecord("message exceeds u32 length"))?;
    let field_count = u16::try_from(entry.fields.len())
        .map_err(|_| StorageError::MalformedRecord("field count exceeds u16"))?;

    let mut payload = Vec::with_capacity(
        8 + 8 + 1 + 2 + unit_bytes.len() + 4 + msg_bytes.len() + 2 + entry.fields.len() * 16,
    );
    payload.extend_from_slice(&entry.seq.to_le_bytes());
    payload.extend_from_slice(&entry.timestamp_us.to_le_bytes());
    payload.push(entry.priority as u8);
    payload.extend_from_slice(&unit_len.to_le_bytes());
    payload.extend_from_slice(unit_bytes);
    payload.extend_from_slice(&msg_len.to_le_bytes());
    payload.extend_from_slice(msg_bytes);
    payload.extend_from_slice(&field_count.to_le_bytes());
    for (k, v) in &entry.fields {
        if !is_valid_field_key(k) {
            return Err(StorageError::Journal(JournalError::InvalidFieldKey));
        }
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let kl = u16::try_from(kb.len())
            .map_err(|_| StorageError::MalformedRecord("field key exceeds u16"))?;
        let vl = u16::try_from(vb.len())
            .map_err(|_| StorageError::MalformedRecord("field value exceeds u16"))?;
        payload.extend_from_slice(&kl.to_le_bytes());
        payload.extend_from_slice(kb);
        payload.extend_from_slice(&vl.to_le_bytes());
        payload.extend_from_slice(vb);
    }

    if payload.len() > MAX_PERSIST_RECORD_BYTES {
        return Err(StorageError::MalformedRecord("persisted record too large"));
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| StorageError::MalformedRecord("payload length exceeds u32"))?;
    let crc = crc32_ieee(&payload);

    let mut frame = Vec::with_capacity(RECORD_HEADER_BYTES + payload.len());
    frame.extend_from_slice(SEGMENT_MAGIC);
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&crc.to_le_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn take_slice<'a>(buf: &'a [u8], cur: &mut usize, n: usize) -> Result<&'a [u8], StorageError> {
    let end = cur
        .checked_add(n)
        .ok_or(StorageError::MalformedRecord("record cursor overflow"))?;
    let slice = buf
        .get(*cur..end)
        .ok_or(StorageError::MalformedRecord("truncated record payload"))?;
    *cur = end;
    Ok(slice)
}

fn decode_single_payload(payload: &[u8]) -> Result<JournalEntry, StorageError> {
    let mut pos = 0usize;

    let mut u64_buf = [0u8; 8];
    u64_buf.copy_from_slice(take_slice(payload, &mut pos, 8)?);
    let seq = u64::from_le_bytes(u64_buf);

    u64_buf.copy_from_slice(take_slice(payload, &mut pos, 8)?);
    let timestamp_us = u64::from_le_bytes(u64_buf);

    let pri_raw = take_slice(payload, &mut pos, 1)?[0];
    let priority = Priority::from_u8(pri_raw)
        .ok_or(StorageError::MalformedRecord("invalid persisted priority"))?;

    let mut u16_buf = [0u8; 2];
    u16_buf.copy_from_slice(take_slice(payload, &mut pos, 2)?);
    let unit_len = usize::from(u16::from_le_bytes(u16_buf));
    let unit = std::str::from_utf8(take_slice(payload, &mut pos, unit_len)?)
        .map_err(|_| StorageError::MalformedRecord("non-UTF-8 persisted unit"))?
        .to_string();

    let mut u32_buf = [0u8; 4];
    u32_buf.copy_from_slice(take_slice(payload, &mut pos, 4)?);
    let msg_len = usize::try_from(u32::from_le_bytes(u32_buf))
        .map_err(|_| StorageError::MalformedRecord("message length overflow"))?;
    let message = std::str::from_utf8(take_slice(payload, &mut pos, msg_len)?)
        .map_err(|_| StorageError::MalformedRecord("non-UTF-8 persisted message"))?
        .to_string();

    u16_buf.copy_from_slice(take_slice(payload, &mut pos, 2)?);
    let field_count = usize::from(u16::from_le_bytes(u16_buf));
    if field_count > MAX_ENTRY_FIELDS {
        return Err(StorageError::MalformedRecord(
            "persisted field count too high",
        ));
    }
    let mut fields = BTreeMap::new();
    for _ in 0..field_count {
        u16_buf.copy_from_slice(take_slice(payload, &mut pos, 2)?);
        let kl = usize::from(u16::from_le_bytes(u16_buf));
        let key = std::str::from_utf8(take_slice(payload, &mut pos, kl)?)
            .map_err(|_| StorageError::MalformedRecord("non-UTF-8 persisted field key"))?;
        if !is_valid_field_key(key) {
            return Err(StorageError::MalformedRecord("invalid persisted field key"));
        }
        u16_buf.copy_from_slice(take_slice(payload, &mut pos, 2)?);
        let vl = usize::from(u16::from_le_bytes(u16_buf));
        let val = std::str::from_utf8(take_slice(payload, &mut pos, vl)?)
            .map_err(|_| StorageError::MalformedRecord("non-UTF-8 persisted field value"))?;
        fields.insert(key.to_string(), val.to_string());
    }

    if pos != payload.len() {
        return Err(StorageError::MalformedRecord("trailing bytes in record"));
    }
    Ok(JournalEntry {
        seq,
        timestamp_us,
        priority,
        unit,
        message,
        fields,
    })
}

/// Decode all contiguous valid CRC-32 framed records from a segment buffer,
/// stopping at the first corrupt or truncated tail record.
#[must_use]
pub fn decode_segment_records(bytes: &[u8]) -> (Vec<JournalEntry>, usize) {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    let mut skipped = 0usize;

    while offset < bytes.len() {
        let Some(header) = bytes.get(offset..offset.saturating_add(RECORD_HEADER_BYTES)) else {
            skipped += 1;
            break;
        };
        if &header[0..4] != SEGMENT_MAGIC {
            skipped += 1;
            break;
        }
        let mut len_buf = [0u8; 4];
        len_buf.copy_from_slice(&header[4..8]);
        let Ok(payload_len) = usize::try_from(u32::from_le_bytes(len_buf)) else {
            skipped += 1;
            break;
        };
        if payload_len > MAX_PERSIST_RECORD_BYTES {
            skipped += 1;
            break;
        }
        let mut crc_buf = [0u8; 4];
        crc_buf.copy_from_slice(&header[8..12]);
        let expected_crc = u32::from_le_bytes(crc_buf);
        let Some(payload_start) = offset.checked_add(RECORD_HEADER_BYTES) else {
            skipped += 1;
            break;
        };
        let Some(payload_end) = payload_start.checked_add(payload_len) else {
            skipped += 1;
            break;
        };
        let Some(payload) = bytes.get(payload_start..payload_end) else {
            skipped += 1;
            break;
        };
        if crc32_ieee(payload) != expected_crc {
            skipped += 1;
            break;
        }
        match decode_single_payload(payload) {
            Ok(entry) => {
                entries.push(entry);
                offset = payload_end;
            }
            Err(_) => {
                skipped += 1;
                break;
            }
        }
    }
    (entries, skipped)
}

fn parse_segment_id(file_name: &str) -> Option<u64> {
    let hex = file_name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn reject_symlink(path: &Path, label: &'static str) -> Result<Option<fs::Metadata>, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::UnsafePath(label));
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(StorageError::Io(err)),
    }
}

fn create_secure_dir(dir: &Path) -> Result<(), StorageError> {
    if let Some(meta) = reject_symlink(dir, "directory path is a symlink")? {
        if !meta.is_dir() {
            return Err(StorageError::UnsafePath("storage path is not a directory"));
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o750);
        builder.create(dir)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StorageError::UnsafePath(
            "storage dir failed post-create check",
        ));
    }
    Ok(())
}

/// Bounded append-only file-backed segment store with atomic rotation.
#[derive(Debug)]
pub struct SegmentStore {
    dir: PathBuf,
    max_segment_bytes: u64,
    max_segments: usize,
    active_bytes: u64,
    next_segment_id: u64,
    segments: Vec<(u64, PathBuf)>,
}

impl SegmentStore {
    /// Open or create a hardened append-only segment directory.
    pub fn open(
        dir: PathBuf,
        max_segment_bytes: u64,
        max_segments: usize,
    ) -> Result<Self, StorageError> {
        if max_segment_bytes == 0 || max_segment_bytes > MAX_SEGMENT_BYTES_LIMIT {
            return Err(StorageError::InvalidConfig(
                "max_segment_bytes out of bounds",
            ));
        }
        if max_segments > MAX_ROTATED_SEGMENTS {
            return Err(StorageError::InvalidConfig("max_segments out of bounds"));
        }
        create_secure_dir(&dir)?;

        let mut segments = Vec::new();
        let mut max_id = 0u64;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && let Some(id) = parse_segment_id(name)
            {
                max_id = max_id.max(id);
                segments.push((id, path));
            }
        }
        segments.sort_by_key(|(id, _)| *id);

        let active_path = dir.join(ACTIVE_SEGMENT_NAME);
        let active_bytes = match reject_symlink(&active_path, "active segment is a symlink")? {
            Some(meta) if meta.is_file() => meta.len(),
            Some(_) => {
                return Err(StorageError::UnsafePath(
                    "active segment is not a regular file",
                ));
            }
            None => 0,
        };

        Ok(Self {
            dir,
            max_segment_bytes,
            max_segments,
            active_bytes,
            next_segment_id: max_id.saturating_add(1),
            segments,
        })
    }

    /// Reload all persisted rotated segments and the active segment into `ring`
    /// in chronological order, returning the number of corrupt/skipped records.
    pub fn load_into(&self, ring: &mut JournalRing) -> Result<usize, StorageError> {
        let mut skipped = 0usize;
        let max_read = self.max_segment_bytes.saturating_mul(2);
        for (_, path) in &self.segments {
            skipped = skipped.saturating_add(self.load_file_into(path, ring, max_read)?);
        }
        let active_path = self.dir.join(ACTIVE_SEGMENT_NAME);
        skipped = skipped.saturating_add(self.load_file_into(&active_path, ring, max_read)?);
        Ok(skipped)
    }

    fn load_file_into(
        &self,
        path: &Path,
        ring: &mut JournalRing,
        max_read: u64,
    ) -> Result<usize, StorageError> {
        let Some(meta) = reject_symlink(path, "segment file is a symlink")? else {
            return Ok(0);
        };
        if !meta.is_file() {
            return Err(StorageError::UnsafePath(
                "segment path is not a regular file",
            ));
        }
        if meta.len() > max_read {
            return Err(StorageError::MalformedRecord(
                "segment file exceeds size cap",
            ));
        }
        let bytes = fs::read(path)?;
        let (entries, mut skipped) = decode_segment_records(&bytes);
        for entry in entries {
            if ring.restore_entry(entry).is_err() {
                skipped = skipped.saturating_add(1);
            }
        }
        Ok(skipped)
    }

    /// Append one entry to the active segment file, rotating atomically if the
    /// configured segment byte budget would be exceeded.
    pub fn append(&mut self, entry: &JournalEntry) -> Result<(), StorageError> {
        let encoded = encode_segment_record(entry)?;
        let rec_len = u64::try_from(encoded.len())
            .map_err(|_| StorageError::MalformedRecord("encoded length overflow"))?;
        if self.active_bytes > 0
            && self.active_bytes.saturating_add(rec_len) > self.max_segment_bytes
        {
            self.rotate()?;
        }
        let active_path = self.dir.join(ACTIVE_SEGMENT_NAME);
        if let Some(meta) = reject_symlink(&active_path, "active segment is a symlink")?
            && !meta.is_file()
        {
            return Err(StorageError::UnsafePath(
                "active segment is not a regular file",
            ));
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o640);
        }
        let mut file: File = opts.open(&active_path)?;
        file.write_all(&encoded)?;
        file.flush()?;
        file.sync_data()?;
        self.active_bytes = self.active_bytes.saturating_add(rec_len);
        Ok(())
    }

    /// Atomically seal the active segment file under a monotonic segment ID and
    /// prune historical segments beyond `max_segments`.
    pub fn rotate(&mut self) -> Result<(), StorageError> {
        let active_path = self.dir.join(ACTIVE_SEGMENT_NAME);
        let Some(meta) = reject_symlink(&active_path, "active segment is a symlink")? else {
            self.active_bytes = 0;
            return Ok(());
        };
        if !meta.is_file() {
            return Err(StorageError::UnsafePath(
                "active segment is not a regular file",
            ));
        }
        if meta.len() == 0 {
            self.active_bytes = 0;
            return Ok(());
        }
        if self.max_segments == 0 {
            fs::remove_file(&active_path)?;
            self.active_bytes = 0;
            return Ok(());
        }
        let seg_id = self.next_segment_id;
        self.next_segment_id = self.next_segment_id.saturating_add(1);
        let sealed_path = self
            .dir
            .join(format!("{SEGMENT_PREFIX}{seg_id:016x}{SEGMENT_SUFFIX}"));
        fs::rename(&active_path, &sealed_path)?;
        self.segments.push((seg_id, sealed_path));
        self.active_bytes = 0;
        self.prune_old_segments()?;
        Ok(())
    }

    fn prune_old_segments(&mut self) -> Result<(), StorageError> {
        while self.segments.len() > self.max_segments {
            let (_, oldest) = self.segments.remove(0);
            if reject_symlink(&oldest, "rotated segment is a symlink")?.is_some() {
                fs::remove_file(&oldest)?;
            }
        }
        Ok(())
    }

    /// Number of sealed rotated segments currently present on disk.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }
}

/// Output encoding requested on the query IPC stream socket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum QueryFormat {
    /// Human-readable one-line text output (`<seq> <ts> <pri> <unit>: <msg>`).
    #[default]
    Short,
    /// Newline-delimited RFC 8259 JSON objects.
    Json,
}

/// Parsed query filter accepted over the query IPC socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalQuery {
    /// Exact unit filter when specified.
    pub unit: Option<String>,
    /// Maximum severity (`<= max_priority`).
    pub priority: Priority,
    /// Return only entries with `seq > since_seq`.
    pub since_seq: u64,
    /// Maximum number of entries to emit.
    pub limit: usize,
    /// Optional substring filter matched against message or unit.
    pub grep: Option<String>,
    /// Return entries newest-first when `true`.
    pub reverse: bool,
    /// Output format (`short` or `json`).
    pub format: QueryFormat,
}

impl Default for JournalQuery {
    fn default() -> Self {
        Self {
            unit: None,
            priority: Priority::Debug,
            since_seq: 0,
            limit: DEFAULT_QUERY_LIMIT,
            grep: None,
            reverse: false,
            format: QueryFormat::Short,
        }
    }
}

fn parse_bool_str(val: &str) -> Result<bool, StorageError> {
    match val {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(StorageError::MalformedRecord("invalid boolean value")),
    }
}

fn apply_query_kv(query: &mut JournalQuery, key: &str, val: &str) -> Result<(), StorageError> {
    match key {
        "unit" => {
            let clean = sanitize_text(val, MAX_FIELD_BYTES);
            query.unit = if clean.is_empty() { None } else { Some(clean) };
        }
        "priority" => {
            query.priority = Priority::parse(val)
                .ok_or(StorageError::MalformedRecord("invalid query priority"))?;
        }
        "since_seq" => {
            query.since_seq = val
                .parse::<u64>()
                .map_err(|_| StorageError::MalformedRecord("invalid since_seq"))?;
        }
        "limit" => {
            let parsed = val
                .parse::<usize>()
                .map_err(|_| StorageError::MalformedRecord("invalid limit"))?;
            query.limit = parsed.min(MAX_JOURNAL_ENTRIES);
        }
        "grep" => {
            let clean = sanitize_text(val, MAX_FIELD_BYTES);
            query.grep = if clean.is_empty() { None } else { Some(clean) };
        }
        "reverse" => {
            query.reverse = parse_bool_str(val)?;
        }
        "format" => {
            query.format = match val {
                "short" => QueryFormat::Short,
                "json" => QueryFormat::Json,
                _ => return Err(StorageError::MalformedRecord("invalid query format")),
            };
        }
        _ => return Err(StorageError::MalformedRecord("unknown query field")),
    }
    Ok(())
}

fn parse_json_string(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Result<String, StorageError> {
    if chars.next() != Some('"') {
        return Err(StorageError::MalformedRecord("expected JSON string quote"));
    }
    let mut out = String::new();
    for ch in chars.by_ref() {
        match ch {
            '"' => return Ok(out),
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('b') => out.push('\x08'),
                Some('f') => out.push('\x0c'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                _ => return Err(StorageError::MalformedRecord("unsupported JSON escape")),
            },
            c if (c as u32) < 0x20 => {
                return Err(StorageError::MalformedRecord(
                    "unescaped control in JSON string",
                ));
            }
            c => {
                if out.len() >= MAX_FIELD_BYTES {
                    return Err(StorageError::MalformedRecord("JSON string too long"));
                }
                out.push(c);
            }
        }
    }
    Err(StorageError::MalformedRecord("unterminated JSON string"))
}

fn skip_ws(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
        chars.next();
    }
}

fn parse_query_json(input: &str) -> Result<JournalQuery, StorageError> {
    let mut query = JournalQuery::default();
    let mut chars = input.chars().peekable();
    skip_ws(&mut chars);
    if chars.next() != Some('{') {
        return Err(StorageError::MalformedRecord("expected '{'"));
    }
    skip_ws(&mut chars);
    if chars.peek() == Some(&'}') {
        chars.next();
        skip_ws(&mut chars);
        if chars.peek().is_some() {
            return Err(StorageError::MalformedRecord("trailing bytes after JSON"));
        }
        return Ok(query);
    }

    loop {
        skip_ws(&mut chars);
        let key = parse_json_string(&mut chars)?;
        skip_ws(&mut chars);
        if chars.next() != Some(':') {
            return Err(StorageError::MalformedRecord("expected ':' in JSON object"));
        }
        skip_ws(&mut chars);
        let val = match chars.peek().copied() {
            Some('"') => parse_json_string(&mut chars)?,
            Some(c) if c.is_ascii_digit() || c.is_ascii_alphabetic() => {
                let mut token = String::new();
                while let Some(&nc) = chars.peek() {
                    if nc == ',' || nc == '}' || nc.is_ascii_whitespace() {
                        break;
                    }
                    token.push(nc);
                    chars.next();
                }
                token
            }
            _ => return Err(StorageError::MalformedRecord("invalid JSON value")),
        };
        apply_query_kv(&mut query, &key, &val)?;
        skip_ws(&mut chars);
        match chars.next() {
            Some(',') => {}
            Some('}') => break,
            _ => return Err(StorageError::MalformedRecord("expected ',' or '}' in JSON")),
        }
    }
    skip_ws(&mut chars);
    if chars.peek().is_some() {
        return Err(StorageError::MalformedRecord("trailing bytes after JSON"));
    }
    Ok(query)
}

/// Parse a bounded query request in either flat JSON object or `key=value` form.
pub fn parse_query_request(raw: &str) -> Result<JournalQuery, StorageError> {
    if raw.len() > MAX_QUERY_REQUEST_BYTES {
        return Err(StorageError::MalformedRecord("query request too large"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(JournalQuery::default());
    }
    if trimmed.starts_with('{') {
        return parse_query_json(trimmed);
    }
    let mut query = JournalQuery::default();
    for pair in trimmed.split(|c: char| c.is_ascii_whitespace() || c == '&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair
            .split_once('=')
            .ok_or(StorageError::MalformedRecord("expected key=value pair"))?;
        apply_query_kv(&mut query, k, v)?;
    }
    Ok(query)
}

fn push_json_escaped(out: &mut String, raw: &str) {
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Render one entry in compact RFC 8259 JSON format.
#[must_use]
pub fn format_entry_json(entry: &JournalEntry) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"seq\":{},\"timestamp_us\":{},\"priority\":{},\"unit\":",
        entry.seq, entry.timestamp_us, entry.priority as u8
    );
    push_json_escaped(&mut out, &entry.unit);
    out.push_str(",\"message\":");
    push_json_escaped(&mut out, &entry.message);
    out.push_str(",\"fields\":{");
    for (idx, (k, v)) in entry.fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, k);
        out.push(':');
        push_json_escaped(&mut out, v);
    }
    out.push_str("}}");
    out
}

/// Render one entry in short `journalctl`-compatible text format.
#[must_use]
pub fn format_entry_short(entry: &JournalEntry) -> String {
    format!(
        "{} {} {} {}: {}",
        entry.seq,
        entry.timestamp_us,
        entry.priority.as_syslog_name(),
        entry.unit,
        entry.message
    )
}

/// Execute `query` across all rotated and active entries in `ring` and format
/// the response payload.
#[must_use]
pub fn execute_query(ring: &JournalRing, query: &JournalQuery) -> String {
    let mut matched: Vec<&JournalEntry> = ring
        .all_entries()
        .filter(|e| e.seq > query.since_seq)
        .filter(|e| e.priority <= query.priority)
        .filter(|e| query.unit.as_deref().is_none_or(|u| e.unit == u))
        .filter(|e| {
            query
                .grep
                .as_deref()
                .is_none_or(|g| e.message.contains(g) || e.unit.contains(g))
        })
        .collect();

    if query.reverse {
        matched.reverse();
    }
    matched.truncate(query.limit);

    let mut out = String::new();
    for entry in matched {
        match query.format {
            QueryFormat::Short => out.push_str(&format_entry_short(entry)),
            QueryFormat::Json => out.push_str(&format_entry_json(entry)),
        }
        out.push('\n');
    }
    out
}

/// Current monotonic-style wall clock timestamp in microseconds.
#[must_use]
pub fn now_timestamp_us() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_micros()).unwrap_or(u64::MAX)
}

/// Validate a Unix domain socket path for length, NUL bytes, absoluteness, and
/// absence of `..` traversal components.
pub fn validate_socket_path(path: &Path) -> Result<(), StorageError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.is_empty() {
        return Err(StorageError::UnsafePath("socket path is empty"));
    }
    if raw.contains('\0') {
        return Err(StorageError::UnsafePath("socket path contains NUL"));
    }
    if raw.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(StorageError::UnsafePath(
            "socket path exceeds sun_path limit",
        ));
    }
    if !path.is_absolute() {
        return Err(StorageError::UnsafePath("socket path must be absolute"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(StorageError::UnsafePath("socket path contains '..'"));
    }
    Ok(())
}

#[cfg(unix)]
pub use unix_daemon::{
    DaemonConfig, DaemonStats, JournalDaemonHandle, bind_unix_datagram, bind_unix_listener,
    prepare_unix_socket,
};

#[cfg(unix)]
mod unix_daemon {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use crate::{JournalRing, MAX_JOURNAL_BYTES, MAX_JOURNAL_ENTRIES, MAX_ROTATED_SEGMENTS};

    use super::{
        DEFAULT_MAX_SEGMENT_BYTES, DEFAULT_POLL_TIMEOUT, DEFAULT_SOCKET_TIMEOUT,
        MAX_CONCURRENT_QUERY_CLIENTS, MAX_DATAGRAM_BYTES, MAX_QUERY_REQUEST_BYTES, SegmentStore,
        StorageError, create_secure_dir, execute_query, now_timestamp_us, parse_native_datagram,
        parse_query_request, parse_syslog_datagram, reject_symlink, validate_socket_path,
    };

    /// Runtime configuration for the `elysian-journald` daemon.
    #[derive(Clone, Debug)]
    pub struct DaemonConfig {
        /// Optional native journal Unix datagram socket path.
        pub journal_socket: Option<PathBuf>,
        /// Optional RFC 3164 syslog Unix datagram socket path.
        pub syslog_socket: Option<PathBuf>,
        /// Optional query IPC Unix stream socket path.
        pub query_socket: Option<PathBuf>,
        /// Optional directory for append-only persisted segment files.
        pub storage_dir: Option<PathBuf>,
        /// Maximum active entries retained in [`JournalRing`].
        pub max_entries: usize,
        /// Maximum aggregate payload bytes retained in [`JournalRing`].
        pub max_bytes: usize,
        /// Maximum rotated segments retained in memory and on disk.
        pub max_segments: usize,
        /// Maximum byte size per on-disk segment file before rotation.
        pub max_segment_bytes: u64,
        /// Read/write timeout applied to accepted query clients.
        pub io_timeout: Duration,
    }

    impl Default for DaemonConfig {
        fn default() -> Self {
            Self {
                journal_socket: None,
                syslog_socket: None,
                query_socket: None,
                storage_dir: None,
                max_entries: MAX_JOURNAL_ENTRIES,
                max_bytes: MAX_JOURNAL_BYTES,
                max_segments: MAX_ROTATED_SEGMENTS,
                max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
                io_timeout: DEFAULT_SOCKET_TIMEOUT,
            }
        }
    }

    /// Runtime counters reported when the daemon stops.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct DaemonStats {
        /// Valid native datagrams ingested.
        pub native_ingested: u64,
        /// Valid syslog datagrams ingested.
        pub syslog_ingested: u64,
        /// Malformed or oversized datagrams rejected.
        pub rejected_datagrams: u64,
        /// Query IPC requests served.
        pub queries_served: u64,
        /// Corrupt/skipped records encountered during startup reload.
        pub reloaded_skipped: usize,
        /// Active ring entries at shutdown.
        pub active_entries: usize,
        /// Next sequence number at shutdown.
        pub next_seq: u64,
    }

    struct SharedState {
        ring: JournalRing,
        store: Option<SegmentStore>,
    }

    impl SharedState {
        fn ingest(&mut self, parsed: super::ParsedJournalRecord) -> Result<u64, StorageError> {
            let ts = now_timestamp_us();
            let field_refs: Vec<(&str, &str)> = parsed
                .fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let seq = self.ring.append(
                ts,
                parsed.priority,
                &parsed.unit,
                &parsed.message,
                &field_refs,
            )?;
            if let (Some(store), Some(entry)) = (self.store.as_mut(), self.ring.latest_entry()) {
                store.append(entry)?;
            }
            Ok(seq)
        }
    }

    struct ActiveClientGuard(Arc<AtomicUsize>);

    impl Drop for ActiveClientGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Harden the parent directory and existing target path before binding a
    /// Unix domain socket. Rejects symlinks, non-socket targets, and
    /// world-accessible parent directories.
    pub fn prepare_unix_socket(path: &Path) -> Result<(), StorageError> {
        validate_socket_path(path)?;
        let parent = path.parent().ok_or(StorageError::UnsafePath(
            "socket path has no parent directory",
        ))?;
        create_secure_dir(parent)?;
        let parent_meta = fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(StorageError::UnsafePath(
                "socket parent is not a real directory",
            ));
        }
        if parent_meta.permissions().mode() & 0o007 != 0 {
            return Err(StorageError::UnsafePath(
                "socket parent directory is world-accessible",
            ));
        }
        if let Some(meta) = reject_symlink(path, "socket path is a symlink")? {
            if !meta.file_type().is_socket() {
                return Err(StorageError::UnsafePath(
                    "existing path at socket location is not a socket",
                ));
            }
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Bind a hardened Unix datagram socket with bounded read timeout and mode.
    pub fn bind_unix_datagram(
        path: &Path,
        read_timeout: Duration,
        mode: u32,
    ) -> Result<UnixDatagram, StorageError> {
        prepare_unix_socket(path)?;
        let sock = UnixDatagram::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        sock.set_read_timeout(Some(read_timeout))?;
        Ok(sock)
    }

    /// Bind a hardened non-blocking Unix stream listener with explicit mode.
    pub fn bind_unix_listener(path: &Path, mode: u32) -> Result<UnixListener, StorageError> {
        prepare_unix_socket(path)?;
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    fn read_bounded_line(stream: &mut UnixStream) -> Result<String, StorageError> {
        let mut buf = Vec::with_capacity(256);
        let mut limited = Read::take(
            &mut *stream,
            (MAX_QUERY_REQUEST_BYTES as u64).saturating_add(1),
        );
        let mut byte = [0u8; 1];
        loop {
            match limited.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    buf.push(byte[0]);
                    if buf.len() > MAX_QUERY_REQUEST_BYTES {
                        return Err(StorageError::MalformedRecord("query request too large"));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(StorageError::Io(err)),
            }
        }
        let line = std::str::from_utf8(&buf)
            .map_err(|_| StorageError::MalformedRecord("non-UTF-8 query request"))?;
        Ok(line.to_string())
    }

    fn handle_query_client(
        mut stream: UnixStream,
        state: Arc<Mutex<SharedState>>,
        io_timeout: Duration,
        queries_served: Arc<AtomicU64>,
    ) {
        let _ = stream.set_read_timeout(Some(io_timeout));
        let _ = stream.set_write_timeout(Some(io_timeout));
        let response = match read_bounded_line(&mut stream) {
            Ok(line) => match parse_query_request(&line) {
                Ok(query) => {
                    let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    queries_served.fetch_add(1, Ordering::Relaxed);
                    execute_query(&guard.ring, &query)
                }
                Err(err) => format!("ERROR {err}\n"),
            },
            Err(err) => format!("ERROR {err}\n"),
        };
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    }

    fn remove_socket_if_safe(path: &Path) {
        if let Ok(Some(meta)) = reject_symlink(path, "socket path is a symlink")
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(path);
        }
    }

    /// Handle to a running `elysian-journald` daemon instance.
    pub struct JournalDaemonHandle {
        shutdown: Arc<AtomicBool>,
        native_ingested: Arc<AtomicU64>,
        syslog_ingested: Arc<AtomicU64>,
        rejected_datagrams: Arc<AtomicU64>,
        queries_served: Arc<AtomicU64>,
        reloaded_skipped: usize,
        state: Arc<Mutex<SharedState>>,
        bound_sockets: Vec<PathBuf>,
        threads: Vec<thread::JoinHandle<()>>,
    }

    impl JournalDaemonHandle {
        /// Open storage, reload persisted records, bind all configured sockets
        /// synchronously, and spawn listener threads.
        pub fn spawn(config: DaemonConfig) -> Result<Self, StorageError> {
            let mut ring =
                JournalRing::new(config.max_entries, config.max_bytes, config.max_segments)?;
            let mut reloaded_skipped = 0usize;
            let store = if let Some(dir) = config.storage_dir.clone() {
                let s = SegmentStore::open(dir, config.max_segment_bytes, config.max_segments)?;
                reloaded_skipped = s.load_into(&mut ring)?;
                Some(s)
            } else {
                None
            };

            let mut bound_sockets = Vec::new();
            let native_sock = if let Some(path) = config.journal_socket.clone() {
                let sock = bind_unix_datagram(&path, DEFAULT_POLL_TIMEOUT, 0o660)?;
                bound_sockets.push(path);
                Some(sock)
            } else {
                None
            };
            let syslog_sock = if let Some(path) = config.syslog_socket.clone() {
                let sock = bind_unix_datagram(&path, DEFAULT_POLL_TIMEOUT, 0o660)?;
                bound_sockets.push(path);
                Some(sock)
            } else {
                None
            };
            let query_listener = if let Some(path) = config.query_socket.clone() {
                let listener = bind_unix_listener(&path, 0o660)?;
                bound_sockets.push(path);
                Some(listener)
            } else {
                None
            };

            let shutdown = Arc::new(AtomicBool::new(false));
            let native_ingested = Arc::new(AtomicU64::new(0));
            let syslog_ingested = Arc::new(AtomicU64::new(0));
            let rejected_datagrams = Arc::new(AtomicU64::new(0));
            let queries_served = Arc::new(AtomicU64::new(0));
            let state = Arc::new(Mutex::new(SharedState { ring, store }));
            let mut threads = Vec::new();

            if let Some(sock) = native_sock {
                let stop = Arc::clone(&shutdown);
                let st = Arc::clone(&state);
                let ok_cnt = Arc::clone(&native_ingested);
                let bad_cnt = Arc::clone(&rejected_datagrams);
                threads.push(thread::spawn(move || {
                    let mut buf = vec![0u8; MAX_DATAGRAM_BYTES + 1];
                    while !stop.load(Ordering::Acquire) {
                        match sock.recv(&mut buf) {
                            Ok(n) if n <= MAX_DATAGRAM_BYTES => {
                                match parse_native_datagram(&buf[..n]) {
                                    Ok(rec) => {
                                        let mut guard =
                                            st.lock().unwrap_or_else(|e| e.into_inner());
                                        if guard.ingest(rec).is_ok() {
                                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                                        } else {
                                            bad_cnt.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    Err(_) => {
                                        bad_cnt.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            Ok(_) => {
                                bad_cnt.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    io::ErrorKind::WouldBlock
                                        | io::ErrorKind::TimedOut
                                        | io::ErrorKind::Interrupted
                                ) => {}
                            Err(_) => break,
                        }
                    }
                }));
            }

            if let Some(sock) = syslog_sock {
                let stop = Arc::clone(&shutdown);
                let st = Arc::clone(&state);
                let ok_cnt = Arc::clone(&syslog_ingested);
                let bad_cnt = Arc::clone(&rejected_datagrams);
                threads.push(thread::spawn(move || {
                    let mut buf = vec![0u8; MAX_DATAGRAM_BYTES + 1];
                    while !stop.load(Ordering::Acquire) {
                        match sock.recv(&mut buf) {
                            Ok(n) if n <= MAX_DATAGRAM_BYTES => {
                                match parse_syslog_datagram(&buf[..n]) {
                                    Ok(rec) => {
                                        let mut guard =
                                            st.lock().unwrap_or_else(|e| e.into_inner());
                                        if guard.ingest(rec).is_ok() {
                                            ok_cnt.fetch_add(1, Ordering::Relaxed);
                                        } else {
                                            bad_cnt.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    Err(_) => {
                                        bad_cnt.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            Ok(_) => {
                                bad_cnt.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    io::ErrorKind::WouldBlock
                                        | io::ErrorKind::TimedOut
                                        | io::ErrorKind::Interrupted
                                ) => {}
                            Err(_) => break,
                        }
                    }
                }));
            }

            if let Some(listener) = query_listener {
                let stop = Arc::clone(&shutdown);
                let st = Arc::clone(&state);
                let q_cnt = Arc::clone(&queries_served);
                let io_timeout = config.io_timeout;
                threads.push(thread::spawn(move || {
                    let in_flight = Arc::new(AtomicUsize::new(0));
                    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
                    while !stop.load(Ordering::Acquire) {
                        workers.retain(|h| !h.is_finished());
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                let prev = in_flight.fetch_add(1, Ordering::AcqRel);
                                if prev >= MAX_CONCURRENT_QUERY_CLIENTS {
                                    in_flight.fetch_sub(1, Ordering::AcqRel);
                                    let _ = stream.set_write_timeout(Some(io_timeout));
                                    let _ = stream.write_all(b"ERROR server busy\n");
                                    continue;
                                }
                                let guard_ctr = ActiveClientGuard(Arc::clone(&in_flight));
                                let st_c = Arc::clone(&st);
                                let q_c = Arc::clone(&q_cnt);
                                workers.push(thread::spawn(move || {
                                    let _guard = guard_ctr;
                                    handle_query_client(stream, st_c, io_timeout, q_c);
                                }));
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(20));
                            }
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                            Err(_) => break,
                        }
                    }
                    for worker in workers {
                        let _ = worker.join();
                    }
                }));
            }

            Ok(Self {
                shutdown,
                native_ingested,
                syslog_ingested,
                rejected_datagrams,
                queries_served,
                reloaded_skipped,
                state,
                bound_sockets,
                threads,
            })
        }

        /// Signal all listener loops to exit cooperatively.
        pub fn stop(&self) {
            self.shutdown.store(true, Ordering::Release);
        }

        /// Snapshot current daemon counters without stopping.
        #[must_use]
        pub fn stats(&self) -> DaemonStats {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            DaemonStats {
                native_ingested: self.native_ingested.load(Ordering::Relaxed),
                syslog_ingested: self.syslog_ingested.load(Ordering::Relaxed),
                rejected_datagrams: self.rejected_datagrams.load(Ordering::Relaxed),
                queries_served: self.queries_served.load(Ordering::Relaxed),
                reloaded_skipped: self.reloaded_skipped,
                active_entries: guard.ring.active_len(),
                next_seq: guard.ring.next_seq(),
            }
        }

        /// Stop all threads, wait for clean shutdown, remove bound socket
        /// files safely, and return final statistics.
        pub fn join(mut self) -> DaemonStats {
            self.stop();
            for handle in self.threads.drain(..) {
                let _ = handle.join();
            }
            for path in self.bound_sockets.drain(..) {
                remove_socket_if_safe(&path);
            }
            self.stats()
        }
    }
}
