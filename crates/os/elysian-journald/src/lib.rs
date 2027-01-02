//! Clean-room pure-safe structured append-only journal ring with bounded
//! retention, rotation, severity filtering, and control-byte sanitization.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

#[cfg(kani)]
mod kani_proofs;

pub mod storage;

/// Maximum live entries retained across the active ring.
pub const MAX_JOURNAL_ENTRIES: usize = 4_096;

/// Maximum aggregate payload bytes retained across active and rotated entries.
pub const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum byte length of one sanitized message.
pub const MAX_ENTRY_MESSAGE_BYTES: usize = 4_096;

/// Maximum number of structured key-value fields attached to one entry.
pub const MAX_ENTRY_FIELDS: usize = 32;

/// Maximum byte length of one structured field value.
pub const MAX_FIELD_BYTES: usize = 256;

/// Maximum number of rotated historical segments retained.
pub const MAX_ROTATED_SEGMENTS: usize = 16;

/// Syslog-compatible severity levels (`0` most severe, `7` debug).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Priority {
    /// System is unusable.
    Emergency = 0,
    /// Immediate action required.
    Alert = 1,
    /// Critical condition.
    Critical = 2,
    /// Error condition.
    Error = 3,
    /// Warning condition.
    Warning = 4,
    /// Normal but significant condition.
    Notice = 5,
    /// Informational message.
    Info = 6,
    /// Debug-level message.
    Debug = 7,
}

impl Priority {
    /// Convert a raw numeric severity (`0..=7`).
    #[must_use]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Emergency),
            1 => Some(Self::Alert),
            2 => Some(Self::Critical),
            3 => Some(Self::Error),
            4 => Some(Self::Warning),
            5 => Some(Self::Notice),
            6 => Some(Self::Info),
            7 => Some(Self::Debug),
            _ => None,
        }
    }

    /// Return the lowercase syslog severity name.
    #[must_use]
    pub const fn as_syslog_name(self) -> &'static str {
        match self {
            Self::Emergency => "emerg",
            Self::Alert => "alert",
            Self::Critical => "crit",
            Self::Error => "err",
            Self::Warning => "warning",
            Self::Notice => "notice",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    /// Parse a severity from a numeric digit (`0..=7`) or syslog name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        if let Ok(val) = raw.parse::<u8>() {
            return Self::from_u8(val);
        }
        match raw.to_ascii_lowercase().as_str() {
            "emerg" | "emergency" => Some(Self::Emergency),
            "alert" => Some(Self::Alert),
            "crit" | "critical" => Some(Self::Critical),
            "err" | "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warning),
            "notice" => Some(Self::Notice),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }
}

/// Errors returned by [`JournalRing`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JournalError {
    /// Too many structured fields on a single entry.
    TooManyFields,
    /// Structured field key contains illegal characters or is empty.
    InvalidFieldKey,
    /// Ring capacity configuration is zero or exceeds hard limits.
    InvalidConfig(&'static str),
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyFields => write!(f, "too many journal fields (max {MAX_ENTRY_FIELDS})"),
            Self::InvalidFieldKey => write!(f, "invalid journal field key"),
            Self::InvalidConfig(r) => write!(f, "invalid journal config: {r}"),
        }
    }
}

impl std::error::Error for JournalError {}

/// One structured journal record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalEntry {
    /// Monotonic sequence number assigned on append.
    pub seq: u64,
    /// Monotonic timestamp in microseconds.
    pub timestamp_us: u64,
    /// Severity level.
    pub priority: Priority,
    /// Originating unit name (sanitized).
    pub unit: String,
    /// Sanitized message text.
    pub message: String,
    /// Sanitized structured metadata fields.
    pub fields: BTreeMap<String, String>,
}

impl JournalEntry {
    /// Approximate retained byte footprint used for budget accounting.
    #[must_use]
    pub fn byte_size(&self) -> usize {
        let mut total = self.unit.len().saturating_add(self.message.len());
        for (k, v) in &self.fields {
            total = total.saturating_add(k.len()).saturating_add(v.len());
        }
        total
    }
}

/// Pure retention check helper for formal verification.
#[must_use]
pub const fn within_retention(
    entries: usize,
    max_entries: usize,
    bytes: usize,
    max_bytes: usize,
) -> bool {
    entries <= max_entries && bytes <= max_bytes
}

/// Strip C0/DEL control bytes and truncate to `cap` bytes on a UTF-8 boundary.
#[must_use]
pub fn sanitize_text(raw: &str, cap: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(cap));
    for ch in raw.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            continue;
        }
        if out.len().saturating_add(ch.len_utf8()) > cap {
            break;
        }
        out.push(ch);
    }
    out
}

/// Validate a structured field key (`[A-Z0-9_]+`, 1..=64 bytes).
#[must_use]
pub fn is_valid_field_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Bounded append-only structured journal ring with rotation.
#[derive(Clone, Debug)]
pub struct JournalRing {
    max_entries: usize,
    max_bytes: usize,
    max_segments: usize,
    next_seq: u64,
    active_bytes: usize,
    active: VecDeque<JournalEntry>,
    rotated: VecDeque<Vec<JournalEntry>>,
    rotated_bytes: usize,
}

impl JournalRing {
    /// Create a new bounded journal ring.
    pub fn new(
        max_entries: usize,
        max_bytes: usize,
        max_segments: usize,
    ) -> Result<Self, JournalError> {
        if max_entries == 0 || max_entries > MAX_JOURNAL_ENTRIES {
            return Err(JournalError::InvalidConfig("max_entries out of bounds"));
        }
        if max_bytes == 0 || max_bytes > MAX_JOURNAL_BYTES {
            return Err(JournalError::InvalidConfig("max_bytes out of bounds"));
        }
        if max_segments > MAX_ROTATED_SEGMENTS {
            return Err(JournalError::InvalidConfig("max_segments out of bounds"));
        }
        Ok(Self {
            max_entries,
            max_bytes,
            max_segments,
            next_seq: 1,
            active_bytes: 0,
            active: VecDeque::new(),
            rotated: VecDeque::new(),
            rotated_bytes: 0,
        })
    }

    /// Append one structured record, enforcing retention bounds and rotating
    /// the active segment if needed.
    pub fn append(
        &mut self,
        timestamp_us: u64,
        priority: Priority,
        unit: &str,
        message: &str,
        fields: &[(&str, &str)],
    ) -> Result<u64, JournalError> {
        if fields.len() > MAX_ENTRY_FIELDS {
            return Err(JournalError::TooManyFields);
        }
        let mut clean_fields = BTreeMap::new();
        for &(k, v) in fields {
            if !is_valid_field_key(k) {
                return Err(JournalError::InvalidFieldKey);
            }
            clean_fields.insert(k.to_string(), sanitize_text(v, MAX_FIELD_BYTES));
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let entry = JournalEntry {
            seq,
            timestamp_us,
            priority,
            unit: sanitize_text(unit, MAX_FIELD_BYTES),
            message: sanitize_text(message, MAX_ENTRY_MESSAGE_BYTES),
            fields: clean_fields,
        };
        self.push_entry(entry);
        Ok(seq)
    }

    /// Restore a persisted record while preserving its original sequence number
    /// and timestamp, sanitizing all strings and enforcing retention bounds.
    pub fn restore_entry(&mut self, entry: JournalEntry) -> Result<(), JournalError> {
        if entry.fields.len() > MAX_ENTRY_FIELDS {
            return Err(JournalError::TooManyFields);
        }
        let mut clean_fields = BTreeMap::new();
        for (k, v) in &entry.fields {
            if !is_valid_field_key(k) {
                return Err(JournalError::InvalidFieldKey);
            }
            clean_fields.insert(k.clone(), sanitize_text(v, MAX_FIELD_BYTES));
        }
        let clean = JournalEntry {
            seq: entry.seq,
            timestamp_us: entry.timestamp_us,
            priority: entry.priority,
            unit: sanitize_text(&entry.unit, MAX_FIELD_BYTES),
            message: sanitize_text(&entry.message, MAX_ENTRY_MESSAGE_BYTES),
            fields: clean_fields,
        };
        self.next_seq = self.next_seq.max(clean.seq.saturating_add(1));
        self.push_entry(clean);
        Ok(())
    }

    fn push_entry(&mut self, entry: JournalEntry) {
        let sz = entry.byte_size();
        if self.active.len() >= self.max_entries
            || self.active_bytes.saturating_add(sz) > self.max_bytes
        {
            self.rotate();
        }
        while self.active.len() >= self.max_entries
            || (self.active_bytes.saturating_add(sz) > self.max_bytes && !self.active.is_empty())
        {
            if let Some(old) = self.active.pop_front() {
                self.active_bytes = self.active_bytes.saturating_sub(old.byte_size());
            }
        }
        if sz <= self.max_bytes {
            self.active_bytes = self.active_bytes.saturating_add(sz);
            self.active.push_back(entry);
        }
        self.enforce_total_byte_budget();
    }

    /// Rotate the active segment into the bounded historical archive.
    pub fn rotate(&mut self) {
        if self.active.is_empty() {
            return;
        }
        let seg: Vec<JournalEntry> = self.active.drain(..).collect();
        let seg_bytes = self.active_bytes;
        self.active_bytes = 0;
        if self.max_segments == 0 {
            return;
        }
        while self.rotated.len() >= self.max_segments {
            if let Some(dropped) = self.rotated.pop_front() {
                let b: usize = dropped.iter().map(JournalEntry::byte_size).sum();
                self.rotated_bytes = self.rotated_bytes.saturating_sub(b);
            }
        }
        self.rotated_bytes = self.rotated_bytes.saturating_add(seg_bytes);
        self.rotated.push_back(seg);
        self.enforce_total_byte_budget();
    }

    fn enforce_total_byte_budget(&mut self) {
        while self.total_bytes() > self.max_bytes && !self.rotated.is_empty() {
            if let Some(dropped) = self.rotated.pop_front() {
                let b: usize = dropped.iter().map(JournalEntry::byte_size).sum();
                self.rotated_bytes = self.rotated_bytes.saturating_sub(b);
            }
        }
    }

    /// Total active entry count.
    #[must_use]
    pub fn active_len(&self) -> usize {
        self.active.len()
    }

    /// Number of retained rotated segments.
    #[must_use]
    pub fn rotated_segments(&self) -> usize {
        self.rotated.len()
    }

    /// Aggregate retained payload bytes across active and rotated segments.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.active_bytes.saturating_add(self.rotated_bytes)
    }

    /// Next sequence number that will be assigned on append.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Retrieve the most recently appended active entry, if any.
    #[must_use]
    pub fn latest_entry(&self) -> Option<&JournalEntry> {
        self.active.back()
    }

    /// Iterate over all retained entries from oldest rotated segment through
    /// the active ring in append order.
    pub fn all_entries(&self) -> impl Iterator<Item = &JournalEntry> {
        self.rotated.iter().flatten().chain(self.active.iter())
    }

    /// Query active entries filtered by maximum priority (`<= max_priority`)
    /// and optional unit name.
    #[must_use]
    pub fn query(&self, max_priority: Priority, unit: Option<&str>) -> Vec<&JournalEntry> {
        self.active
            .iter()
            .filter(|e| e.priority <= max_priority)
            .filter(|e| unit.is_none_or(|u| e.unit == u))
            .collect()
    }
}
