//! Pure-safe bounded `sd_journal_*` structured ring-buffer client.

use std::collections::{BTreeMap, VecDeque};

use crate::ClientError;

/// Maximum journal entries retained in a single [`JournalClient`] ring (`CWE-400`).
pub const MAX_JOURNAL_ENTRIES: usize = 256;
/// Maximum structured fields allowed per journal entry (`CWE-400`).
pub const MAX_JOURNAL_FIELDS: usize = 64;
/// Maximum byte length allowed for any single journal field value (`CWE-400`).
pub const MAX_JOURNAL_FIELD_BYTES: usize = 4_096;

/// Syslog / `sd_journal` priority level (`0` = emerg .. `7` = debug).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum JournalPriority {
    /// System unusable (`LOG_EMERG`).
    Emerg = 0,
    /// Action must be taken immediately (`LOG_ALERT`).
    Alert = 1,
    /// Critical conditions (`LOG_CRIT`).
    Crit = 2,
    /// Error conditions (`LOG_ERR`).
    Err = 3,
    /// Warning conditions (`LOG_WARNING`).
    Warning = 4,
    /// Normal but significant condition (`LOG_NOTICE`).
    Notice = 5,
    /// Informational (`LOG_INFO`).
    Info = 6,
    /// Debug-level message (`LOG_DEBUG`).
    Debug = 7,
}

impl JournalPriority {
    /// Converts a raw syslog priority integer (`0..=7`).
    #[must_use]
    pub const fn from_i32(p: i32) -> Option<Self> {
        match p {
            0 => Some(Self::Emerg),
            1 => Some(Self::Alert),
            2 => Some(Self::Crit),
            3 => Some(Self::Err),
            4 => Some(Self::Warning),
            5 => Some(Self::Notice),
            6 => Some(Self::Info),
            7 => Some(Self::Debug),
            _ => None,
        }
    }
}

/// Validates a journal structured field name (`[A-Z0-9_]+`, non-empty, <= 64 bytes).
#[must_use]
pub fn is_valid_journal_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// One validated structured journal entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    /// Monotonic sequence cursor.
    pub seq: u64,
    /// Priority level.
    pub priority: JournalPriority,
    /// Structured `KEY=VALUE` fields.
    pub fields: BTreeMap<String, String>,
}

/// Bounded in-memory `sd_journal_*` client supporting append, seek, next, and `get_data`.
#[derive(Clone, Debug, Default)]
pub struct JournalClient {
    entries: VecDeque<JournalEntry>,
    cursor: Option<usize>,
    next_seq: u64,
}

impl JournalClient {
    /// Creates an empty journal client.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            cursor: None,
            next_seq: 1,
        }
    }

    /// Appends a plain message matching `sd_journal_print(priority, message)`.
    pub fn print(&mut self, priority: JournalPriority, message: &str) -> Result<u64, ClientError> {
        let mut fields = BTreeMap::new();
        fields.insert("MESSAGE".to_owned(), message.to_owned());
        fields.insert("PRIORITY".to_owned(), (priority as u8).to_string());
        self.send_fields(priority, fields)
    }

    /// Appends a structured `KEY=VALUE` entry, evicting oldest when full.
    pub fn send_fields(
        &mut self,
        priority: JournalPriority,
        fields: BTreeMap<String, String>,
    ) -> Result<u64, ClientError> {
        if fields.len() > MAX_JOURNAL_FIELDS {
            return Err(ClientError::LimitExceeded(
                "journal entry exceeds MAX_JOURNAL_FIELDS",
            ));
        }
        for (k, v) in &fields {
            if !is_valid_journal_key(k) {
                return Err(ClientError::InvalidInput("invalid journal field key"));
            }
            if v.len() > MAX_JOURNAL_FIELD_BYTES {
                return Err(ClientError::LimitExceeded(
                    "journal field value exceeds MAX_JOURNAL_FIELD_BYTES",
                ));
            }
            if v.as_bytes().contains(&0) {
                return Err(ClientError::InvalidInput("NUL byte in journal value"));
            }
        }
        if self.entries.len() >= MAX_JOURNAL_ENTRIES {
            self.entries.pop_front();
            if let Some(idx) = self.cursor {
                self.cursor = idx.checked_sub(1);
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.entries.push_back(JournalEntry {
            seq,
            priority,
            fields,
        });
        Ok(seq)
    }

    /// Advances the read cursor by one entry (`sd_journal_next`).
    pub fn next_entry(&mut self) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let next = match self.cursor {
            None => 0,
            Some(i) => i + 1,
        };
        if next < self.entries.len() {
            self.cursor = Some(next);
            true
        } else {
            false
        }
    }

    /// Moves the read cursor backward by one entry (`sd_journal_previous`).
    pub fn previous_entry(&mut self) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        match self.cursor {
            Some(i) if i > 0 => {
                self.cursor = Some(i - 1);
                true
            }
            _ => false,
        }
    }

    /// Advances the read cursor by up to `skip` entries (`sd_journal_next_skip`).
    pub fn next_skip(&mut self, skip: u64) -> usize {
        let mut moved = 0usize;
        for _ in 0..skip {
            if self.next_entry() {
                moved += 1;
            } else {
                break;
            }
        }
        moved
    }

    /// Moves the read cursor backward by up to `skip` entries (`sd_journal_previous_skip`).
    pub fn previous_skip(&mut self, skip: u64) -> usize {
        let mut moved = 0usize;
        for _ in 0..skip {
            if self.previous_entry() {
                moved += 1;
            } else {
                break;
            }
        }
        moved
    }

    /// Moves the read cursor before the oldest entry (`sd_journal_seek_head`).
    pub fn seek_head(&mut self) {
        self.cursor = None;
    }

    /// Moves the read cursor to the newest entry (`sd_journal_seek_tail`).
    pub fn seek_tail(&mut self) {
        self.cursor = self.entries.len().checked_sub(1);
    }

    /// Reads `field` from the entry at the current cursor (`sd_journal_get_data`).
    #[must_use]
    pub fn get_data(&self, field: &str) -> Option<&str> {
        let idx = self.cursor?;
        let entry = self.entries.get(idx)?;
        entry.fields.get(field).map(String::as_str)
    }

    /// Returns the `index`-th `(key, value)` pair at the current cursor.
    #[must_use]
    pub fn current_field_at(&self, index: usize) -> Option<(&str, &str)> {
        let idx = self.cursor?;
        let entry = self.entries.get(idx)?;
        entry
            .fields
            .iter()
            .nth(index)
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Returns the sequence cursor of the current entry, if positioned.
    #[must_use]
    pub fn current_seq(&self) -> Option<u64> {
        let idx = self.cursor?;
        self.entries.get(idx).map(|e| e.seq)
    }

    /// Returns the number of retained entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when zero entries are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
