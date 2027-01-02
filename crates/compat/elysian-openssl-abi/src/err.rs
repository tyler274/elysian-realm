//! Pure-Rust bounded `ERR_` error queue ring (`ERR_RING_CAPACITY = 64`).

use crate::ERR_RING_CAPACITY;

/// Packed error code mask covering the 24-bit reason field.
pub const ERR_REASON_MASK: u32 = 0x00FF_FFFF;

/// Single packed error entry mirroring OpenSSL `ERR_put_error` metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrEntry {
    /// Packed `(lib << 24) | (reason & 0x00FF_FFFF)` error code.
    pub code: u32,
    /// Optional line number reported at the error origin.
    pub line: u32,
}

impl ErrEntry {
    /// Empty sentinel slot used to initialize the fixed-size ring.
    pub const EMPTY: Self = Self { code: 0, line: 0 };
}

/// Packs an 8-bit library code and 24-bit reason code into one `u32`.
#[must_use]
pub const fn pack_error_code(lib: u8, reason: u32) -> u32 {
    ((lib as u32) << 24) | (reason & ERR_REASON_MASK)
}

/// Extracts the 8-bit library code from a packed error code.
#[must_use]
pub const fn unpack_error_lib(code: u32) -> u8 {
    (code >> 24) as u8
}

/// Extracts the 24-bit reason code from a packed error code.
#[must_use]
pub const fn unpack_error_reason(code: u32) -> u32 {
    code & ERR_REASON_MASK
}

/// Fixed-capacity heap-free FIFO error ring (`ERR_RING_CAPACITY = 64`).
#[derive(Clone, Debug)]
pub struct ErrRing {
    entries: [ErrEntry; ERR_RING_CAPACITY],
    head: usize,
    len: usize,
    dropped: u64,
}

impl Default for ErrRing {
    fn default() -> Self {
        Self::new()
    }
}

impl ErrRing {
    /// Creates an empty error ring.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [ErrEntry::EMPTY; ERR_RING_CAPACITY],
            head: 0,
            len: 0,
            dropped: 0,
        }
    }

    /// Returns the number of queued errors.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no errors are queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when the ring is at capacity.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == ERR_RING_CAPACITY
    }

    /// Returns how many oldest entries were evicted due to capacity saturation.
    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// Appends an error entry, evicting the oldest entry if the ring is full.
    pub fn push_error(&mut self, lib: u8, reason: u32, line: u32) {
        let entry = ErrEntry {
            code: pack_error_code(lib, reason),
            line,
        };
        if self.len == ERR_RING_CAPACITY {
            self.entries[self.head] = entry;
            self.head = (self.head + 1) % ERR_RING_CAPACITY;
            self.dropped = self.dropped.saturating_add(1);
        } else {
            let tail = (self.head + self.len) % ERR_RING_CAPACITY;
            self.entries[tail] = entry;
            self.len += 1;
        }
    }

    /// Pops and returns the oldest queued error (`ERR_get_error` semantics).
    pub fn pop_error(&mut self) -> Option<ErrEntry> {
        if self.len == 0 {
            return None;
        }
        let entry = self.entries[self.head];
        self.entries[self.head] = ErrEntry::EMPTY;
        self.head = (self.head + 1) % ERR_RING_CAPACITY;
        self.len -= 1;
        Some(entry)
    }

    /// Peeks at the oldest queued error without removing it (`ERR_peek_error`).
    #[must_use]
    pub const fn peek_error(&self) -> Option<ErrEntry> {
        if self.len == 0 {
            return None;
        }
        Some(self.entries[self.head])
    }

    /// Peeks at the most recently pushed error (`ERR_peek_last_error`).
    #[must_use]
    pub const fn peek_last_error(&self) -> Option<ErrEntry> {
        if self.len == 0 {
            return None;
        }
        let last = (self.head + self.len - 1) % ERR_RING_CAPACITY;
        Some(self.entries[last])
    }

    /// Clears all queued errors (`ERR_clear_error`).
    pub fn clear(&mut self) {
        self.entries = [ErrEntry::EMPTY; ERR_RING_CAPACITY];
        self.head = 0;
        self.len = 0;
    }
}
