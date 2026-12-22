//! Bounded A/V ring buffer and overflow-safe resampler cursor.

use crate::MediaError;

/// Maximum supported audio sample rate (384 kHz).
pub const MAX_SAMPLE_RATE_HZ: u32 = 384_000;

/// Fixed-capacity FIFO ring buffer with explicit overrun/underrun accounting.
#[derive(Debug, Clone)]
pub struct BoundedAvRing<T: Copy, const CAP: usize> {
    slots: [Option<T>; CAP],
    head: usize,
    tail: usize,
    len: usize,
    /// Count of pushes rejected because the buffer was full.
    pub overruns: u64,
    /// Count of pops attempted while empty.
    pub underruns: u64,
}

impl<T: Copy, const CAP: usize> Default for BoundedAvRing<T, CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const CAP: usize> BoundedAvRing<T, CAP> {
    /// Construct an empty bounded ring buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; CAP],
            head: 0,
            tail: 0,
            len: 0,
            overruns: 0,
            underruns: 0,
        }
    }

    /// Current occupied item count (`0..=CAP`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no items are currently queued.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the ring buffer is at full capacity.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len == CAP
    }

    /// Next write cursor (`0..CAP`, or `0` when `CAP == 0`).
    #[must_use]
    pub const fn head(&self) -> usize {
        self.head
    }

    /// Next read cursor (`0..CAP`, or `0` when `CAP == 0`).
    #[must_use]
    pub const fn tail(&self) -> usize {
        self.tail
    }

    /// Push one item without overwriting existing entries.
    pub fn push(&mut self, item: T) -> Result<(), MediaError> {
        if CAP == 0 || self.len >= CAP {
            self.overruns = self.overruns.saturating_add(1);
            return Err(MediaError::Full);
        }
        self.slots[self.head] = Some(item);
        self.head = (self.head + 1) % CAP;
        self.len += 1;
        Ok(())
    }

    /// Pop the oldest item, if present.
    pub fn pop(&mut self) -> Option<T> {
        if CAP == 0 || self.len == 0 {
            self.underruns = self.underruns.saturating_add(1);
            return None;
        }
        let item = self.slots[self.tail].take();
        self.tail = (self.tail + 1) % CAP;
        self.len -= 1;
        item
    }

    /// Clear all items and reset cursors to zero.
    pub fn clear(&mut self) {
        let mut i = 0;
        while i < CAP {
            self.slots[i] = None;
            i += 1;
        }
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    /// Check internal index conservation invariant.
    #[must_use]
    pub const fn invariants_hold(&self) -> bool {
        if CAP == 0 {
            return self.head == 0 && self.tail == 0 && self.len == 0;
        }
        if self.len > CAP || self.head >= CAP || self.tail >= CAP {
            return false;
        }
        let expected_head = (self.tail + self.len) % CAP;
        expected_head == self.head
    }
}

/// Overflow-safe rational sample-rate conversion cursor (`src_rate -> dst_rate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResampleCursor {
    src_rate_hz: u32,
    dst_rate_hz: u32,
    dst_index: u64,
}

impl ResampleCursor {
    /// Construct a validated resampler cursor.
    pub fn new(src_rate_hz: u32, dst_rate_hz: u32) -> Result<Self, MediaError> {
        if src_rate_hz == 0
            || dst_rate_hz == 0
            || src_rate_hz > MAX_SAMPLE_RATE_HZ
            || dst_rate_hz > MAX_SAMPLE_RATE_HZ
        {
            return Err(MediaError::InvalidSampleRate);
        }
        Ok(Self {
            src_rate_hz,
            dst_rate_hz,
            dst_index: 0,
        })
    }

    /// Compute the next source frame index, strictly bounded to `0..src_len`.
    pub fn next_src_index(&mut self, src_len: usize) -> Result<usize, MediaError> {
        if src_len == 0 {
            return Err(MediaError::EmptySource);
        }
        let num = u128::from(self.dst_index)
            .checked_mul(u128::from(self.src_rate_hz))
            .ok_or(MediaError::Overflow)?;
        let raw = num / u128::from(self.dst_rate_hz);
        let bounded = raw % (src_len as u128);
        self.dst_index = self.dst_index.saturating_add(1);
        Ok(bounded as usize)
    }

    /// Reset output cursor to zero.
    pub fn reset(&mut self) {
        self.dst_index = 0;
    }
}
