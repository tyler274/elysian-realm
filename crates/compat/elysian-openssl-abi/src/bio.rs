//! Pure-Rust bounded `BIO` memory buffer state machine (`BIO_s_mem`-modeled).

use std::collections::VecDeque;

use crate::BIO_MAX_BUFFER_BYTES;

/// Lifecycle state of a [`BioMemBuf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioState {
    /// Open for allowed read/write operations.
    Open,
    /// Producer signaled EOF; buffered bytes may still be drained.
    Eof,
    /// Closed; no further reads or writes permitted.
    Closed,
}

/// Errors produced by [`BioMemBuf`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioError {
    /// Requested capacity is zero or exceeds [`BIO_MAX_BUFFER_BYTES`].
    InvalidCapacity,
    /// Buffer does not have enough free capacity to accept the write.
    CapacityExceeded,
    /// Operation attempted on a read-only buffer.
    ReadOnly,
    /// Operation attempted after EOF was signaled.
    Eof,
    /// Operation attempted on a closed buffer.
    Closed,
    /// Non-blocking read attempted with no buffered bytes available.
    RetryNeeded,
}

/// Bounded pure-Rust FIFO memory buffer modeling OpenSSL `BIO_s_mem`.
#[derive(Clone, Debug)]
pub struct BioMemBuf {
    data: VecDeque<u8>,
    max_capacity: usize,
    read_only: bool,
    state: BioState,
    total_read: u64,
    total_written: u64,
}

impl BioMemBuf {
    /// Creates a writable memory BIO with capacity bounded by
    /// [`BIO_MAX_BUFFER_BYTES`].
    pub fn new(max_capacity: usize) -> Result<Self, BioError> {
        if !(1..=BIO_MAX_BUFFER_BYTES).contains(&max_capacity) {
            return Err(BioError::InvalidCapacity);
        }
        Ok(Self {
            data: VecDeque::new(),
            max_capacity,
            read_only: false,
            state: BioState::Open,
            total_read: 0,
            total_written: 0,
        })
    }

    /// Creates a read-only memory BIO initialized with `seed` bytes.
    pub fn new_read_only(seed: &[u8]) -> Result<Self, BioError> {
        if seed.len() > BIO_MAX_BUFFER_BYTES {
            return Err(BioError::CapacityExceeded);
        }
        let mut data = VecDeque::with_capacity(seed.len());
        data.extend(seed.iter().copied());
        Ok(Self {
            data,
            max_capacity: seed.len().max(1),
            read_only: true,
            state: BioState::Eof,
            total_read: 0,
            total_written: seed.len() as u64,
        })
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> BioState {
        self.state
    }

    /// Returns the configured maximum buffer size in bytes.
    #[must_use]
    pub const fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    /// Returns queued readable bytes.
    #[must_use]
    pub fn available_read(&self) -> usize {
        self.data.len()
    }

    /// Returns remaining writable space in bytes (`0` when read-only or not open).
    #[must_use]
    pub fn available_write(&self) -> usize {
        if self.read_only || self.state != BioState::Open {
            return 0;
        }
        self.max_capacity.saturating_sub(self.data.len())
    }

    /// Returns total bytes read since creation or last reset.
    #[must_use]
    pub const fn total_read(&self) -> u64 {
        self.total_read
    }

    /// Returns total bytes written since creation or last reset.
    #[must_use]
    pub const fn total_written(&self) -> u64 {
        self.total_written
    }

    /// Appends `src` atomically if enough free capacity remains.
    pub fn write(&mut self, src: &[u8]) -> Result<usize, BioError> {
        match self.state {
            BioState::Closed => return Err(BioError::Closed),
            BioState::Eof => return Err(BioError::Eof),
            BioState::Open => {}
        }
        if self.read_only {
            return Err(BioError::ReadOnly);
        }
        if src.len() > self.available_write() {
            return Err(BioError::CapacityExceeded);
        }
        self.data.extend(src.iter().copied());
        self.total_written = self.total_written.saturating_add(src.len() as u64);
        Ok(src.len())
    }

    /// Reads up to `dst.len()` bytes from the front of the buffer.
    pub fn read(&mut self, dst: &mut [u8]) -> Result<usize, BioError> {
        if self.state == BioState::Closed {
            return Err(BioError::Closed);
        }
        if dst.is_empty() {
            return Ok(0);
        }
        if self.data.is_empty() {
            return match self.state {
                BioState::Eof => Ok(0),
                BioState::Open => Err(BioError::RetryNeeded),
                BioState::Closed => Err(BioError::Closed),
            };
        }
        let count = dst.len().min(self.data.len());
        for slot in dst.iter_mut().take(count) {
            if let Some(b) = self.data.pop_front() {
                *slot = b;
            }
        }
        self.total_read = self.total_read.saturating_add(count as u64);
        Ok(count)
    }

    /// Copies up to `dst.len()` buffered bytes without consuming them.
    pub fn peek(&self, dst: &mut [u8]) -> Result<usize, BioError> {
        if self.state == BioState::Closed {
            return Err(BioError::Closed);
        }
        let count = dst.len().min(self.data.len());
        for (slot, &b) in dst.iter_mut().zip(self.data.iter()).take(count) {
            *slot = b;
        }
        Ok(count)
    }

    /// Signals EOF so no more writes are accepted while buffered bytes drain.
    pub fn set_eof(&mut self) {
        if self.state == BioState::Open {
            self.state = BioState::Eof;
        }
    }

    /// Drops buffered bytes and transitions to [`BioState::Closed`].
    pub fn close(&mut self) {
        self.data.clear();
        self.state = BioState::Closed;
    }

    /// Clears buffered bytes and counters on a writable open/EOF BIO.
    pub fn reset(&mut self) -> Result<(), BioError> {
        if self.state == BioState::Closed {
            return Err(BioError::Closed);
        }
        if self.read_only {
            return Err(BioError::ReadOnly);
        }
        self.data.clear();
        self.state = BioState::Open;
        self.total_read = 0;
        self.total_written = 0;
        Ok(())
    }
}
