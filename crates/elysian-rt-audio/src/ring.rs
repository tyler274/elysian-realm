//! Wait-free single-producer single-consumer (SPSC) audio ring buffer.

use alloc::vec::Vec;

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicUsize, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicUsize, Ordering};

use crate::AudioError;

/// Maximum allowed power-of-two capacity in samples (`65_536`).
pub const MAX_RING_CAPACITY: usize = 65_536;

/// Pure scalar count of readable samples matching Verus and Kani models.
#[inline]
#[must_use]
pub const fn ring_available_read(head: usize, tail: usize, cap: usize) -> usize {
    if cap == 0 {
        return 0;
    }
    let diff = head.wrapping_sub(tail);
    if diff > cap { cap } else { diff }
}

/// Pure scalar count of writable free slots matching Verus and Kani models.
#[inline]
#[must_use]
pub const fn ring_available_write(head: usize, tail: usize, cap: usize) -> usize {
    let used = ring_available_read(head, tail, cap);
    cap.saturating_sub(used)
}

/// Wait-free, zero-`unsafe` SPSC audio sample ring buffer.
///
/// Uses atomic slot storage (`AtomicI32`) so the entire crate remains
/// `#![forbid(unsafe_code)]` while preserving wait-free SPSC progress.
pub struct SpscAudioRing {
    slots: Vec<AtomicI32Compat>,
    cap: usize,
    mask: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
}

#[cfg(not(all(test, loom)))]
use core::sync::atomic::AtomicI32 as AtomicI32Compat;
#[cfg(all(test, loom))]
use loom::sync::atomic::AtomicI32 as AtomicI32Compat;

impl SpscAudioRing {
    /// Allocates a new power-of-two SPSC ring buffer (`2..=MAX_RING_CAPACITY`).
    pub fn new(capacity: usize) -> Result<Self, AudioError> {
        if !(2..=MAX_RING_CAPACITY).contains(&capacity) || !capacity.is_power_of_two() {
            return Err(AudioError::InvalidCapacity);
        }
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(AtomicI32Compat::new(0));
        }
        Ok(Self {
            slots,
            cap: capacity,
            mask: capacity - 1,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        })
    }

    /// Returns the ring capacity in samples.
    #[inline]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.cap
    }

    /// Returns the current number of queued readable samples.
    #[must_use]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        ring_available_read(head, tail, self.cap)
    }

    /// Returns `true` when no samples are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pushes one sample without blocking (producer thread only).
    pub fn push(&self, sample: i32) -> Result<(), AudioError> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if ring_available_write(head, tail, self.cap) == 0 {
            return Err(AudioError::BufferFull);
        }
        self.slots[head & self.mask].store(sample, Ordering::Release);
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Pops one sample without blocking (consumer thread only).
    pub fn pop(&self) -> Result<i32, AudioError> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if ring_available_read(head, tail, self.cap) == 0 {
            return Err(AudioError::BufferEmpty);
        }
        let sample = self.slots[tail & self.mask].load(Ordering::Acquire);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(sample)
    }

    /// Pushes as many samples as fit without blocking and returns the count written.
    pub fn push_block(&self, samples: &[i32]) -> usize {
        let mut written = 0usize;
        for &s in samples {
            if self.push(s).is_err() {
                break;
            }
            written += 1;
        }
        written
    }

    /// Pops up to `out.len()` samples without blocking and returns the count read.
    pub fn pop_block(&self, out: &mut [i32]) -> usize {
        let mut read = 0usize;
        for slot in out.iter_mut() {
            match self.pop() {
                Ok(s) => {
                    *slot = s;
                    read += 1;
                }
                Err(_) => break,
            }
        }
        read
    }

    /// Drains all currently queued samples without blocking.
    pub fn clear(&self) {
        while self.pop().is_ok() {}
    }
}
