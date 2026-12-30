//! Bounded uevent monitor fan-out and lock-free absorbing fault latch.

use std::collections::{BTreeMap, VecDeque};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::UdevError;
use crate::uevent::Uevent;

/// Maximum number of simultaneous monitor subscribers.
pub const MAX_SUBSCRIBERS: usize = 64;
/// Maximum queued events retained per monitor subscriber.
pub const MAX_SUBSCRIBER_QUEUE: usize = 128;

/// Bit mask for the monotonic sequence number in `AtomicUdevLatch`.
pub const LATCH_SEQ_MASK: u64 = (1u64 << 48) - 1;
/// Bit flag marking the daemon/monitor as running.
pub const LATCH_RUNNING_BIT: u64 = 1u64 << 62;
/// Absorbing fault bit; once set it is never cleared.
pub const LATCH_FAULT_BIT: u64 = 1u64 << 63;

/// Single-word lock-free state latch packing `(seq, running, fault)`.
pub struct AtomicUdevLatch {
    word: AtomicU64,
}

impl AtomicUdevLatch {
    /// Creates a new idle, non-faulted latch.
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Creates a new idle, non-faulted latch (Loom variant).
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns `(seq, running, faulted)` snapshot.
    pub fn snapshot(&self) -> (u64, bool, bool) {
        let w = self.word.load(Ordering::Acquire);
        (
            w & LATCH_SEQ_MASK,
            (w & LATCH_RUNNING_BIT) != 0,
            (w & LATCH_FAULT_BIT) != 0,
        )
    }

    /// Marks the daemon as running and bumps `seq` unless faulted.
    pub fn start(&self) -> Result<u64, UdevError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & LATCH_FAULT_BIT) != 0 {
                return Err(UdevError::Faulted);
            }
            let next_seq = (cur & LATCH_SEQ_MASK).saturating_add(1).min(LATCH_SEQ_MASK);
            let next = (cur & !LATCH_SEQ_MASK) | LATCH_RUNNING_BIT | next_seq;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_seq),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently sets the absorbing fault bit and clears running state.
    pub fn fault(&self) -> u64 {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur | LATCH_FAULT_BIT) & !LATCH_RUNNING_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next & LATCH_SEQ_MASK,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Advances the published sequence counter unless permanently faulted.
    pub fn advance_seq(&self) -> Result<u64, UdevError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & LATCH_FAULT_BIT) != 0 {
                return Err(UdevError::Faulted);
            }
            let next_seq = (cur & LATCH_SEQ_MASK).saturating_add(1).min(LATCH_SEQ_MASK);
            let next = (cur & !LATCH_SEQ_MASK) | next_seq;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_seq),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Returns `true` when the absorbing fault bit is set.
    pub fn is_faulted(&self) -> bool {
        (self.word.load(Ordering::Acquire) & LATCH_FAULT_BIT) != 0
    }
}

impl Default for AtomicUdevLatch {
    fn default() -> Self {
        Self::new()
    }
}

/// Filter applied to a monitor subscription.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MonitorFilter {
    /// Allowed `(subsystem, optional devtype)` pairs (empty matches all).
    pub subsystem_devtype: Vec<(String, Option<String>)>,
    /// Allowed tags (empty matches all; otherwise any match suffices).
    pub tags: Vec<String>,
}

impl MonitorFilter {
    /// Returns `true` if `event` satisfies this filter.
    pub fn matches(&self, event: &Uevent) -> bool {
        let sub_ok = if self.subsystem_devtype.is_empty() {
            true
        } else {
            self.subsystem_devtype.iter().any(|(sub, dt)| {
                sub == &event.subsystem
                    && match dt {
                        Some(want) => event.devtype.as_deref() == Some(want.as_str()),
                        None => true,
                    }
            })
        };
        let tag_ok = if self.tags.is_empty() {
            true
        } else {
            self.tags
                .iter()
                .any(|t| event.tags.iter().any(|et| et == t))
        };
        sub_ok && tag_ok
    }

    /// Clears all match criteria.
    pub fn clear(&mut self) {
        self.subsystem_devtype.clear();
        self.tags.clear();
    }
}

/// State of one bounded monitor subscriber.
#[derive(Clone, Debug)]
pub struct MonitorSubscription {
    /// Unique monotonic subscriber identifier.
    pub id: u64,
    /// Active filter criteria.
    pub filter: MonitorFilter,
    /// Bounded FIFO event queue.
    pub queue: VecDeque<Uevent>,
    /// Count of events dropped due to queue saturation.
    pub dropped_events: u64,
}

/// Bounded fan-out hub distributing validated uevents to active subscribers.
#[derive(Clone, Debug, Default)]
pub struct UdevMonitorHub {
    next_id: u64,
    subscribers: BTreeMap<u64, MonitorSubscription>,
}

impl UdevMonitorHub {
    /// Creates an empty monitor hub.
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            subscribers: BTreeMap::new(),
        }
    }

    /// Registers a new subscriber, failing closed at `MAX_SUBSCRIBERS`.
    pub fn subscribe(&mut self, filter: MonitorFilter) -> Result<u64, UdevError> {
        if self.subscribers.len() >= MAX_SUBSCRIBERS {
            return Err(UdevError::LimitExceeded("too many monitor subscribers"));
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.subscribers.insert(
            id,
            MonitorSubscription {
                id,
                filter,
                queue: VecDeque::new(),
                dropped_events: 0,
            },
        );
        Ok(id)
    }

    /// Removes a subscriber by ID.
    pub fn unsubscribe(&mut self, id: u64) -> Result<(), UdevError> {
        self.subscribers
            .remove(&id)
            .map(|_| ())
            .ok_or(UdevError::InvalidSubscriber)
    }

    /// Replaces a subscriber's active filter.
    pub fn set_filter(&mut self, id: u64, filter: MonitorFilter) -> Result<(), UdevError> {
        let sub = self
            .subscribers
            .get_mut(&id)
            .ok_or(UdevError::InvalidSubscriber)?;
        sub.filter = filter;
        Ok(())
    }

    /// Publishes an event to every matching subscriber without blocking.
    /// Returns `(delivered_count, dropped_count)`.
    pub fn publish(&mut self, event: &Uevent) -> (usize, usize) {
        let mut delivered = 0usize;
        let mut dropped = 0usize;
        for sub in self.subscribers.values_mut() {
            if !sub.filter.matches(event) {
                continue;
            }
            if sub.queue.len() >= MAX_SUBSCRIBER_QUEUE {
                sub.dropped_events = sub.dropped_events.saturating_add(1);
                dropped += 1;
            } else {
                sub.queue.push_back(event.clone());
                delivered += 1;
            }
        }
        (delivered, dropped)
    }

    /// Pops the oldest queued event for subscriber `id`.
    pub fn recv(&mut self, id: u64) -> Result<Option<Uevent>, UdevError> {
        let sub = self
            .subscribers
            .get_mut(&id)
            .ok_or(UdevError::InvalidSubscriber)?;
        Ok(sub.queue.pop_front())
    }

    /// Returns dropped-event count for subscriber `id`.
    pub fn dropped_events(&self, id: u64) -> Result<u64, UdevError> {
        let sub = self
            .subscribers
            .get(&id)
            .ok_or(UdevError::InvalidSubscriber)?;
        Ok(sub.dropped_events)
    }

    /// Returns active subscriber count.
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }
}
