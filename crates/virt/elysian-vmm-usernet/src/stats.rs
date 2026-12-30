//! Lock-free atomic drop and flow counters (Loom-compatible).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::policy::DropReason;

/// Immutable snapshot of [`UsernetStats`] counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    /// Total frames received from the guest.
    pub rx_frames: u64,
    /// Total frames emitted back to the guest (e.g. ARP replies).
    pub tx_frames: u64,
    /// Total ARP replies synthesized.
    pub arp_replies: u64,
    /// Current active flow count.
    pub active_flows: u64,
    /// Cumulative flows created.
    pub flows_created: u64,
    /// Cumulative flows evicted by idle expiry.
    pub flows_expired: u64,
    /// Frames dropped as malformed or oversized.
    pub dropped_malformed: u64,
    /// Frames dropped by private/loopback/link-local/metadata CIDR policy.
    pub dropped_blocked_cidr: u64,
    /// Frames dropped because outbound policy is disabled.
    pub dropped_outbound_disabled: u64,
    /// Frames dropped because the flow table is full.
    pub dropped_table_full: u64,
    /// Frames dropped because no explicit loopback `hostfwd` rule matched.
    pub dropped_no_hostfwd: u64,
    /// Frames dropped for unsupported EtherType or invalid rule.
    pub dropped_unsupported: u64,
}

/// Attempts to reserve one active flow slot without exceeding `max_flows`.
///
/// Uses a bounded compare-and-exchange loop so concurrent admissions can never
/// drive `active` above `max_flows`.
#[must_use]
pub fn try_reserve_flow_slot(active: &AtomicU64, max_flows: u64) -> bool {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= max_flows {
            return false;
        }
        match active.compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

/// Releases one active flow slot, saturating at `0` so underflow is impossible.
///
/// Returns `true` if `active` was decremented, or `false` if it was already `0`.
pub fn release_flow_slot(active: &AtomicU64) -> bool {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur == 0 {
            return false;
        }
        match active.compare_exchange(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

/// Lock-free atomic counter set for a [`crate::UsernetSwitch`].
#[derive(Debug)]
pub struct UsernetStats {
    rx_frames: AtomicU64,
    tx_frames: AtomicU64,
    arp_replies: AtomicU64,
    active_flows: AtomicU64,
    flows_created: AtomicU64,
    flows_expired: AtomicU64,
    dropped_malformed: AtomicU64,
    dropped_blocked_cidr: AtomicU64,
    dropped_outbound_disabled: AtomicU64,
    dropped_table_full: AtomicU64,
    dropped_no_hostfwd: AtomicU64,
    dropped_unsupported: AtomicU64,
}

impl Default for UsernetStats {
    fn default() -> Self {
        Self::new()
    }
}

impl UsernetStats {
    /// Initializes all counters to zero.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rx_frames: AtomicU64::new(0),
            tx_frames: AtomicU64::new(0),
            arp_replies: AtomicU64::new(0),
            active_flows: AtomicU64::new(0),
            flows_created: AtomicU64::new(0),
            flows_expired: AtomicU64::new(0),
            dropped_malformed: AtomicU64::new(0),
            dropped_blocked_cidr: AtomicU64::new(0),
            dropped_outbound_disabled: AtomicU64::new(0),
            dropped_table_full: AtomicU64::new(0),
            dropped_no_hostfwd: AtomicU64::new(0),
            dropped_unsupported: AtomicU64::new(0),
        }
    }

    /// Increments received-frame count.
    pub fn record_rx(&self) {
        self.rx_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments transmitted-frame count.
    pub fn record_tx(&self) {
        self.tx_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a synthesized ARP reply.
    pub fn record_arp_reply(&self) {
        self.arp_replies.fetch_add(1, Ordering::Relaxed);
        self.tx_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// Records creation of a new flow.
    pub fn record_flow_created(&self) {
        self.flows_created.fetch_add(1, Ordering::Relaxed);
        self.active_flows.fetch_add(1, Ordering::Release);
    }

    /// Attempts to reserve an active flow slot atomically within `max_flows`.
    #[must_use]
    pub fn try_reserve_flow(&self, max_flows: u64) -> bool {
        if try_reserve_flow_slot(&self.active_flows, max_flows) {
            self.flows_created.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.dropped_table_full.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Records eviction of `count` expired flows, saturating `active_flows` at `0`.
    pub fn record_flows_expired(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.flows_expired.fetch_add(count, Ordering::Relaxed);
        for _ in 0..count {
            if !release_flow_slot(&self.active_flows) {
                break;
            }
        }
    }

    /// Increments the drop counter corresponding to `reason`.
    pub fn record_drop(&self, reason: DropReason) {
        match reason {
            DropReason::MalformedFrame
            | DropReason::FrameTooLarge
            | DropReason::MalformedIpv4
            | DropReason::Ipv4OptionsTruncated
            | DropReason::MalformedTransport => {
                self.dropped_malformed.fetch_add(1, Ordering::Relaxed);
            }
            DropReason::BlockedCidr => {
                self.dropped_blocked_cidr.fetch_add(1, Ordering::Relaxed);
            }
            DropReason::OutboundDisabled => {
                self.dropped_outbound_disabled
                    .fetch_add(1, Ordering::Relaxed);
            }
            DropReason::FlowTableFull => {
                self.dropped_table_full.fetch_add(1, Ordering::Relaxed);
            }
            DropReason::NoMatchingHostFwd => {
                self.dropped_no_hostfwd.fetch_add(1, Ordering::Relaxed);
            }
            DropReason::UnsupportedEtherType | DropReason::InvalidRule => {
                self.dropped_unsupported.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Returns a point-in-time snapshot of all counters.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            rx_frames: self.rx_frames.load(Ordering::Acquire),
            tx_frames: self.tx_frames.load(Ordering::Acquire),
            arp_replies: self.arp_replies.load(Ordering::Acquire),
            active_flows: self.active_flows.load(Ordering::Acquire),
            flows_created: self.flows_created.load(Ordering::Acquire),
            flows_expired: self.flows_expired.load(Ordering::Acquire),
            dropped_malformed: self.dropped_malformed.load(Ordering::Acquire),
            dropped_blocked_cidr: self.dropped_blocked_cidr.load(Ordering::Acquire),
            dropped_outbound_disabled: self.dropped_outbound_disabled.load(Ordering::Acquire),
            dropped_table_full: self.dropped_table_full.load(Ordering::Acquire),
            dropped_no_hostfwd: self.dropped_no_hostfwd.load(Ordering::Relaxed),
            dropped_unsupported: self.dropped_unsupported.load(Ordering::Relaxed),
        }
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU64, Ordering};
    use loom::thread;

    use super::{release_flow_slot, try_reserve_flow_slot};

    #[test]
    fn loom_concurrent_flow_admission_respects_max_flows() {
        loom::model(|| {
            let active = Arc::new(AtomicU64::new(0));
            let max_flows = 1u64;
            let a1 = Arc::clone(&active);
            let a2 = Arc::clone(&active);

            let t1 = thread::spawn(move || try_reserve_flow_slot(&a1, max_flows));
            let t2 = thread::spawn(move || try_reserve_flow_slot(&a2, max_flows));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1, r2);
            assert_eq!(active.load(Ordering::Acquire), 1);
        });
    }

    #[test]
    fn loom_concurrent_flow_release_never_underflows() {
        loom::model(|| {
            let active = Arc::new(AtomicU64::new(1));
            let a1 = Arc::clone(&active);
            let a2 = Arc::clone(&active);

            let t1 = thread::spawn(move || release_flow_slot(&a1));
            let t2 = thread::spawn(move || release_flow_slot(&a2));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1, r2);
            assert_eq!(active.load(Ordering::Acquire), 0);
        });
    }
}
