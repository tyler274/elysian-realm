//! Bounded NAT flow table with deterministic idle-timeout expiry.

use std::collections::BTreeMap;

use crate::policy::{DropReason, Proto};

/// Unique 5-tuple identifying a NAT or `hostfwd` flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowKey {
    /// Transport protocol.
    pub proto: Proto,
    /// Guest IPv4 address.
    pub guest_ip: [u8; 4],
    /// Guest port.
    pub guest_port: u16,
    /// Remote peer IPv4 address.
    pub remote_ip: [u8; 4],
    /// Remote peer port.
    pub remote_port: u16,
}

/// Active NAT / `hostfwd` flow entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowEntry {
    /// Flow 5-tuple.
    pub key: FlowKey,
    /// Host-side port mapped for this flow (explicit `hostfwd` or ephemeral).
    pub host_port: u16,
    /// Creation timestamp (monotonic seconds).
    pub created_at_secs: u64,
    /// Last packet timestamp (monotonic seconds).
    pub last_seen_secs: u64,
    /// Packets forwarded guest -> host/remote.
    pub packets_tx: u64,
    /// Packets forwarded host/remote -> guest.
    pub packets_rx: u64,
    /// Bytes forwarded guest -> host/remote.
    pub bytes_tx: u64,
    /// Bytes forwarded host/remote -> guest.
    pub bytes_rx: u64,
    /// Whether this flow was established through an explicit loopback `hostfwd` rule.
    pub via_hostfwd: bool,
}

/// Result of looking up or inserting a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowAction {
    /// Matched an existing live flow.
    Existing,
    /// Inserted a new flow (also reports how many stale flows were evicted).
    Inserted {
        /// Number of expired flows evicted prior to insertion.
        evicted: usize,
    },
}

/// Returns `true` when a flow whose last activity was `last_seen_secs` has expired at `now_secs`.
///
/// Uses saturating subtraction so backwards clock jumps never panic or falsely expire entries.
#[must_use]
pub const fn is_flow_expired(last_seen_secs: u64, now_secs: u64, idle_timeout_secs: u64) -> bool {
    now_secs.saturating_sub(last_seen_secs) >= idle_timeout_secs
}

/// Bounded map of active NAT / `hostfwd` flows with deterministic expiry.
#[derive(Clone, Debug)]
pub struct FlowTable {
    max_flows: usize,
    idle_timeout_secs: u64,
    entries: BTreeMap<FlowKey, FlowEntry>,
}

impl FlowTable {
    /// Creates an empty flow table enforcing `max_flows` and `idle_timeout_secs`.
    #[must_use]
    pub const fn new(max_flows: usize, idle_timeout_secs: u64) -> Self {
        Self {
            max_flows,
            idle_timeout_secs,
            entries: BTreeMap::new(),
        }
    }

    /// Returns the configured maximum flow capacity.
    #[must_use]
    pub const fn max_flows(&self) -> usize {
        self.max_flows
    }

    /// Returns the configured idle timeout in seconds.
    #[must_use]
    pub const fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout_secs
    }

    /// Returns the number of currently active flows (`<= max_flows`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no flows are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a flow by key without mutating it.
    #[must_use]
    pub fn get(&self, key: &FlowKey) -> Option<&FlowEntry> {
        self.entries.get(key)
    }

    /// Removes all flows whose idle age is `>= idle_timeout_secs`.
    pub fn evict_expired(&mut self, now_secs: u64) -> usize {
        let timeout = self.idle_timeout_secs;
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| !is_flow_expired(entry.last_seen_secs, now_secs, timeout));
        before.saturating_sub(self.entries.len())
    }

    /// Updates an existing live flow or inserts a new entry after evicting expired flows.
    ///
    /// Returns [`DropReason::FlowTableFull`] when the table remains at `max_flows`.
    pub fn lookup_or_insert(
        &mut self,
        key: FlowKey,
        host_port: u16,
        via_hostfwd: bool,
        now_secs: u64,
        bytes: u64,
        from_guest: bool,
    ) -> Result<FlowAction, DropReason> {
        let evicted = self.evict_expired(now_secs);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.last_seen_secs = entry.last_seen_secs.max(now_secs);
            if from_guest {
                entry.packets_tx = entry.packets_tx.saturating_add(1);
                entry.bytes_tx = entry.bytes_tx.saturating_add(bytes);
            } else {
                entry.packets_rx = entry.packets_rx.saturating_add(1);
                entry.bytes_rx = entry.bytes_rx.saturating_add(bytes);
            }
            return Ok(FlowAction::Existing);
        }
        if self.entries.len() >= self.max_flows {
            return Err(DropReason::FlowTableFull);
        }
        let (packets_tx, packets_rx, bytes_tx, bytes_rx) = if from_guest {
            (1, 0, bytes, 0)
        } else {
            (0, 1, 0, bytes)
        };
        self.entries.insert(
            key,
            FlowEntry {
                key,
                host_port,
                created_at_secs: now_secs,
                last_seen_secs: now_secs,
                packets_tx,
                packets_rx,
                bytes_tx,
                bytes_rx,
                via_hostfwd,
            },
        );
        Ok(FlowAction::Inserted { evicted })
    }

    /// Removes a flow explicitly and returns `true` if it existed.
    pub fn remove(&mut self, key: &FlowKey) -> bool {
        self.entries.remove(key).is_some()
    }
}
