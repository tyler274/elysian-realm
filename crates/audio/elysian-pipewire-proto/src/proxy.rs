//! Proxy ID table (`Core`, `Registry`, `Node`, `Port`, `Link`, `Client`,
//! `Metadata`) and lock-free single-word absorbing [`AtomicProtoLatch`].

use alloc::collections::BTreeMap;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::header::ProtoError;

/// Maximum concurrent active proxy objects tracked per protocol session.
pub const MAX_PROXIES: usize = 256;
/// Low-bit marker in [`AtomicProtoLatch`] representing an absorbing fault.
pub const PROTO_FAULT_BIT: u64 = 1;
/// Bit shift separating monotonic epoch from [`PROTO_FAULT_BIT`].
pub const PROTO_EPOCH_SHIFT: u32 = 1;
/// Maximum monotonic epoch representable in 63 bits.
pub const MAX_PROTO_EPOCH: u64 = 9_223_372_036_854_775_807;

/// Standard PipeWire proxy interface kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    /// Core singleton object (`id = 0`).
    Core,
    /// Global object registry.
    Registry,
    /// Audio/video graph node.
    Node,
    /// Node input/output port.
    Port,
    /// Connection link between ports.
    Link,
    /// Connected protocol client.
    Client,
    /// Key/value metadata store.
    Metadata,
}

/// Bounded map from PipeWire proxy IDs to [`ProxyKind`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyTable {
    entries: BTreeMap<u32, ProxyKind>,
}

impl ProxyTable {
    /// Creates an empty proxy table containing only `Core` at ID `0`.
    #[must_use]
    pub fn with_core() -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(0, ProxyKind::Core);
        Self { entries }
    }

    /// Registers a new unique proxy object within [`MAX_PROXIES`].
    pub fn insert(&mut self, id: u32, kind: ProxyKind) -> Result<(), ProtoError> {
        if id == 0 || self.entries.len() >= MAX_PROXIES || self.entries.contains_key(&id) {
            return Err(ProtoError::ProxyTableError);
        }
        self.entries.insert(id, kind);
        Ok(())
    }

    /// Looks up the kind of a registered proxy ID.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<ProxyKind> {
        self.entries.get(&id).copied()
    }

    /// Removes a non-core proxy object.
    pub fn remove(&mut self, id: u32) -> Result<ProxyKind, ProtoError> {
        if id == 0 {
            return Err(ProtoError::ProxyTableError);
        }
        self.entries.remove(&id).ok_or(ProtoError::UnknownProxy)
    }

    /// Number of live proxies (including `Core`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no proxies are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Packs `(faulted, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_proto_word(faulted: bool, epoch: u64) -> u64 {
    let ep = if epoch > MAX_PROTO_EPOCH {
        MAX_PROTO_EPOCH
    } else {
        epoch
    };
    (ep << PROTO_EPOCH_SHIFT) | (faulted as u64)
}

/// Unpacks `(faulted, epoch)` from a single atomic word.
#[inline]
#[must_use]
pub const fn unpack_proto_word(word: u64) -> (bool, u64) {
    ((word & PROTO_FAULT_BIT) != 0, word >> PROTO_EPOCH_SHIFT)
}

/// Lock-free single-word absorbing fault and epoch latch for protocol state.
pub struct AtomicProtoLatch {
    state: AtomicU64,
}

impl Default for AtomicProtoLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicProtoLatch {
    /// Creates an unfaulted latch at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an unfaulted latch at epoch `0` under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Reads `(faulted, epoch)` with acquire ordering.
    #[must_use]
    pub fn snapshot(&self) -> (bool, u64) {
        unpack_proto_word(self.state.load(Ordering::Acquire))
    }

    /// Advances epoch monotonically while preserving any latched fault.
    pub fn bump_epoch(&self) -> u64 {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (faulted, epoch) = unpack_proto_word(cur);
            let next_epoch = if epoch < MAX_PROTO_EPOCH {
                epoch + 1
            } else {
                MAX_PROTO_EPOCH
            };
            let next = pack_proto_word(faulted, next_epoch);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Permanently latches the fault bit and bumps epoch monotonically.
    pub fn latch_fault(&self) {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let (_, epoch) = unpack_proto_word(cur);
            let next_epoch = if epoch < MAX_PROTO_EPOCH {
                epoch + 1
            } else {
                MAX_PROTO_EPOCH
            };
            let next = pack_proto_word(true, next_epoch);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}
