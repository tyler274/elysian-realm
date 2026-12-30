// SPDX-License-Identifier: MIT OR Apache-2.0
//! Lock-free single-`AtomicU64` packed active-route slot for tear-free
//! mid-thread provider hot-swapping.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Packs `(provider_id, generation)` into a single 64-bit word.
#[must_use]
pub const fn pack_route_slot(provider_id: u32, generation: u32) -> u64 {
    ((generation as u64) << 32) | (provider_id as u64)
}

/// Unpacks a 64-bit route word into `(provider_id, generation)`.
#[must_use]
pub const fn unpack_route_slot(packed: u64) -> (u32, u32) {
    #[allow(clippy::cast_possible_truncation)]
    let provider_id = (packed & 0xffff_ffff) as u32;
    #[allow(clippy::cast_possible_truncation)]
    let generation = (packed >> 32) as u32;
    (provider_id, generation)
}

/// Lock-free active-provider slot preventing torn `(id, generation)` reads
/// across concurrent mid-thread hot-swaps.
#[derive(Debug)]
pub struct ActiveRouteSlot {
    packed: AtomicU64,
}

impl ActiveRouteSlot {
    /// Creates an active route slot initialized to `(initial_provider_id, 0)`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(initial_provider_id: u32) -> Self {
        Self {
            packed: AtomicU64::new(pack_route_slot(initial_provider_id, 0)),
        }
    }

    /// Creates an active route slot initialized to `(initial_provider_id, 0)`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(initial_provider_id: u32) -> Self {
        Self {
            packed: AtomicU64::new(pack_route_slot(initial_provider_id, 0)),
        }
    }

    /// Atomically reads the current `(provider_id, generation)` pair.
    #[must_use]
    pub fn load_active(&self) -> (u32, u32) {
        unpack_route_slot(self.packed.load(Ordering::Acquire))
    }

    /// Atomically swaps the active provider to `new_provider_id` and bumps
    /// `generation` by `1` (wrapping), returning the committed `(provider_id, generation)`.
    pub fn swap_active(&self, new_provider_id: u32) -> (u32, u32) {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let (_, cur_gen) = unpack_route_slot(cur);
            let next_gen = cur_gen.wrapping_add(1);
            let next = pack_route_slot(new_provider_id, next_gen);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return (new_provider_id, next_gen),
                Err(observed) => cur = observed,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn route_slot_pack_unpack_and_swap() {
        let slot = ActiveRouteSlot::new(10);
        assert_eq!(slot.load_active(), (10, 0));
        assert_eq!(slot.swap_active(20), (20, 1));
        assert_eq!(slot.load_active(), (20, 1));
        assert_eq!(slot.swap_active(30), (30, 2));
        assert_eq!(
            unpack_route_slot(pack_route_slot(0xdead_beef, 42)),
            (0xdead_beef, 42)
        );
    }
}
