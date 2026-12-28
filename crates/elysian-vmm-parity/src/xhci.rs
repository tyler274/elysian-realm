//! Pure-safe xHCI USB controller slot, TRB ring, and DMA validation model.

/// Maximum enabled USB device slots tracked by [`XhciController`].
pub const MAX_XHCI_SLOTS: usize = 32;
/// Maximum transfer ring depth (power-of-two ring wrap).
pub const MAX_TRB_RING_LEN: usize = 256;
/// Maximum bytes per single TRB DMA transfer descriptor (64 KiB).
pub const MAX_TRB_BYTES: u32 = 65_536;
/// Poison return value when reading xHCI MMIO after surprise detach.
pub const XHCI_MMIO_POISON: u32 = 0xFFFF_FFFF;

/// Advances a ring index inside `0..ring_len` without overflow, toggling
/// `cycle` when wrapping back to index `0`.
#[must_use]
pub const fn advance_trb_index(index: usize, ring_len: usize, cycle: bool) -> (usize, bool) {
    if ring_len == 0 {
        return (0, cycle);
    }
    let next = index.saturating_add(1);
    if next >= ring_len {
        (0, !cycle)
    } else {
        (next, cycle)
    }
}

/// Validates a guest DMA range `[addr, addr + len)` against `guest_mem_len`
/// with overflow protection and zero-length rejection.
#[must_use]
pub const fn dma_range_valid(addr: u64, len: u64, guest_mem_len: u64) -> bool {
    if len == 0 || addr == 0 {
        return false;
    }
    match addr.checked_add(len) {
        Some(end) => end <= guest_mem_len,
        None => false,
    }
}

/// Minimal xHCI Transfer Request Block descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrbDesc {
    /// Guest physical buffer address.
    pub dma_addr: u64,
    /// Transfer length in bytes (`1..=MAX_TRB_BYTES`).
    pub len: u32,
    /// Producer cycle bit matching ring phase.
    pub cycle: bool,
}

/// Errors produced by [`XhciController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhciError {
    /// Controller has been surprise-detached.
    Detached,
    /// Slot ID was out of `1..=MAX_XHCI_SLOTS`.
    InvalidSlot,
    /// Slot is not currently enabled.
    SlotDisabled,
    /// TRB length or DMA range violated guest-memory bounds.
    InvalidDma,
    /// Producer cycle bit did not match expected ring phase.
    CycleMismatch,
}

#[derive(Debug, Clone, Copy)]
struct SlotState {
    enabled: bool,
    ring_index: usize,
    cycle: bool,
    transfers: u64,
}

impl SlotState {
    const fn disabled() -> Self {
        Self {
            enabled: false,
            ring_index: 0,
            cycle: true,
            transfers: 0,
        }
    }
}

/// Bounded pure-safe xHCI USB controller state machine.
#[derive(Debug)]
pub struct XhciController {
    slots: [SlotState; MAX_XHCI_SLOTS],
    detached: bool,
    aborted_transfers: u64,
}

impl Default for XhciController {
    fn default() -> Self {
        Self::new()
    }
}

impl XhciController {
    /// Creates an attached xHCI controller with all slots disabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [SlotState::disabled(); MAX_XHCI_SLOTS],
            detached: false,
            aborted_transfers: 0,
        }
    }

    /// Returns `true` once permanently detached.
    #[must_use]
    pub const fn is_detached(&self) -> bool {
        self.detached
    }

    /// Reads USBSTS register (`0xFFFF_FFFF` when detached).
    #[must_use]
    pub const fn read_status(&self) -> u32 {
        if self.detached {
            XHCI_MMIO_POISON
        } else {
            self.enabled_slot_count() as u32
        }
    }

    /// Count of currently enabled device slots.
    #[must_use]
    pub const fn enabled_slot_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0usize;
        while i < MAX_XHCI_SLOTS {
            if self.slots[i].enabled {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Total transfers aborted due to detach or invalid DMA.
    #[must_use]
    pub const fn aborted_transfers(&self) -> u64 {
        self.aborted_transfers
    }

    /// Enables a 1-indexed USB slot (`1..=MAX_XHCI_SLOTS`).
    pub fn enable_slot(&mut self, slot_id: u8) -> Result<(), XhciError> {
        if self.detached {
            return Err(XhciError::Detached);
        }
        let idx = Self::slot_idx(slot_id)?;
        self.slots[idx] = SlotState {
            enabled: true,
            ring_index: 0,
            cycle: true,
            transfers: 0,
        };
        Ok(())
    }

    /// Submits and validates one TRB transfer descriptor against `guest_mem_len`.
    pub fn submit_trb(
        &mut self,
        slot_id: u8,
        trb: TrbDesc,
        guest_mem_len: u64,
    ) -> Result<usize, XhciError> {
        if self.detached {
            self.aborted_transfers = self.aborted_transfers.saturating_add(1);
            return Err(XhciError::Detached);
        }
        let idx = Self::slot_idx(slot_id)?;
        let slot = &mut self.slots[idx];
        if !slot.enabled {
            self.aborted_transfers = self.aborted_transfers.saturating_add(1);
            return Err(XhciError::SlotDisabled);
        }
        if trb.cycle != slot.cycle {
            self.aborted_transfers = self.aborted_transfers.saturating_add(1);
            return Err(XhciError::CycleMismatch);
        }
        if trb.len == 0
            || trb.len > MAX_TRB_BYTES
            || !dma_range_valid(trb.dma_addr, trb.len as u64, guest_mem_len)
        {
            self.aborted_transfers = self.aborted_transfers.saturating_add(1);
            return Err(XhciError::InvalidDma);
        }
        let (next_idx, next_cycle) =
            advance_trb_index(slot.ring_index, MAX_TRB_RING_LEN, slot.cycle);
        slot.ring_index = next_idx;
        slot.cycle = next_cycle;
        slot.transfers = slot.transfers.saturating_add(1);
        Ok(next_idx)
    }

    /// Permanently detaches the controller and disables all slots.
    pub fn surprise_detach(&mut self) -> u64 {
        self.detached = true;
        let mut i = 0usize;
        while i < MAX_XHCI_SLOTS {
            if self.slots[i].enabled {
                self.slots[i].enabled = false;
                self.aborted_transfers = self.aborted_transfers.saturating_add(1);
            }
            i += 1;
        }
        self.aborted_transfers
    }

    const fn slot_idx(slot_id: u8) -> Result<usize, XhciError> {
        if slot_id == 0 || (slot_id as usize) > MAX_XHCI_SLOTS {
            Err(XhciError::InvalidSlot)
        } else {
            Ok((slot_id - 1) as usize)
        }
    }
}
