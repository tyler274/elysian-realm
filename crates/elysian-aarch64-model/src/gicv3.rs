//! GICv3 distributor (`GICD`), redistributor (`GICR`), and CPU interface (`ICC`)
//! formal state machine and affinity/priority/INTID validation.

use crate::error::ModelError;

/// Highest Software Generated Interrupt ID (`SGI` = `0..=15`).
pub const SGI_MAX: u32 = 15;
/// Lowest Private Peripheral Interrupt ID (`PPI` = `16..=31`).
pub const PPI_MIN: u32 = 16;
/// Highest Private Peripheral Interrupt ID (`PPI` = `16..=31`).
pub const PPI_MAX: u32 = 31;
/// Lowest Shared Peripheral Interrupt ID (`SPI` = `32..=1019`).
pub const SPI_MIN: u32 = 32;
/// Highest Shared Peripheral Interrupt ID (`SPI` = `32..=1019`).
pub const SPI_MAX: u32 = 1019;
/// Spurious interrupt ID returned by `ICC_IAR1_EL1` when no IRQ is pending.
pub const SPURIOUS_INTID: u32 = 1023;
/// Maximum modeled PE count for affinity validation.
pub const MAX_PE_COUNT: u32 = 256;

/// Architectural interrupt ID classification in GICv3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IntIdClass {
    /// Software Generated Interrupt (`0..=15`).
    Sgi,
    /// Private Peripheral Interrupt (`16..=31`).
    Ppi,
    /// Shared Peripheral Interrupt (`32..=1019`).
    Spi,
    /// Spurious interrupt (`1023`).
    Spurious,
    /// Reserved or unimplemented interrupt ID.
    Reserved,
}

/// Classifies a raw GICv3 interrupt ID.
pub const fn classify_intid(intid: u32) -> IntIdClass {
    if intid <= SGI_MAX {
        IntIdClass::Sgi
    } else if intid <= PPI_MAX {
        IntIdClass::Ppi
    } else if intid <= SPI_MAX {
        IntIdClass::Spi
    } else if intid == SPURIOUS_INTID {
        IntIdClass::Spurious
    } else {
        IntIdClass::Reserved
    }
}

/// GICv3 interrupt security group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IrqGroup {
    /// Group 0 (usually FIQ at EL3).
    Group0,
    /// Non-secure Group 1 (IRQ at EL1/EL2).
    NonSecureGroup1,
    /// Secure Group 1.
    SecureGroup1,
}

/// Modeled GICv3 CPU-interface and distributor state for one PE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gicv3State {
    /// `GICD_CTLR.EnableGrp0`.
    pub dist_enable_g0: bool,
    /// `GICD_CTLR.EnableGrp1NS`.
    pub dist_enable_g1ns: bool,
    /// `GICD_CTLR.EnableGrp1S`.
    pub dist_enable_g1s: bool,
    /// `ICC_PMR_EL1`: priority mask register (lower numeric value = higher priority).
    pub icc_pmr: u8,
    /// Currently active priority (255 = idle / lowest).
    pub running_priority: u8,
    /// Currently active INTID, if any.
    pub active_intid: Option<u32>,
}

impl Default for Gicv3State {
    fn default() -> Self {
        Self::new()
    }
}

impl Gicv3State {
    /// Creates an idle GICv3 state with all groups disabled and idle priority `0xFF`.
    pub const fn new() -> Self {
        Self {
            dist_enable_g0: false,
            dist_enable_g1ns: false,
            dist_enable_g1s: false,
            icc_pmr: 0xFF,
            running_priority: 0xFF,
            active_intid: None,
        }
    }

    /// Returns `true` when the distributor group backing `group` is enabled.
    pub const fn group_enabled(&self, group: IrqGroup) -> bool {
        match group {
            IrqGroup::Group0 => self.dist_enable_g0,
            IrqGroup::NonSecureGroup1 => self.dist_enable_g1ns,
            IrqGroup::SecureGroup1 => self.dist_enable_g1s,
        }
    }

    /// Checks whether `(intid, group, prio)` can be signaled to the PE.
    pub const fn can_signal(
        &self,
        intid: u32,
        group: IrqGroup,
        prio: u8,
        pstate_masked: bool,
    ) -> bool {
        if pstate_masked || !self.group_enabled(group) {
            return false;
        }
        if matches!(
            classify_intid(intid),
            IntIdClass::Reserved | IntIdClass::Spurious
        ) {
            return false;
        }
        prio < self.icc_pmr && prio < self.running_priority
    }

    /// Acknowledges an interrupt (`ICC_IARx_EL1`), transitioning it to active.
    pub fn acknowledge_iar(
        &mut self,
        intid: u32,
        group: IrqGroup,
        prio: u8,
        pstate_masked: bool,
    ) -> Result<u32, ModelError> {
        if !self.can_signal(intid, group, prio, pstate_masked) {
            return Err(ModelError::InvalidInterrupt);
        }
        if self.active_intid.is_some() {
            return Err(ModelError::InvalidTransition);
        }
        self.active_intid = Some(intid);
        self.running_priority = prio;
        Ok(intid)
    }

    /// Completes the active interrupt (`ICC_EOIRx_EL1`), restoring idle priority.
    pub fn end_of_interrupt(&mut self, intid: u32) -> Result<(), ModelError> {
        match self.active_intid {
            Some(active) if active == intid => {
                self.active_intid = None;
                self.running_priority = 0xFF;
                Ok(())
            }
            _ => Err(ModelError::InvalidInterrupt),
        }
    }
}

/// Validates a GICv3 `MPIDR_EL1` affinity tuple against `pe_count`.
pub const fn validate_affinity(
    aff0: u8,
    aff1: u8,
    aff2: u8,
    aff3: u8,
    pe_count: u32,
) -> Result<u32, ModelError> {
    if pe_count == 0 || pe_count > MAX_PE_COUNT {
        return Err(ModelError::InvalidConfig);
    }
    if aff2 != 0 || aff3 != 0 {
        return Err(ModelError::InvalidInterrupt);
    }
    let linear_id = ((aff1 as u32) << 8) | (aff0 as u32);
    if linear_id >= pe_count {
        return Err(ModelError::InvalidInterrupt);
    }
    Ok(linear_id)
}
