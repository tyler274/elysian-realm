//! ARMv8-A `EL0`-`EL3` privilege levels, `ESR_ELx`/`SPSR_ELx` encodings,
//! exception entry routing (`SVC`/`HVC`/`SMC`), and non-escalating `ERET`.

use crate::error::ModelError;

/// Exception class (`ESR_ELx.EC`) for `SVC` instruction execution in AArch64.
pub const EC_SVC_A64: u32 = 0x15;
/// Exception class (`ESR_ELx.EC`) for `HVC` instruction execution in AArch64.
pub const EC_HVC_A64: u32 = 0x16;
/// Exception class (`ESR_ELx.EC`) for `SMC` instruction execution in AArch64.
pub const EC_SMC_A64: u32 = 0x17;
/// Exception class (`ESR_ELx.EC`) for Instruction Abort from a lower EL.
pub const EC_IABT_LOWER: u32 = 0x20;
/// Exception class (`ESR_ELx.EC`) for Instruction Abort taken without EL change.
pub const EC_IABT_SAME: u32 = 0x21;
/// Exception class (`ESR_ELx.EC`) for Data Abort from a lower EL.
pub const EC_DABT_LOWER: u32 = 0x24;
/// Exception class (`ESR_ELx.EC`) for Data Abort taken without EL change.
pub const EC_DABT_SAME: u32 = 0x25;
/// Exception class (`ESR_ELx.EC`) for Branch Target Exception (`BTI`).
pub const EC_BTI: u32 = 0x0D;
/// Exception class (`ESR_ELx.EC`) for Pointer Authentication failure (`FPAC`).
pub const EC_FPAC: u32 = 0x1C;
/// Exception class (`ESR_ELx.EC`) for synchronous unknown/IRQ/MTE tag check fault.
pub const EC_UNKNOWN: u32 = 0x00;

/// Mask covering `DAIF` interrupt mask bits (bits 9:6 in `SPSR_ELx`).
pub const SPSR_DAIF_MASK: u64 = 0xF << 6;

/// ARMv8-A exception privilege level (`EL0` least privileged, `EL3` most privileged).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExceptionLevel {
    /// Unprivileged userspace (`EL0`).
    El0 = 0,
    /// OS kernel (`EL1`).
    El1 = 1,
    /// Hypervisor (`EL2`).
    El2 = 2,
    /// Secure monitor (`EL3`).
    El3 = 3,
}

impl ExceptionLevel {
    /// Converts a raw 2-bit level value (`0..=3`) into an [`ExceptionLevel`].
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::El0),
            1 => Some(Self::El1),
            2 => Some(Self::El2),
            3 => Some(Self::El3),
            _ => None,
        }
    }

    /// Returns the numeric level (`0..=3`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` when `self` has privilege at least as high as `required`.
    pub const fn satisfies(self, required: Self) -> bool {
        (self as u8) >= (required as u8)
    }
}

/// Exception or trap cause modeled by the transition engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExceptionKind {
    /// Supervisor Call (`SVC`).
    Svc,
    /// Hypervisor Call (`HVC`).
    Hvc,
    /// Secure Monitor Call (`SMC`).
    Smc,
    /// Synchronous Data Abort.
    DataAbort,
    /// Synchronous Instruction Abort.
    InstructionAbort,
    /// Physical IRQ.
    Irq,
    /// Physical FIQ.
    Fiq,
    /// System Error (`SError`).
    SError,
    /// Branch Target Identification fault.
    BtiFault,
    /// Pointer Authentication fault (`FPAC`).
    PacFault,
    /// Memory Tagging Extension synchronous tag check fault.
    MteTagFault,
}

/// Encoded `ESR_ELx` exception syndrome register.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EsrElx(pub u64);

impl EsrElx {
    /// Encodes `EC` (6 bits), `IL` (1 bit), and `ISS` (25 bits) into `ESR_ELx`.
    pub const fn encode(ec: u32, il_32bit: bool, iss: u32) -> Self {
        let ec_bits = ((ec & 0x3F) as u64) << 26;
        let il_bits = if il_32bit { 1u64 << 25 } else { 0u64 };
        let iss_bits = (iss & 0x01FF_FFFF) as u64;
        Self(ec_bits | il_bits | iss_bits)
    }

    /// Extracts the 6-bit Exception Class (`ESR_ELx.EC`).
    pub const fn ec(self) -> u32 {
        ((self.0 >> 26) & 0x3F) as u32
    }

    /// Extracts the instruction-length bit (`ESR_ELx.IL`).
    pub const fn il(self) -> bool {
        ((self.0 >> 25) & 1) != 0
    }

    /// Extracts the 25-bit Instruction Specific Syndrome (`ESR_ELx.ISS`).
    pub const fn iss(self) -> u32 {
        (self.0 & 0x01FF_FFFF) as u32
    }
}

/// Saved Program Status Register (`SPSR_ELx`) model for AArch64 (`M[4] == 0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SpsrElx(pub u64);

impl SpsrElx {
    /// Encodes an AArch64 `SPSR_ELx` value.
    pub const fn encode(el: ExceptionLevel, sp_sel: bool, daif: u8, btype: u8, tco: bool) -> Self {
        let m = ((el as u64) << 2) | (if sp_sel { 1 } else { 0 });
        let daif_bits = ((daif & 0xF) as u64) << 6;
        let btype_bits = ((btype & 0x3) as u64) << 10;
        let tco_bit = if tco { 1u64 << 25 } else { 0u64 };
        Self(m | daif_bits | btype_bits | tco_bit)
    }

    /// Validates that `SPSR_ELx` targets AArch64 (`M[4] == 0`) with a legal `EL`/`SP` encoding.
    pub const fn validate(self) -> Result<ExceptionLevel, ModelError> {
        let m = (self.0 & 0x1F) as u8;
        // M[4] must be 0 for AArch64 execution state.
        if (m & 0x10) != 0 {
            return Err(ModelError::InvalidConfig);
        }
        // EL0t (0b0000) is valid; EL0h (0b0001) is reserved in ARMv8-A.
        if m == 0x01 {
            return Err(ModelError::InvalidConfig);
        }
        match ExceptionLevel::from_u8((m >> 2) & 0x3) {
            Some(el) => Ok(el),
            None => Err(ModelError::InvalidConfig),
        }
    }

    /// Returns the `DAIF` mask nibble (`0..=0xF`).
    pub const fn daif(self) -> u8 {
        ((self.0 >> 6) & 0xF) as u8
    }

    /// Returns the saved `BTYPE` field (`0..=3`).
    pub const fn btype(self) -> u8 {
        ((self.0 >> 10) & 0x3) as u8
    }

    /// Returns `true` when Tag Check Override (`TCO`) is set.
    pub const fn tco(self) -> bool {
        ((self.0 >> 25) & 1) != 0
    }
}

/// Captured architectural state on synchronous/asynchronous exception entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExceptionFrame {
    /// Exception level where the exception is taken.
    pub target_el: ExceptionLevel,
    /// Saved program status register (`SPSR_ELx`).
    pub spsr: SpsrElx,
    /// Exception link register (`ELR_ELx`, 4-byte aligned).
    pub elr: u64,
    /// Exception syndrome register (`ESR_ELx`).
    pub esr: EsrElx,
    /// Computed vector entry PC (`VBAR_ELx + offset`).
    pub vector_pc: u64,
}

/// Controls exception routing between EL1, EL2, and EL3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoutingConfig {
    /// `HCR_EL2.TGE`: route EL0 exceptions to EL2.
    pub hcr_el2_tge: bool,
    /// `SCR_EL3.SMD`: disable `SMC` calls.
    pub scr_el3_smd: bool,
    /// `VBAR_ELx` base address (2 KiB aligned).
    pub vbar_elx: u64,
}

/// Executes an exception entry transition, returning the target EL and saved frame.
pub const fn take_exception(
    from_el: ExceptionLevel,
    kind: ExceptionKind,
    elr: u64,
    from_spsr: SpsrElx,
    iss: u32,
    routing: RoutingConfig,
) -> Result<ExceptionFrame, ModelError> {
    if (elr & 3) != 0 {
        return Err(ModelError::UnalignedAddress);
    }
    if (routing.vbar_elx & 0x7FF) != 0 {
        return Err(ModelError::UnalignedAddress);
    }
    if from_spsr.validate().is_err() {
        return Err(ModelError::InvalidConfig);
    }

    let (target_el, ec, vec_offset) = match kind {
        ExceptionKind::Svc => {
            let target = if matches!(from_el, ExceptionLevel::El0) && routing.hcr_el2_tge {
                ExceptionLevel::El2
            } else if matches!(from_el, ExceptionLevel::El0) {
                ExceptionLevel::El1
            } else {
                from_el
            };
            let off = if matches!(from_el, ExceptionLevel::El0) {
                0x400u64
            } else {
                0x200u64
            };
            (target, EC_SVC_A64, off)
        }
        ExceptionKind::Hvc => {
            if matches!(from_el, ExceptionLevel::El0) {
                return Err(ModelError::InvalidTransition);
            }
            let target = if matches!(from_el, ExceptionLevel::El3) {
                ExceptionLevel::El3
            } else {
                ExceptionLevel::El2
            };
            let off = if (from_el as u8) < (target as u8) {
                0x400u64
            } else {
                0x200u64
            };
            (target, EC_HVC_A64, off)
        }
        ExceptionKind::Smc => {
            if matches!(from_el, ExceptionLevel::El0) {
                return Err(ModelError::InvalidTransition);
            }
            if routing.scr_el3_smd {
                return Err(ModelError::PermissionDenied);
            }
            let off = if matches!(from_el, ExceptionLevel::El3) {
                0x200u64
            } else {
                0x400u64
            };
            (ExceptionLevel::El3, EC_SMC_A64, off)
        }
        ExceptionKind::DataAbort => {
            let target = default_fault_target(from_el, routing.hcr_el2_tge);
            let same = (target as u8) == (from_el as u8);
            (
                target,
                if same { EC_DABT_SAME } else { EC_DABT_LOWER },
                if same { 0x200 } else { 0x400 },
            )
        }
        ExceptionKind::InstructionAbort => {
            let target = default_fault_target(from_el, routing.hcr_el2_tge);
            let same = (target as u8) == (from_el as u8);
            (
                target,
                if same { EC_IABT_SAME } else { EC_IABT_LOWER },
                if same { 0x200 } else { 0x400 },
            )
        }
        ExceptionKind::Irq => {
            let target = default_fault_target(from_el, routing.hcr_el2_tge);
            let off = if (target as u8) == (from_el as u8) {
                0x280u64
            } else {
                0x480u64
            };
            (target, EC_UNKNOWN, off)
        }
        ExceptionKind::Fiq => {
            let target = default_fault_target(from_el, routing.hcr_el2_tge);
            let off = if (target as u8) == (from_el as u8) {
                0x300u64
            } else {
                0x500u64
            };
            (target, EC_UNKNOWN, off)
        }
        ExceptionKind::SError => {
            let target = default_fault_target(from_el, routing.hcr_el2_tge);
            let off = if (target as u8) == (from_el as u8) {
                0x380u64
            } else {
                0x580u64
            };
            (target, EC_UNKNOWN, off)
        }
        ExceptionKind::BtiFault => {
            let target = default_fault_target(from_el, routing.hcr_el2_tge);
            let off = if (target as u8) == (from_el as u8) {
                0x200u64
            } else {
                0x400u64
            };
            (target, EC_BTI, off)
        }
        ExceptionKind::PacFault => {
            let target = default_fault_target(from_el, routing.hcr_el2_tge);
            let off = if (target as u8) == (from_el as u8) {
                0x200u64
            } else {
                0x400u64
            };
            (target, EC_FPAC, off)
        }
        ExceptionKind::MteTagFault => {
            let target = default_fault_target(from_el, routing.hcr_el2_tge);
            let off = if (target as u8) == (from_el as u8) {
                0x200u64
            } else {
                0x400u64
            };
            (
                target,
                if (target as u8) == (from_el as u8) {
                    EC_DABT_SAME
                } else {
                    EC_DABT_LOWER
                },
                off,
            )
        }
    };

    // Exception entry must never lower privilege.
    if (target_el as u8) < (from_el as u8) {
        return Err(ModelError::InvalidTransition);
    }

    let vector_pc = match routing.vbar_elx.checked_add(vec_offset) {
        Some(pc) => pc,
        None => return Err(ModelError::InvalidConfig),
    };

    Ok(ExceptionFrame {
        target_el,
        spsr: from_spsr,
        elr,
        esr: EsrElx::encode(ec, true, iss),
        vector_pc,
    })
}

const fn default_fault_target(from_el: ExceptionLevel, hcr_el2_tge: bool) -> ExceptionLevel {
    if matches!(from_el, ExceptionLevel::El0) {
        if hcr_el2_tge {
            ExceptionLevel::El2
        } else {
            ExceptionLevel::El1
        }
    } else {
        from_el
    }
}

/// Validates and executes an `ERET` return, forbidding privilege escalation.
pub const fn eret(
    current_el: ExceptionLevel,
    saved_spsr: SpsrElx,
    saved_elr: u64,
) -> Result<(ExceptionLevel, u64), ModelError> {
    if matches!(current_el, ExceptionLevel::El0) {
        return Err(ModelError::InvalidTransition);
    }
    if (saved_elr & 3) != 0 {
        return Err(ModelError::UnalignedAddress);
    }
    let target_el = match saved_spsr.validate() {
        Ok(el) => el,
        Err(e) => return Err(e),
    };
    if (target_el as u8) > (current_el as u8) {
        return Err(ModelError::InvalidTransition);
    }
    Ok((target_el, saved_elr))
}
