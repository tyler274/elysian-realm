//! RISC-V 64 privilege modes, trap causes, `medeleg`/`mideleg` S-mode
//! delegation, and non-escalating `sret`/`mret` return validation.

use crate::error::ModelError;

/// Standard exception cause: instruction address misaligned.
pub const EXC_INST_MISALIGNED: u64 = 0;
/// Standard exception cause: illegal instruction.
pub const EXC_ILLEGAL_INST: u64 = 2;
/// Standard exception cause: breakpoint.
pub const EXC_BREAKPOINT: u64 = 3;
/// Standard exception cause: environment call from U-mode.
pub const EXC_ECALL_U: u64 = 8;
/// Standard exception cause: environment call from S-mode.
pub const EXC_ECALL_S: u64 = 9;
/// Standard exception cause: environment call from M-mode.
pub const EXC_ECALL_M: u64 = 11;
/// Standard exception cause: instruction page fault.
pub const EXC_INST_PAGE_FAULT: u64 = 12;
/// Standard exception cause: load page fault.
pub const EXC_LOAD_PAGE_FAULT: u64 = 13;
/// Standard exception cause: store/AMO page fault.
pub const EXC_STORE_PAGE_FAULT: u64 = 15;

/// Standard interrupt cause: supervisor software interrupt.
pub const IRQ_S_SOFT: u64 = 1;
/// Standard interrupt cause: supervisor timer interrupt.
pub const IRQ_S_TIMER: u64 = 5;
/// Standard interrupt cause: supervisor external interrupt.
pub const IRQ_S_EXT: u64 = 9;

/// Interrupt bit (`XLEN - 1`) in `mcause`/`scause` for RV64.
const CAUSE_INTERRUPT_BIT: u64 = 1u64 << 63;

/// RISC-V privilege levels (`U`, `S`, `M`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum PrivilegeMode {
    /// User / Application mode (`0b00`).
    User = 0,
    /// Supervisor mode (`0b01`).
    Supervisor = 1,
    /// Machine mode (`0b11`).
    Machine = 3,
}

impl PrivilegeMode {
    /// Decodes a 2-bit privilege encoding (`0 = U`, `1 = S`, `3 = M`).
    pub const fn from_bits(bits: u8) -> Result<Self, ModelError> {
        match bits {
            0 => Ok(Self::User),
            1 => Ok(Self::Supervisor),
            3 => Ok(Self::Machine),
            _ => Err(ModelError::InvalidPrivilege),
        }
    }

    /// Encodes this privilege mode into its 2-bit representation.
    pub const fn to_bits(self) -> u8 {
        self as u8
    }
}

/// Decoded RISC-V trap cause (`mcause` / `scause`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrapCause {
    /// `true` for asynchronous interrupts, `false` for synchronous exceptions.
    pub is_interrupt: bool,
    /// Exception or interrupt code (`0..64` for standard delegatable causes).
    pub code: u64,
}

impl TrapCause {
    /// Constructs a synchronous exception cause.
    pub const fn exception(code: u64) -> Self {
        Self {
            is_interrupt: false,
            code,
        }
    }

    /// Constructs an asynchronous interrupt cause.
    pub const fn interrupt(code: u64) -> Self {
        Self {
            is_interrupt: true,
            code,
        }
    }

    /// Decodes an RV64 `mcause`/`scause` CSR value.
    pub const fn decode(raw: u64) -> Self {
        Self {
            is_interrupt: (raw & CAUSE_INTERRUPT_BIT) != 0,
            code: raw & !CAUSE_INTERRUPT_BIT,
        }
    }

    /// Encodes this trap cause into an RV64 `mcause`/`scause` CSR value.
    pub const fn encode(self) -> Result<u64, ModelError> {
        if (self.code & CAUSE_INTERRUPT_BIT) != 0 {
            return Err(ModelError::InvalidTrapCause);
        }
        if self.is_interrupt {
            Ok(CAUSE_INTERRUPT_BIT | self.code)
        } else {
            Ok(self.code)
        }
    }
}

/// M-mode trap delegation CSRs (`medeleg`, `mideleg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegationConfig {
    /// Synchronous exception delegation bitmap.
    pub medeleg: u64,
    /// Asynchronous interrupt delegation bitmap.
    pub mideleg: u64,
}

impl DelegationConfig {
    /// Default Linux/Elysia S-mode delegation mask for standard exceptions.
    pub const fn default_smode() -> Self {
        Self {
            medeleg: (1u64 << EXC_INST_MISALIGNED)
                | (1u64 << EXC_BREAKPOINT)
                | (1u64 << EXC_ECALL_U)
                | (1u64 << EXC_INST_PAGE_FAULT)
                | (1u64 << EXC_LOAD_PAGE_FAULT)
                | (1u64 << EXC_STORE_PAGE_FAULT),
            mideleg: (1u64 << IRQ_S_SOFT) | (1u64 << IRQ_S_TIMER) | (1u64 << IRQ_S_EXT),
        }
    }
}

/// Architectural trap state saved on trap entry and consumed on `sret`/`mret`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrapFrame {
    /// Target privilege mode executing the handler (`S` or `M`).
    pub handler_mode: PrivilegeMode,
    /// Previous privilege mode (`SPP` or `MPP`).
    pub prev_mode: PrivilegeMode,
    /// Previous interrupt-enable flag (`SPIE` or `MPIE`).
    pub prev_ie: bool,
    /// Handler interrupt-enable flag (`SIE` or `MIE`, cleared on entry).
    pub ie: bool,
    /// Saved program counter (`sepc` or `mepc`).
    pub epc: u64,
    /// Encoded trap cause (`scause` or `mcause`).
    pub cause: TrapCause,
    /// Faulting address or instruction value (`stval` or `mtval`).
    pub tval: u64,
}

/// Determines the target privilege mode for a trap taken from `current_priv`.
///
/// Traps from M-mode never delegate to S-mode, and `EXC_ECALL_M` never delegates
/// downward. Causes with `code >= 64` always trap to M-mode.
pub const fn route_trap(
    deleg: DelegationConfig,
    current_priv: PrivilegeMode,
    cause: TrapCause,
) -> PrivilegeMode {
    if current_priv as u8 == PrivilegeMode::Machine as u8 {
        return PrivilegeMode::Machine;
    }
    if !cause.is_interrupt && cause.code == EXC_ECALL_M {
        return PrivilegeMode::Machine;
    }
    if cause.code >= 64 {
        return PrivilegeMode::Machine;
    }
    let mask = if cause.is_interrupt {
        deleg.mideleg
    } else {
        deleg.medeleg
    };
    if ((mask >> cause.code) & 1) != 0 {
        PrivilegeMode::Supervisor
    } else {
        PrivilegeMode::Machine
    }
}

/// Validates and computes the return `(next_priv, next_ie, next_pc)` for `sret`.
///
/// Fails closed if executed below S-mode, if `prev_mode` is M-mode (illegal `SPP`),
/// or if `epc` is not 2-byte aligned (RV64GC with C extension).
pub const fn validate_sret(
    current_priv: PrivilegeMode,
    spp_mode: PrivilegeMode,
    spie: bool,
    sepc: u64,
) -> Result<(PrivilegeMode, bool, u64), ModelError> {
    if (current_priv as u8) < (PrivilegeMode::Supervisor as u8) {
        return Err(ModelError::InvalidPrivilege);
    }
    if (spp_mode as u8) > (PrivilegeMode::Supervisor as u8) {
        return Err(ModelError::TrapDelegationDenied);
    }
    if (sepc & 1) != 0 {
        return Err(ModelError::InvalidAlignment);
    }
    Ok((spp_mode, spie, sepc))
}

/// Validates and computes the return `(next_priv, next_ie, next_pc)` for `mret`.
///
/// Fails closed if executed below M-mode or if `mepc` is not 2-byte aligned.
pub const fn validate_mret(
    current_priv: PrivilegeMode,
    mpp_mode: PrivilegeMode,
    mpie: bool,
    mepc: u64,
) -> Result<(PrivilegeMode, bool, u64), ModelError> {
    if (current_priv as u8) != (PrivilegeMode::Machine as u8) {
        return Err(ModelError::InvalidPrivilege);
    }
    if (mepc & 1) != 0 {
        return Err(ModelError::InvalidAlignment);
    }
    Ok((mpp_mode, mpie, mepc))
}
