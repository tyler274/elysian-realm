//! Typed fail-closed error categories for `elysian-riscv64-model`.

/// Error returned when a RISC-V 64 state transition or check fails closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelError {
    /// Address or stack pointer violates required alignment.
    InvalidAlignment,
    /// Operation is illegal at the current privilege mode.
    InvalidPrivilege,
    /// Unsupported or malformed `satp` mode or field.
    InvalidSatpMode,
    /// Malformed or reserved page table entry (for example `W && !R` or misaligned superpage).
    InvalidPte,
    /// Virtual address is not canonical for the active paging mode.
    NonCanonicalVa,
    /// Access violates page permissions (`R`/`W`/`X`/`U`/`SUM`/`MXR`/`A`/`D`).
    PermissionDenied,
    /// Page or transition violates `W^X` policy.
    WwxViolation,
    /// Physical access denied by PMP rules.
    PmpDenied,
    /// Invalid or reserved PMP configuration or index.
    InvalidPmpConfig,
    /// Trap delegation or return would escalate privilege illegally.
    TrapDelegationDenied,
    /// Invalid or reserved trap cause encoding.
    InvalidTrapCause,
    /// Invalid RVV 1.0 `VLEN`, `ELEN`, `SEW`, `LMUL`, or context-switch state.
    InvalidRvvConfig,
    /// Malformed or invalid SBI v2.0 call or hart state transition.
    InvalidSbiCall,
    /// Invalid `riscv_hwprobe` request flags or length.
    InvalidHwprobeRequest,
    /// Invalid or unsupported RV64 instruction encoding or step limit reached.
    InvalidEncoding,
    /// Absorbing fault latch has already been tripped.
    Faulted,
}
