//! Typed error categories for the formal AArch64 machine model.

/// Fail-closed validation or architectural fault produced by the AArch64 model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModelError {
    /// Invalid privilege transition (`HVC`/`SMC` from disallowed EL or escalating `ERET`).
    InvalidTransition,
    /// Operation trapped or disabled by higher-EL control bit (for example `SCR_EL3.SMD`).
    PermissionDenied,
    /// Unaligned address, `ELR_ELx`, or stack pointer.
    UnalignedAddress,
    /// Translation fault (invalid descriptor, out-of-range VA/IPA/PA, or `AF == 0`).
    TranslationFault,
    /// Access-permission fault (`WXN`, `UXN`, `PXN`, `S2AP`, or user/kernel mismatch).
    AccessFault,
    /// Invalid configuration register value (`T0SZ`, `T1SZ`, `PA_BITS`, `SPSR_ELx`).
    InvalidConfig,
    /// Invalid GICv3 interrupt identifier, priority, or affinity value.
    InvalidInterrupt,
    /// Pointer authentication failure (`FPAC` / bad PAC tag).
    PacAuthFault,
    /// Branch Target Identification mismatch (`BTYPE` vs landing pad).
    BtiFault,
    /// Memory Tagging Extension mismatch (`ptr_tag != mem_tag` with `TCO == 0`).
    MteTagFault,
    /// Invalid A64 register, immediate, instruction word, or Rattle module bound.
    InvalidEncoding,
    /// Invalid NEON/SVE vector length or ABI contract.
    InvalidSimdContract,
    /// Model latch is permanently faulted.
    Faulted,
}
