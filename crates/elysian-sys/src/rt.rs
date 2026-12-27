//! Pure-Rust `elysian-rt` startup and TLS bootstrap contract for zero-`libc`
//! static Rust ELF binaries.

use crate::error::ElysiaError;

/// Canonical 48-bit user virtual address ceiling on `x86_64`.
pub const USER_VA_LIMIT_X86_64: u64 = 0x0000_8000_0000_0000;
/// Maximum static TLS image size permitted during zero-`libc` bootstrap (16 MiB).
pub const MAX_TLS_BYTES: u64 = 16_777_216;
/// Minimum user stack size (64 KiB).
pub const MIN_STACK_BYTES: u64 = 65_536;

/// Subset of ELF auxiliary vector entries consumed by `elysian-rt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfAuxv {
    /// OS page size (`AT_PAGESZ`).
    pub page_size: u64,
    /// Program entry point (`AT_ENTRY`).
    pub entry_va: u64,
    /// Program header table base (`AT_PHDR`).
    pub phdr_va: u64,
    /// Number of program headers (`AT_PHNUM`).
    pub phnum: u16,
}

/// Static TLS block specification used to initialize `FS_BASE`/`TPIDR_EL0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsBlockSpec {
    /// File-backed initialization size (`p_filesz`).
    pub filesz: u64,
    /// Total in-memory TLS size including `.tbss` (`p_memsz`).
    pub memsz: u64,
    /// Power-of-two alignment requirement (`p_align`).
    pub align: u64,
}

/// Validated zero-`libc` process startup plan produced by `elysian-rt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartupPlan {
    /// Verified auxiliary vector metadata.
    pub auxv: ElfAuxv,
    /// Verified static TLS block specification.
    pub tls: TlsBlockSpec,
    /// Top of initial user stack (16-byte aligned canonical user VA).
    pub stack_top_va: u64,
    /// Initial user stack length in bytes.
    pub stack_bytes: u64,
}

/// Validates a zero-`libc` static Rust ELF bootstrap plan fail-closed.
pub const fn validate_startup_plan(plan: &StartupPlan) -> Result<(), ElysiaError> {
    if plan.auxv.page_size == 0 || !plan.auxv.page_size.is_power_of_two() {
        return Err(ElysiaError::einval());
    }
    if plan.auxv.entry_va == 0 || plan.auxv.entry_va >= USER_VA_LIMIT_X86_64 {
        return Err(ElysiaError::einval());
    }
    if plan.auxv.phdr_va == 0 || plan.auxv.phdr_va >= USER_VA_LIMIT_X86_64 {
        return Err(ElysiaError::einval());
    }
    if plan.auxv.phnum == 0 {
        return Err(ElysiaError::einval());
    }
    if plan.tls.filesz > plan.tls.memsz || plan.tls.memsz > MAX_TLS_BYTES {
        return Err(ElysiaError::eoverflow());
    }
    if plan.tls.align == 0 || !plan.tls.align.is_power_of_two() {
        return Err(ElysiaError::einval());
    }
    if plan.stack_bytes < MIN_STACK_BYTES
        || plan.stack_top_va == 0
        || (plan.stack_top_va & 15) != 0
        || plan.stack_top_va >= USER_VA_LIMIT_X86_64
        || plan.stack_top_va < plan.stack_bytes
    {
        return Err(ElysiaError::einval());
    }
    Ok(())
}
