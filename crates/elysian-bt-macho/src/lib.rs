//! Pure-safe `#![no_std]` Mach-O 64 / Universal FAT slice loader, `dyld`
//! shared-cache and Darwin commpage validator, and bidirectional
//! `x86_64 <-> ARM64` binary translation planner.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bt_planner;
pub mod dyld_commpage;
pub mod macho;

#[cfg(kani)]
mod kani_proofs;

pub use bt_planner::{
    Arch, AtomicLowering, AtomicOp, BtError, HostPageSize, MemModel, PageEmulationMode,
    TranslationPlan, TranslationRequest, VectorCap, VectorLowering, lower_atomic, lower_page_size,
    lower_vector, plan_translation,
};
pub use dyld_commpage::{
    ARM64_COMMPAGE_BASE, COMMPAGE_SIZE, CommpageLayout, DYLD_MAGIC_PREFIX, DyldCacheHeader,
    DyldMapping, X86_64_COMMPAGE_BASE, parse_dyld_header, validate_commpage_layout,
};
pub use macho::{
    CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64, FatSlice, LC_CODE_SIGNATURE,
    LC_LOAD_DYLIB, LC_MAIN, LC_SEGMENT_64, LoadCommandSummary, MH_MAGIC_64, MachHeader64,
    MachoError, Segment64Summary, parse_fat_slices, parse_mach_header_64, select_fat_slice,
    validate_load_commands,
};
