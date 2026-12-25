//! Pure-safe `#![no_std]` Mach-O 64 / Universal FAT slice loader, `dyld`
//! shared-cache and Darwin commpage validator, and bidirectional
//! `x86_64 <-> ARM64` binary translation planner.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bt_planner;
pub mod dyld_commpage;
pub mod flags_syscall;
pub mod macho;
pub mod mem_barrier;
pub mod tb_cache;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use bt_planner::{
    Arch, AtomicLowering, AtomicOp, BtError, HostPageSize, MemModel, PageEmulationMode,
    TranslationPlan, TranslationRequest, VectorCap, VectorLowering, lower_atomic, lower_page_size,
    lower_vector, plan_translation,
};
pub use dyld_commpage::{
    ARM64_COMMPAGE_BASE, COMMPAGE_SIZE, CommpageLayout, DYLD_MAGIC_PREFIX, DyldCacheHeader,
    DyldMapping, X86_64_COMMPAGE_BASE, parse_dyld_header, validate_commpage_layout,
};
pub use flags_syscall::{
    ARM64_FLAG_C, ARM64_FLAG_N, ARM64_FLAG_V, ARM64_FLAG_Z, CanonicalSyscall,
    DARWIN_UNIX_SYSCALL_BASE, FlagEffect, PROT_EXEC, PROT_WRITE, SyscallAbi, SyscallError,
    SyscallFrame, X86_FLAG_AF, X86_FLAG_CF, X86_FLAG_OF, X86_FLAG_PF, X86_FLAG_SF, X86_FLAG_ZF,
    arm64_nzcv_to_x86_flags, compute_live_flags, marshal_syscall_frame, marshal_syscall_number,
    translate_errno_return, unmarshal_syscall_number, x86_flags_to_arm64_nzcv,
};
pub use macho::{
    CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64, FatSlice, LC_CODE_SIGNATURE,
    LC_LOAD_DYLIB, LC_MAIN, LC_SEGMENT_64, LoadCommandSummary, MH_MAGIC_64, MachHeader64,
    MachoError, Segment64Summary, parse_fat_slices, parse_mach_header_64, select_fat_slice,
    validate_load_commands,
};
pub use mem_barrier::{
    Arm64Barrier, BarrierPlan, GuestMemOp, X86Barrier, lower_mem_op_to_arm64, lower_mem_op_to_x86,
};
pub use tb_cache::{AtomicTbSlot, TbCache, TbEntry, TbError, TbState, WxPerm, can_transition_tb};
