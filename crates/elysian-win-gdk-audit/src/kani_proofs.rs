use super::*;

#[kani::proof]
fn kani_m39_veh_restore_blocks_kernel_va_and_priv_flags() {
    let ip: u64 = kani::any();
    let sp: u64 = kani::any();
    let flags: u64 = kani::any();
    let depth: u8 = kani::any();
    if check_fast_veh_restore_strict(ip, sp, flags, depth).is_ok() {
        assert!(ip != 0 && ip < M39_USER_VA_LIMIT_48);
        assert!(sp != 0 && sp < M39_USER_VA_LIMIT_48 && (sp & 0xF) == 0);
        assert!(depth < M39_MAX_VEH_NESTED_DEPTH);
        assert!((flags & !(M39_VEH_USER_RFLAGS_MASK | 0x2)) == 0);
    }
}

#[kani::proof]
fn kani_m39_dual_gs_never_aliases_kernel() {
    let fs: u64 = kani::any();
    let gs: u64 = kani::any();
    let kgs: u64 = kani::any();
    if check_dual_gs_swapgs_isolation(fs, gs, kgs).is_ok() {
        assert!(fs != gs);
        assert!(gs < M39_USER_VA_LIMIT_48);
        assert!(kgs >= M39_KERNEL_VA_BASE_48);
        assert!(gs != kgs);
    }
}

#[kani::proof]
fn kani_m39_iommu_and_denylist_strict() {
    let off: u64 = kani::any();
    let len: u64 = kani::any();
    let iommu: bool = kani::any();
    let mass_storage: bool = kani::any();
    let boot_disk: bool = kani::any();
    if check_directstorage_iommu_and_denylist(off, len, iommu, mass_storage, boot_disk).is_ok() {
        assert!(iommu);
        assert!(!mass_storage);
        assert!(!boot_disk);
        assert!(len > 0);
    }
}
