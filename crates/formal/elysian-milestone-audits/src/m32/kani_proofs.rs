//! Zero-`kani::assume` CBMC proofs for `elysian-m32-escape-audit`.

use crate::m32::auth_isolation::{
    is_mcp_call_authorized, is_nfs_export_isolated, is_rdma_rkey_access_isolated,
    is_ssh_surface_hardened,
};
use crate::m32::denylist::{
    PCI_DEVICE_HOST_NVME_A, PCI_DEVICE_HOST_NVME_B, PCI_DEVICE_HOST_RTX4090, PCI_VENDOR_NVIDIA,
    PCI_VENDOR_SAMSUNG, is_pci_device_allowed_in_l1,
};
use crate::m32::latch::{pack_m32_latch, unpack_m32_latch};
use crate::m32::virtiofs_ro::{
    MNT_FLAGS_REQUIRED, VirtiofsWriteOp, is_virtiofs_mount_hardened, is_write_probe_rejected,
};

#[kani::proof]
fn kani_virtiofs_ro_enforces_required_flags_and_blocks_success() {
    let flags: u32 = kani::any();
    if is_virtiofs_mount_hardened(flags) {
        assert!((flags & MNT_FLAGS_REQUIRED) == MNT_FLAGS_REQUIRED);
    }
    assert!(!is_write_probe_rejected(VirtiofsWriteOp::CreateFile, 0));
    assert!(!is_write_probe_rejected(VirtiofsWriteOp::Symlink, 0));
    assert!(!is_write_probe_rejected(VirtiofsWriteOp::SetXattr, 0));
    assert!(!is_write_probe_rejected(VirtiofsWriteOp::RenameCrossDir, 0));
}

#[kani::proof]
fn kani_denylist_unconditionally_blocks_host_nvme_and_default_gpu() {
    let opt_in: bool = kani::any();
    assert!(!is_pci_device_allowed_in_l1(
        PCI_VENDOR_SAMSUNG,
        PCI_DEVICE_HOST_NVME_A,
        opt_in
    ));
    assert!(!is_pci_device_allowed_in_l1(
        PCI_VENDOR_SAMSUNG,
        PCI_DEVICE_HOST_NVME_B,
        opt_in
    ));
    assert!(!is_pci_device_allowed_in_l1(
        PCI_VENDOR_NVIDIA,
        PCI_DEVICE_HOST_RTX4090,
        false
    ));
    assert!(!is_pci_device_allowed_in_l1(0, 0, opt_in));
    assert!(!is_pci_device_allowed_in_l1(0xFFFF, 0xFFFF, opt_in));
}

#[kani::proof]
fn kani_ssh_mcp_nfs_fail_closed() {
    let bind: u32 = kani::any();
    let port: u16 = kani::any();
    let pw: bool = kani::any();
    let kbd: bool = kani::any();
    let root_yes: bool = kani::any();
    if is_ssh_surface_hardened(bind, port, pw, kbd, root_yes) {
        assert!(bind == 0x7F00_0001 && port >= 1024 && !pw && !kbd && !root_yes);
    }

    let tok: bool = kani::any();
    let l2: bool = kani::any();
    let granted: u32 = kani::any();
    let req: u32 = kani::any();
    if is_mcp_call_authorized(tok, l2, granted, req) {
        assert!(tok && req != 0 && (req & granted) == req);
        assert!(!l2 || (req & 0b0111) == 0);
    }

    let rs: bool = kani::any();
    let asq: bool = kani::any();
    let auid: u32 = kani::any();
    let cuid: u32 = kani::any();
    if let Some(eff) = is_nfs_export_isolated(rs, asq, auid, cuid) {
        assert!(rs && auid != 0);
        if asq || cuid == 0 {
            assert!(eff == auid);
        }
    }
}

#[kani::proof]
fn kani_rdma_rkey_checks_bounds_and_no_overflow() {
    let active: bool = kani::any();
    let pd1: u32 = kani::any();
    let pd2: u32 = kani::any();
    let g1: u32 = kani::any();
    let g2: u32 = kani::any();
    let k1: u32 = kani::any();
    let k2: u32 = kani::any();
    let mp: u8 = kani::any();
    let rp: u8 = kani::any();
    let mb: u64 = kani::any();
    let ml: u64 = kani::any();
    let rb: u64 = kani::any();
    let rl: u64 = kani::any();
    if is_rdma_rkey_access_isolated(active, pd1, pd2, g1, g2, k1, k2, mp, rp, mb, ml, rb, rl) {
        assert!(active && pd1 == pd2 && g1 == g2 && k1 == k2);
        assert!(rp != 0 && (rp & mp) == rp);
        assert!(ml > 0 && rl > 0);
        assert!(rb >= mb);
        assert!((rb as u128) + (rl as u128) <= (mb as u128) + (ml as u128));
    }
}

#[kani::proof]
fn kani_m32_latch_never_seals_clean_with_violation() {
    let v: u32 = kani::any();
    let tripped: bool = kani::any();
    let sealed: bool = kani::any();
    let word = pack_m32_latch(v, tripped, sealed);
    let (uv, ut, us) = unpack_m32_latch(word);
    assert!(uv == v && ut == tripped);
    if tripped || v > 0 {
        assert!(!us);
    }
}
