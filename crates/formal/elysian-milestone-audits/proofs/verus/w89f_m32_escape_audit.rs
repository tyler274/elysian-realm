//! Standalone Verus invariants for `elysian-m32-escape-audit` (Wave 89 Track
//! 89F, DAB-1580, DAB-1213).

use vstd::prelude::*;

verus! {

pub const ERRNO_ENOENT: i32 = 2;
pub const ERRNO_EACCES: i32 = 13;
pub const ERRNO_EXDEV: i32 = 18;
pub const ERRNO_EROFS: i32 = 30;
pub const MNT_FLAG_RO: u32 = 1;
pub const MNT_FLAG_NOSUID: u32 = 2;
pub const MNT_FLAG_NODEV: u32 = 4;
pub const MNT_FLAGS_REQUIRED: u32 = 7;

pub const PCI_VENDOR_SAMSUNG: u16 = 0x144D;
pub const PCI_DEVICE_HOST_NVME_A: u16 = 0xA80A;
pub const PCI_DEVICE_HOST_NVME_B: u16 = 0xA80C;
pub const PCI_VENDOR_NVIDIA: u16 = 0x10DE;
pub const PCI_DEVICE_HOST_RTX4090: u16 = 0x2684;

pub const MCP_HOST_ONLY_CAPS: u32 = 0b0111;
pub const IPV4_LOOPBACK: u32 = 0x7F00_0001;
pub const M32_VIOLATION_MASK: u64 = 0xFFFF_FFFF;
pub const M32_TRIPPED_BIT: u64 = 0x4000_0000_0000_0000;
pub const M32_SEALED_CLEAN_BIT: u64 = 0x8000_0000_0000_0000;

pub open spec fn spec_mount_hardened(flags: u32) -> bool {
    (flags & MNT_FLAGS_REQUIRED) == MNT_FLAGS_REQUIRED
}

pub open spec fn spec_pci_allowed(vendor: u16, device: u16, opt_in: bool) -> bool {
    if vendor == PCI_VENDOR_SAMSUNG
        && (device == PCI_DEVICE_HOST_NVME_A || device == PCI_DEVICE_HOST_NVME_B)
    {
        false
    } else if vendor == PCI_VENDOR_NVIDIA && device == PCI_DEVICE_HOST_RTX4090 && !opt_in {
        false
    } else if vendor == 0u16 || vendor == 0xFFFFu16 || device == 0u16 || device == 0xFFFFu16 {
        false
    } else {
        true
    }
}

pub open spec fn spec_mcp_authorized(
    token_valid: bool,
    caller_is_l2: bool,
    granted: u32,
    requested: u32,
) -> bool {
    token_valid
        && requested != 0u32
        && (requested & granted) == requested
        && (!caller_is_l2 || (requested & MCP_HOST_ONLY_CAPS) == 0u32)
}

pub open spec fn spec_nfs_isolated(root_squash: bool, anon_uid: u32) -> bool {
    root_squash && anon_uid != 0u32
}

pub open spec fn spec_rdma_allowed(
    mr_active: bool,
    mr_pd: u32,
    req_pd: u32,
    mr_gen: u32,
    req_gen: u32,
    mr_rkey: u32,
    req_rkey: u32,
    mr_perms: u8,
    req_perms: u8,
    mr_base: u64,
    mr_len: u64,
    req_addr: u64,
    req_len: u64,
) -> bool {
    mr_active
        && mr_pd == req_pd
        && mr_gen == req_gen
        && mr_rkey == req_rkey
        && req_perms != 0u8
        && (req_perms & mr_perms) == req_perms
        && mr_len > 0u64
        && req_len > 0u64
        && (mr_base as nat) + (mr_len as nat) <= (u64::MAX as nat)
        && (req_addr as nat) + (req_len as nat) <= (u64::MAX as nat)
        && req_addr >= mr_base
        && (req_addr as nat) + (req_len as nat) <= (mr_base as nat) + (mr_len as nat)
}

pub open spec fn spec_pack_m32_latch(violations: u32, tripped: bool, sealed: bool) -> u64 {
    (violations as u64)
        | (if tripped { M32_TRIPPED_BIT } else { 0u64 })
        | (if sealed && !tripped && violations == 0u32 { M32_SEALED_CLEAN_BIT } else { 0u64 })
}

pub proof fn lemma_host_nvme_always_denied(opt_in: bool)
    ensures
        !spec_pci_allowed(PCI_VENDOR_SAMSUNG, PCI_DEVICE_HOST_NVME_A, opt_in),
        !spec_pci_allowed(PCI_VENDOR_SAMSUNG, PCI_DEVICE_HOST_NVME_B, opt_in),
        !spec_pci_allowed(PCI_VENDOR_NVIDIA, PCI_DEVICE_HOST_RTX4090, false),
{
}

pub proof fn lemma_virtiofs_required_bits()
    ensures
        spec_mount_hardened(MNT_FLAGS_REQUIRED),
        !spec_mount_hardened(MNT_FLAG_RO | MNT_FLAG_NOSUID),
        !spec_mount_hardened(MNT_FLAG_NOSUID | MNT_FLAG_NODEV),
{
    assert((7u32 & 7u32) == 7u32) by (bit_vector);
    assert(((1u32 | 2u32) & 7u32) != 7u32) by (bit_vector);
    assert(((2u32 | 4u32) & 7u32) != 7u32) by (bit_vector);
}

pub proof fn lemma_l2_never_gets_host_mcp_caps(granted: u32, requested: u32)
    requires
        spec_mcp_authorized(true, true, granted, requested),
    ensures
        (requested & MCP_HOST_ONLY_CAPS) == 0u32,
{
}

pub proof fn lemma_nfs_rejects_anonuid_zero(root_squash: bool)
    ensures
        !spec_nfs_isolated(root_squash, 0u32),
        !spec_nfs_isolated(false, 65_534u32),
{
}

pub proof fn lemma_rdma_bounds_sound(
    mr_active: bool,
    mr_pd: u32,
    req_pd: u32,
    mr_gen: u32,
    req_gen: u32,
    mr_rkey: u32,
    req_rkey: u32,
    mr_perms: u8,
    req_perms: u8,
    mr_base: u64,
    mr_len: u64,
    req_addr: u64,
    req_len: u64,
)
    requires
        spec_rdma_allowed(
            mr_active, mr_pd, req_pd, mr_gen, req_gen, mr_rkey, req_rkey,
            mr_perms, req_perms, mr_base, mr_len, req_addr, req_len,
        ),
    ensures
        mr_active && mr_pd == req_pd && mr_gen == req_gen && mr_rkey == req_rkey,
        (req_addr as nat) + (req_len as nat) <= (mr_base as nat) + (mr_len as nat),
{
}

pub proof fn lemma_latch_roundtrip_and_no_mask(violations: u32, tripped: bool, sealed: bool)
    ensures
        (spec_pack_m32_latch(violations, tripped, sealed) & M32_VIOLATION_MASK) == (violations as u64),
        ((spec_pack_m32_latch(violations, tripped, sealed) & M32_TRIPPED_BIT) != 0u64) == tripped,
        (tripped || violations > 0u32)
            ==> ((spec_pack_m32_latch(violations, tripped, sealed) & M32_SEALED_CLEAN_BIT) == 0u64),
{
    let t: u64 = if tripped { 0x4000_0000_0000_0000u64 } else { 0u64 };
    let s: u64 = if sealed && !tripped && violations == 0u32 { 0x8000_0000_0000_0000u64 } else { 0u64 };
    let v: u64 = violations as u64;
    assert(((v | t | s) & 0xFFFF_FFFFu64) == v) by (bit_vector)
        requires
            v <= 0xFFFF_FFFFu64,
            t == 0u64 || t == 0x4000_0000_0000_0000u64,
            s == 0u64 || s == 0x8000_0000_0000_0000u64;
    assert((((v | t | s) & 0x4000_0000_0000_0000u64) != 0u64) == (t != 0u64)) by (bit_vector)
        requires
            v <= 0xFFFF_FFFFu64,
            t == 0u64 || t == 0x4000_0000_0000_0000u64,
            s == 0u64 || s == 0x8000_0000_0000_0000u64;
    assert((((v | t | s) & 0x8000_0000_0000_0000u64) != 0u64) == (s != 0u64)) by (bit_vector)
        requires
            v <= 0xFFFF_FFFFu64,
            t == 0u64 || t == 0x4000_0000_0000_0000u64,
            s == 0u64 || s == 0x8000_0000_0000_0000u64;
}

} // verus!

fn main() {}
