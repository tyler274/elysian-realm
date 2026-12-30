// Unbounded Verus SMT invariants for Wave 74 Track 74J: GPU conformance,
// PCIe P2P BAR1/ACS bounce fallback, GPU tier/poison guards, and OpenZFS
// fail-closed import policy (DAB-1301, DAB-1213). Zero verifier escapes.

use vstd::prelude::*;

verus! {

pub spec const MAX_SPIRV_MINOR: int = 6;
pub spec const MAX_SPIRV_WORDS: int = 16777216;
pub spec const MIN_CUDA_MAJOR: int = 11;
pub spec const MAX_CUDA_MAJOR: int = 13;
pub spec const MAX_STATIC_SMEM_BYTES: int = 49152;
pub spec const MAX_DYNAMIC_SMEM_BYTES: int = 233472;
pub spec const MAX_DESCRIPTOR_BINDINGS: int = 1024;
pub spec const MAX_PUSH_CONSTANT_BYTES: int = 128;
pub spec const PCI_POISON_ID: u16 = 0xFFFFu16;
pub spec const PCI_INVALID_ID: u16 = 0x0000u16;
pub spec const P2P_PAGE_SIZE: int = 4096;

pub open spec fn spirv_version_ok(major: int, minor: int) -> bool {
    major == 1 && minor >= 0 && minor <= MAX_SPIRV_MINOR
}

pub open spec fn cuda_abi_ok(compiled_maj: int, compiled_min: int, rt_maj: int, rt_min: int, bridge: bool) -> bool {
    compiled_maj >= MIN_CUDA_MAJOR
        && compiled_maj <= MAX_CUDA_MAJOR
        && rt_maj >= MIN_CUDA_MAJOR
        && rt_maj <= MAX_CUDA_MAJOR
        && ((compiled_maj == rt_maj && rt_min >= compiled_min)
            || (bridge && rt_maj > compiled_maj))
}

pub open spec fn kms_plane_fits(x: int, y: int, w: int, h: int, cw: int, ch: int) -> bool {
    x >= 0 && y >= 0 && w > 0 && h > 0 && cw > 0 && ch > 0
        && x + w <= cw && y + h <= ch
}

pub open spec fn acs_isolated(sv: bool, tb: bool, rr: bool, uf_off: bool) -> bool {
    sv && tb && rr && uf_off
}

pub open spec fn p2p_direct_allowed(len: int, bar1_free: int, isolated: bool, poison: bool) -> bool {
    isolated && !poison && len > 0 && len % P2P_PAGE_SIZE == 0 && len <= bar1_free
}

pub open spec fn pci_id_valid(vendor: u16, device: u16) -> bool {
    vendor != PCI_INVALID_ID && vendor != PCI_POISON_ID
        && device != PCI_INVALID_ID && device != PCI_POISON_ID
}

pub open spec fn zfs_rw_allowed(unknown_cnt: int, active_mask: u32, rw_mask: u32, gate_mask: u32) -> bool {
    unknown_cnt == 0 && ((active_mask & (!rw_mask | gate_mask)) == 0u32)
}

proof fn theorem_spirv_minor_bounded(major: int, minor: int)
    requires spirv_version_ok(major, minor)
    ensures major == 1 && minor <= 6
{}

proof fn theorem_spirv_rejects_future_minor()
    ensures !spirv_version_ok(1, 7)
{}

proof fn theorem_cuda_same_major_requires_non_decreasing_minor(m: int, cmin: int, rmin: int)
    requires
        m >= MIN_CUDA_MAJOR && m <= MAX_CUDA_MAJOR,
        cuda_abi_ok(m, cmin, m, rmin, false),
    ensures
        rmin >= cmin
{}

proof fn theorem_cuda_cross_major_blocked_without_bridge(cmaj: int, rmaj: int)
    requires cmaj != rmaj
    ensures !cuda_abi_ok(cmaj, 0, rmaj, 0, false)
{}

proof fn theorem_cuda_downgrade_blocked_even_with_bridge(cmaj: int, rmaj: int)
    requires rmaj < cmaj
    ensures !cuda_abi_ok(cmaj, 0, rmaj, 0, true)
{}

proof fn theorem_kms_plane_strict_bounds(x: int, y: int, w: int, h: int, cw: int, ch: int)
    requires kms_plane_fits(x, y, w, h, cw, ch)
    ensures x < cw && y < ch && w <= cw && h <= ch
{}

proof fn theorem_acs_requires_all_four_bits(sv: bool, tb: bool, rr: bool, uf_off: bool)
    requires acs_isolated(sv, tb, rr, uf_off)
    ensures sv && tb && rr && uf_off
{}

proof fn theorem_p2p_poison_bar1_forces_fallback(len: int, bar1_free: int, isolated: bool)
    ensures !p2p_direct_allowed(len, bar1_free, isolated, true)
{}

proof fn theorem_p2p_exhaustion_blocks_direct(len: int, bar1_free: int, isolated: bool)
    requires len > bar1_free
    ensures !p2p_direct_allowed(len, bar1_free, isolated, false)
{}

proof fn theorem_p2p_unaligned_blocks_direct(len: int, bar1_free: int)
    requires len % P2P_PAGE_SIZE != 0
    ensures !p2p_direct_allowed(len, bar1_free, true, false)
{}

proof fn theorem_pci_poison_id_always_rejected(vendor: u16, device: u16)
    ensures
        !pci_id_valid(PCI_POISON_ID, device),
        !pci_id_valid(vendor, PCI_POISON_ID),
        !pci_id_valid(PCI_INVALID_ID, device),
{}

proof fn theorem_zfs_unknown_active_forbids_rw(unknown_cnt: int, active: u32, rw: u32, gate: u32)
    requires unknown_cnt > 0
    ensures !zfs_rw_allowed(unknown_cnt, active, rw, gate)
{}

proof fn theorem_zfs_for_write_gate_is_hard_floor(active: u32, rw: u32, gate: u32)
    requires (active & gate) != 0u32
    ensures !zfs_rw_allowed(0, active, rw, gate)
{
    assert(((active & gate) != 0u32) ==> ((active & (!rw | gate)) != 0u32)) by (bit_vector);
}

proof fn theorem_limits_consistent()
    ensures
        MAX_DYNAMIC_SMEM_BYTES > MAX_STATIC_SMEM_BYTES,
        MAX_SPIRV_WORDS == 16777216,
        MAX_DESCRIPTOR_BINDINGS == 1024,
        MAX_PUSH_CONSTANT_BYTES == 128,
{}

} // verus!

fn main() {}
