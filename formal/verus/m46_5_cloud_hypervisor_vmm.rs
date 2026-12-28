// Standalone Verus unbounded formal verification model for elysian-vmm (M46.5 / DAB-1947).
// Proves lifecycle bit-packing injectivity, absorbing Detached state, monotonic epochs,
// poison orthogonality, saturating auth-failure lockout, and M28.6 PCI denylist enforcement.

use vstd::prelude::*;

verus! {

pub const PHASE_CREATED: u64 = 0;
pub const PHASE_CONFIGURED: u64 = 1;
pub const PHASE_RUNNING: u64 = 2;
pub const PHASE_STOPPING: u64 = 3;
pub const PHASE_STOPPED: u64 = 4;
pub const PHASE_DETACHED: u64 = 5;
pub const PHASE_MASK: u64 = 7;

pub const NVME_HOT_UNPLUGGED_BIT: u64 = 8;
pub const MMIO_POISONED_BIT: u64 = 16;
pub const AUTH_FAIL_SHIFT: u32 = 8;
pub const EPOCH_SHIFT: u32 = 16;
pub const MAX_AUTH_FAILURES: u8 = 8;

pub const MIN_MEMORY_MIB: u64 = 4096;
pub const MIN_VCPUS: u32 = 2;
pub const MIN_VSOCK_CID: u32 = 3;
pub const MIN_SSH_PORT: u16 = 1024;
pub const MAX_RPC_SOCKET_BYTES: u64 = 108;
pub const MAX_RPC_LINE_BYTES: u64 = 1024;

pub struct VmmModel {
    pub phase: u64,
    pub hot_unplugged: bool,
    pub poisoned: bool,
    pub auth_failures: u8,
    pub epoch: u32,
}

pub open spec fn wf(s: VmmModel) -> bool {
    s.phase <= PHASE_DETACHED
        && s.auth_failures <= MAX_AUTH_FAILURES
        && (s.phase == PHASE_DETACHED ==> s.hot_unplugged)
}

pub open spec fn is_auth_locked_spec(s: VmmModel) -> bool {
    s.auth_failures >= MAX_AUTH_FAILURES
}

pub open spec fn sat_inc_u32(x: u32) -> u32 {
    if x < u32::MAX { (x + 1) as u32 } else { u32::MAX }
}

pub open spec fn pack_word_spec(s: VmmModel) -> u64 {
    s.phase
        | (if s.hot_unplugged { NVME_HOT_UNPLUGGED_BIT } else { 0u64 })
        | (if s.poisoned { MMIO_POISONED_BIT } else { 0u64 })
        | ((s.auth_failures as u64) << 8)
        | ((s.epoch as u64) << 16)
}

pub open spec fn detach_spec(s: VmmModel) -> VmmModel {
    if s.phase == PHASE_DETACHED && s.hot_unplugged {
        s
    } else {
        VmmModel {
            phase: PHASE_DETACHED,
            hot_unplugged: true,
            poisoned: s.poisoned,
            auth_failures: s.auth_failures,
            epoch: sat_inc_u32(s.epoch),
        }
    }
}

pub open spec fn set_poisoned_spec(s: VmmModel, p: bool) -> VmmModel {
    if !p && s.phase == PHASE_DETACHED {
        s
    } else {
        VmmModel {
            poisoned: p,
            epoch: sat_inc_u32(s.epoch),
            ..s
        }
    }
}

pub open spec fn shutdown_spec(s: VmmModel) -> VmmModel {
    if s.phase == PHASE_CONFIGURED || s.phase == PHASE_RUNNING || s.phase == PHASE_STOPPING {
        VmmModel {
            phase: PHASE_STOPPED,
            epoch: sat_inc_u32(s.epoch),
            ..s
        }
    } else {
        s
    }
}

pub open spec fn record_auth_failure_spec(s: VmmModel) -> VmmModel {
    if s.auth_failures >= MAX_AUTH_FAILURES {
        s
    } else {
        VmmModel {
            auth_failures: (s.auth_failures + 1) as u8,
            ..s
        }
    }
}

pub open spec fn reset_auth_failures_spec(s: VmmModel) -> VmmModel {
    if s.auth_failures >= MAX_AUTH_FAILURES {
        s
    } else {
        VmmModel {
            auth_failures: 0u8,
            ..s
        }
    }
}

pub open spec fn pci_allowed_spec(vendor: u16, device: u16) -> bool {
    !((vendor == 0x144d && device == 0xa80a) || (vendor == 0x144d && device == 0xa80c))
}

pub proof fn proof_detach_establishes_absorbing_and_monotone(s: VmmModel)
    requires
        wf(s),
    ensures
        wf(detach_spec(s)),
        detach_spec(s).phase == PHASE_DETACHED,
        detach_spec(s).hot_unplugged,
        detach_spec(s).epoch >= s.epoch,
        detach_spec(s).auth_failures == s.auth_failures,
        detach_spec(s).poisoned == s.poisoned,
{
}

pub proof fn proof_detached_absorbing_across_ops(s: VmmModel)
    requires
        wf(s),
        s.phase == PHASE_DETACHED,
    ensures
        detach_spec(s) == s,
        shutdown_spec(s) == s,
        set_poisoned_spec(s, false) == s,
        set_poisoned_spec(s, true).phase == PHASE_DETACHED,
        set_poisoned_spec(s, true).hot_unplugged,
        set_poisoned_spec(s, true).poisoned,
        set_poisoned_spec(s, true).epoch >= s.epoch,
{
}

pub proof fn proof_auth_failure_saturating_and_lockout_sticky(s: VmmModel)
    requires
        wf(s),
    ensures
        wf(record_auth_failure_spec(s)),
        record_auth_failure_spec(s).auth_failures >= s.auth_failures,
        record_auth_failure_spec(s).auth_failures <= MAX_AUTH_FAILURES,
        is_auth_locked_spec(s) ==> (
            record_auth_failure_spec(s) == s
                && reset_auth_failures_spec(s) == s
                && is_auth_locked_spec(reset_auth_failures_spec(s))
        ),
{
}

pub proof fn proof_pack_word_fields_disjoint(
    phase: u64,
    hot: bool,
    poison: bool,
    fails: u8,
    epoch: u32,
)
    requires
        phase <= PHASE_DETACHED,
        fails <= MAX_AUTH_FAILURES,
    ensures
        (pack_word_spec(VmmModel { phase, hot_unplugged: hot, poisoned: poison, auth_failures: fails, epoch }) & PHASE_MASK) == phase,
        ((pack_word_spec(VmmModel { phase, hot_unplugged: hot, poisoned: poison, auth_failures: fails, epoch }) & NVME_HOT_UNPLUGGED_BIT) != 0) == hot,
        ((pack_word_spec(VmmModel { phase, hot_unplugged: hot, poisoned: poison, auth_failures: fails, epoch }) & MMIO_POISONED_BIT) != 0) == poison,
        ((pack_word_spec(VmmModel { phase, hot_unplugged: hot, poisoned: poison, auth_failures: fails, epoch }) >> 8) & 0xFF) == fails as u64,
        (pack_word_spec(VmmModel { phase, hot_unplugged: hot, poisoned: poison, auth_failures: fails, epoch }) >> 16) == epoch as u64,
{
    let h_bit: u64 = if hot { NVME_HOT_UNPLUGGED_BIT } else { 0u64 };
    let p_bit: u64 = if poison { MMIO_POISONED_BIT } else { 0u64 };
    let f_val: u64 = fails as u64;
    let e_val: u64 = epoch as u64;
    let w: u64 = phase | h_bit | p_bit | (f_val << 8) | (e_val << 16);
    assert((w & 7u64) == phase) by (bit_vector)
        requires phase <= 5u64, h_bit == 0u64 || h_bit == 8u64, p_bit == 0u64 || p_bit == 16u64, f_val <= 8u64, w == (phase | h_bit | p_bit | (f_val << 8) | (e_val << 16));
    assert(((w & 8u64) != 0u64) == (h_bit != 0u64)) by (bit_vector)
        requires phase <= 5u64, h_bit == 0u64 || h_bit == 8u64, p_bit == 0u64 || p_bit == 16u64, f_val <= 8u64, w == (phase | h_bit | p_bit | (f_val << 8) | (e_val << 16));
    assert(((w & 16u64) != 0u64) == (p_bit != 0u64)) by (bit_vector)
        requires phase <= 5u64, h_bit == 0u64 || h_bit == 8u64, p_bit == 0u64 || p_bit == 16u64, f_val <= 8u64, w == (phase | h_bit | p_bit | (f_val << 8) | (e_val << 16));
    assert(((w >> 8) & 255u64) == f_val) by (bit_vector)
        requires phase <= 5u64, h_bit == 0u64 || h_bit == 8u64, p_bit == 0u64 || p_bit == 16u64, f_val <= 8u64, w == (phase | h_bit | p_bit | (f_val << 8) | (e_val << 16));
    assert((w >> 16) == e_val) by (bit_vector)
        requires phase <= 5u64, h_bit == 0u64 || h_bit == 8u64, p_bit == 0u64 || p_bit == 16u64, f_val <= 8u64, e_val <= 0xFFFF_FFFFu64, w == (phase | h_bit | p_bit | (f_val << 8) | (e_val << 16));
}

pub proof fn proof_m28_6_pci_denylist_blocks_protected_nvme()
    ensures
        !pci_allowed_spec(0x144d, 0xa80a),
        !pci_allowed_spec(0x144d, 0xa80c),
        MIN_MEMORY_MIB == 4096,
        MIN_VCPUS == 2,
        MIN_VSOCK_CID == 3,
        MIN_SSH_PORT == 1024,
        MAX_RPC_SOCKET_BYTES == 108,
        MAX_RPC_LINE_BYTES == 1024,
{
}

} // verus!

fn main() {}
