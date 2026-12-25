// Verus proofs for Elysian Realm CUDA version/layout selector invariants (DAB-798).
// Run directly via scripts/run-verus.sh formal/verus/cuda_vk_version_layout_invariants.rs.

use vstd::prelude::*;

verus! {

pub spec const MIN_SUPPORTED_DRIVER_VERSION: int = 10020;
pub spec const MAX_SUPPORTED_DRIVER_VERSION: int = 13050;
pub spec const DEFAULT_REPORTED_DRIVER_VERSION: int = 13050;
pub spec const CUDA_DEVICE_PROP_COMMON_PREFIX_BYTES: int = 348;
pub spec const CUDA_DEVICE_PROP_SIZE_V12: int = 1032;
pub spec const CUDA_DEVICE_PROP_SIZE_V13: int = 1008;

// Encoded AbiFamily ordinal: 0=V10_2, 1=V11_0, 2=V11_8, 3=V12, 4=V13.
pub open spec fn abi_family_rank(driver_version: int) -> int {
    if driver_version < 11000 {
        0
    } else if driver_version < 11080 {
        1
    } else if driver_version < 12000 {
        2
    } else if driver_version < 13000 {
        3
    } else {
        4
    }
}

pub open spec fn device_prop_size(rank: int) -> int {
    if rank <= 2 {
        728
    } else if rank == 3 {
        CUDA_DEVICE_PROP_SIZE_V12
    } else {
        CUDA_DEVICE_PROP_SIZE_V13
    }
}

pub open spec fn clamp_driver_version(raw: int, min_floor: int) -> int {
    let floor = if min_floor < MIN_SUPPORTED_DRIVER_VERSION {
        MIN_SUPPORTED_DRIVER_VERSION
    } else if min_floor > MAX_SUPPORTED_DRIVER_VERSION {
        MAX_SUPPORTED_DRIVER_VERSION
    } else {
        min_floor
    };
    if raw < floor {
        floor
    } else if raw > MAX_SUPPORTED_DRIVER_VERSION {
        MAX_SUPPORTED_DRIVER_VERSION
    } else {
        raw
    }
}

pub proof fn lemma_abi_family_rank_monotonic(v1: int, v2: int)
    requires
        v1 <= v2,
    ensures
        abi_family_rank(v1) <= abi_family_rank(v2),
        0 <= abi_family_rank(v1) && abi_family_rank(v1) <= 4,
{
}

pub proof fn lemma_common_prefix_fits_all_abi_sizes(driver_version: int)
    ensures
        CUDA_DEVICE_PROP_COMMON_PREFIX_BYTES <= device_prop_size(abi_family_rank(driver_version)),
        device_prop_size(abi_family_rank(driver_version)) <= CUDA_DEVICE_PROP_SIZE_V12,
{
}

pub proof fn lemma_clamp_driver_version_in_range(raw: int, min_floor: int)
    ensures
        MIN_SUPPORTED_DRIVER_VERSION <= clamp_driver_version(raw, min_floor),
        clamp_driver_version(raw, min_floor) <= MAX_SUPPORTED_DRIVER_VERSION,
        (MIN_SUPPORTED_DRIVER_VERSION <= min_floor && min_floor <= MAX_SUPPORTED_DRIVER_VERSION) ==>
            clamp_driver_version(raw, min_floor) >= min_floor,
{
}

pub proof fn lemma_default_driver_is_latest_supported()
    ensures
        DEFAULT_REPORTED_DRIVER_VERSION == MAX_SUPPORTED_DRIVER_VERSION,
        abi_family_rank(DEFAULT_REPORTED_DRIVER_VERSION) == 4,
        device_prop_size(abi_family_rank(DEFAULT_REPORTED_DRIVER_VERSION)) == CUDA_DEVICE_PROP_SIZE_V13,
{
}

fn main() {}

} // verus!
