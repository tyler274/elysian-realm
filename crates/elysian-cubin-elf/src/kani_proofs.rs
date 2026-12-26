// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded Kani model-checking proofs (zero `kani::assume`) for
//! `elysian-cubin-elf` (`DAB-1603`).

use crate::compress::{
    MAX_COMPRESSED_BYTES, MAX_COMPRESSION_RATIO, MAX_DECOMPRESSED_BYTES, check_decompression_budget,
};
use crate::elf64::{NvInfoFormat, decode_nv_info_format};
use crate::error::CubinError;
use crate::router::{
    AtomicCubinCacheLatch, CACHE_LATCH_FAULT_BIT, CACHE_NATIVE_SHIFT, CACHE_PTX_SHIFT,
    CACHE_TIER_COUNTER_MASK, RouteTier, RoutingRequest, pack_cache_latch, route_kernel_artifact,
    unpack_cache_latch,
};

#[kani::proof]
fn kani_decompression_budget_prevents_bomb() {
    let comp: usize = kani::any();
    let uncomp: usize = kani::any();
    let res = check_decompression_budget(comp, uncomp);
    if res.is_ok() {
        assert!(comp <= MAX_COMPRESSED_BYTES);
        assert!(uncomp <= MAX_DECOMPRESSED_BYTES);
        if uncomp > 0 {
            assert!(comp > 0);
            if let Some(cap) = comp.checked_mul(MAX_COMPRESSION_RATIO) {
                assert!(uncomp <= cap);
            }
        }
    }
}

#[kani::proof]
fn kani_route_tier_precedence() {
    let has_native: bool = kani::any();
    let has_ptx: bool = kani::any();
    let has_cubin: bool = kani::any();
    let allow_sass: bool = kani::any();
    let res = route_kernel_artifact(RoutingRequest {
        has_native_lib_symbol: has_native,
        has_compatible_ptx: has_ptx,
        has_compatible_cubin: has_cubin,
        allow_sass_fallback: allow_sass,
    });
    if has_native {
        assert_eq!(res, Ok(RouteTier::NativeLibFastPath));
    } else if has_ptx {
        assert_eq!(res, Ok(RouteTier::FatbinPtx));
    } else if has_cubin && allow_sass {
        assert_eq!(res, Ok(RouteTier::StrippedSass));
    } else {
        assert_eq!(res, Err(CubinError::NoCompatibleArtifact));
    }
}

#[kani::proof]
fn kani_cache_latch_pack_unpack_bijection() {
    let faulted: bool = kani::any();
    let n: u32 = kani::any();
    let p: u32 = kani::any();
    let s: u32 = kani::any();

    assert_eq!(
        CACHE_LATCH_FAULT_BIT & (CACHE_TIER_COUNTER_MASK << CACHE_NATIVE_SHIFT),
        0
    );
    assert_eq!(
        CACHE_LATCH_FAULT_BIT & (CACHE_TIER_COUNTER_MASK << CACHE_PTX_SHIFT),
        0
    );
    assert_eq!(CACHE_LATCH_FAULT_BIT & CACHE_TIER_COUNTER_MASK, 0);

    let word = pack_cache_latch(faulted, n, p, s);
    let (f2, n2, p2, s2) = unpack_cache_latch(word);
    assert_eq!(f2, faulted);
    assert_eq!(n2, n & (CACHE_TIER_COUNTER_MASK as u32));
    assert_eq!(p2, p & (CACHE_TIER_COUNTER_MASK as u32));
    assert_eq!(s2, s & (CACHE_TIER_COUNTER_MASK as u32));
}

#[kani::proof]
#[kani::unwind(2)]
fn kani_cache_latch_fault_absorbing() {
    let latch = AtomicCubinCacheLatch::new();
    latch.trip_fault();
    assert!(latch.snapshot().faulted);
    assert_eq!(
        latch.record_route(RouteTier::NativeLibFastPath),
        Err(CubinError::CacheFaulted)
    );
    assert_eq!(
        latch.record_route(RouteTier::FatbinPtx),
        Err(CubinError::CacheFaulted)
    );
    assert_eq!(
        latch.record_route(RouteTier::StrippedSass),
        Err(CubinError::CacheFaulted)
    );
}

#[kani::proof]
fn kani_nv_info_format_decode() {
    let b: u8 = kani::any();
    let fmt = decode_nv_info_format(b);
    match b {
        1 => assert_eq!(fmt, Some(NvInfoFormat::Nval)),
        2 => assert_eq!(fmt, Some(NvInfoFormat::Bval)),
        3 => assert_eq!(fmt, Some(NvInfoFormat::Hval)),
        4 => assert_eq!(fmt, Some(NvInfoFormat::Sval)),
        _ => assert_eq!(fmt, None),
    }
}
