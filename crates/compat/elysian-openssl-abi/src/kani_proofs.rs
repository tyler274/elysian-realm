//! Zero-assume CBMC proof harnesses for `elysian-openssl-abi` (`DAB-3672`).

use crate::ERR_RING_CAPACITY;
use crate::err::{ErrRing, pack_error_code, unpack_error_lib, unpack_error_reason};
use crate::registry::{
    DEPRECATED_LEGACY_SYMBOLS, DeprecationPolicy, RegistryError, resolve_symbol_route,
};
use crate::tls::{encode_alpn_wire, parse_alpn_wire};
use crate::version::OpensslVersion;

#[kani::proof]
fn kani_err_pack_unpack_roundtrip() {
    let lib: u8 = kani::any();
    let reason: u32 = kani::any();
    let packed = pack_error_code(lib, reason);
    assert_eq!(unpack_error_lib(packed), lib);
    assert_eq!(unpack_error_reason(packed), reason & 0x00FF_FFFF);
}

#[kani::proof]
fn kani_err_ring_bounded_eviction() {
    let mut ring = ErrRing::new();
    let mut i: usize = 0;
    while i < ERR_RING_CAPACITY + 2 {
        ring.push_error(1, i as u32, i as u32);
        i += 1;
    }
    assert_eq!(ring.len(), ERR_RING_CAPACITY);
    assert_eq!(ring.dropped_count(), 2);
}

#[kani::proof]
fn kani_version_compat_reflexive_and_ordered() {
    let a_idx: u8 = kani::any();
    let b_idx: u8 = kani::any();
    if (a_idx as usize) < OpensslVersion::ALL.len() && (b_idx as usize) < OpensslVersion::ALL.len()
    {
        let a = OpensslVersion::ALL[a_idx as usize];
        let b = OpensslVersion::ALL[b_idx as usize];
        assert!(a.is_compatible_with(a));
        assert_eq!(a.is_compatible_with(b), a >= b);
    }
}

#[kani::proof]
fn kani_alpn_wire_roundtrip_single() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let raw = [b0, b1];
    if let Ok(text) = core::str::from_utf8(&raw)
        && let Ok(wire) = encode_alpn_wire(&[text])
        && let Ok(parsed) = parse_alpn_wire(&wire)
    {
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].as_str(), text);
    }
}

#[kani::proof]
fn kani_deprecation_policy_fails_closed() {
    let idx: usize = kani::any();
    if idx < DEPRECATED_LEGACY_SYMBOLS.len() {
        let sym = DEPRECATED_LEGACY_SYMBOLS[idx];
        assert_eq!(
            resolve_symbol_route(sym, DeprecationPolicy::FailClosedReject),
            Err(RegistryError::DeprecatedSymbol)
        );
    }
}
