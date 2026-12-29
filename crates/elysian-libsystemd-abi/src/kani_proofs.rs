//! Unconstrained (assume-free) Kani harnesses for `elysian-libsystemd-abi`.

use crate::core::{bus_error_name_for_errno, bus_error_name_to_errno};
use crate::id128::{format_id128_hex, format_id128_uuid, parse_id128_bytes, tag_uuid_v4};

#[kani::proof]
#[kani::unwind(37)]
fn kani_id128_hex_roundtrip_and_v4_tag() {
    let raw: [u8; 16] = kani::any();
    let id = tag_uuid_v4(raw);
    assert_eq!(id.bytes[6] & 0xf0, 0x40);
    assert_eq!(id.bytes[8] & 0xc0, 0x80);
    let hex = format_id128_hex(id);
    assert_eq!(hex[32], 0);
    assert_eq!(parse_id128_bytes(&hex[..32]), Some(id));
}

#[kani::proof]
#[kani::unwind(40)]
fn kani_id128_uuid_roundtrip() {
    let raw: [u8; 16] = kani::any();
    let id = tag_uuid_v4(raw);
    let uuid = format_id128_uuid(id);
    assert_eq!(uuid[8], b'-');
    assert_eq!(uuid[13], b'-');
    assert_eq!(uuid[18], b'-');
    assert_eq!(uuid[23], b'-');
    assert_eq!(uuid[36], 0);
    assert_eq!(parse_id128_bytes(&uuid[..36]), Some(id));
}

#[kani::proof]
fn kani_bus_error_errno_mapping_total_and_nul_terminated() {
    let errno: i32 = kani::any();
    let name = bus_error_name_for_errno(errno);
    assert!(!name.is_empty());
    assert_eq!(name[name.len() - 1], 0);
    assert_eq!(
        bus_error_name_to_errno("org.freedesktop.DBus.Error.InvalidArgs"),
        22
    );
    assert_eq!(
        bus_error_name_to_errno("org.freedesktop.DBus.Error.NotSupported"),
        95
    );
}

#[kani::proof]
fn kani_normalize_bus_error_errno_preserves_zero_and_negates_pos() {
    let err: i32 = kani::any();
    let out = crate::core::normalize_bus_error_errno(err);
    if err == 0 {
        assert_eq!(out, 0);
    } else if err > 0 {
        assert_eq!(out, -err);
        assert!(out < 0);
    } else {
        assert_eq!(out, err);
        assert!(out < 0);
    }
}
