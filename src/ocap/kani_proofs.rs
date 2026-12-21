//! Zero-`kani::assume` bounded formal verification harnesses for `ocap`.

use super::capcurl::{is_blocked_ipv4_octets, is_port_allowed};
use super::capsudo::{MAX_CAPSUDO_ARGS, check_arg_count};

#[kani::proof]
fn kani_capsudo_arg_count_bounded() {
    let count: usize = kani::any();
    let max_args: usize = kani::any();
    if check_arg_count(count, max_args) {
        assert!(count <= MAX_CAPSUDO_ARGS);
        assert!(count <= max_args);
    }
}

#[kani::proof]
fn kani_capsudo_arg_count_saturation() {
    // Prove arg count limit saturates cleanly at MAX_CAPSUDO_ARGS even when max_args = usize::MAX.
    let count: usize = kani::any();
    assert_eq!(
        check_arg_count(count, usize::MAX),
        count <= MAX_CAPSUDO_ARGS
    );
    assert!(!check_arg_count(MAX_CAPSUDO_ARGS + 1, usize::MAX));
}

#[kani::proof]
fn kani_capcurl_port_and_metadata_ip_guards() {
    let port: u16 = kani::any();
    let allowed = [443u16, 8443u16];
    if is_port_allowed(port, &allowed) {
        assert!(port == 443 || port == 8443);
    }
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    if a == 127 || a == 10 || a == 0 || (a == 169 && b == 254) || (a == 192 && b == 168) {
        assert!(is_blocked_ipv4_octets(a, b));
    }
    if a == 172 && (16..=31).contains(&b) {
        assert!(is_blocked_ipv4_octets(a, b));
    }
    assert!(!is_blocked_ipv4_octets(8, 8));
}
