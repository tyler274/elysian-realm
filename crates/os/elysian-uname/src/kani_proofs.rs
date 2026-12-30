//! Unconstrained (assume-free) Kani harnesses for `elysian-uname`.

use super::*;

#[kani::proof]
fn kani_operating_system_total_and_exact() {
    assert_eq!(operating_system("Elysia"), OS_NAME_ELYSIA);
    assert_eq!(operating_system("Linux"), OS_NAME_LINUX);
    assert_eq!(operating_system(""), UNKNOWN_FIELD);
    assert_eq!(operating_system("FreeBSD"), "FreeBSD");
}

#[kani::proof]
fn kani_parse_flags_single_byte_sound() {
    let b: u8 = kani::any();
    if b.is_ascii() && b != 0 {
        let mut flags = UnameFlags::default();
        let res = apply_short_flag(&mut flags, char::from(b));
        match b {
            b'a' => {
                assert!(res.is_ok() && flags == UnameFlags::all_fields());
            }
            b's' | b'n' | b'r' | b'v' | b'm' | b'p' | b'i' | b'o' => {
                assert!(res.is_ok() && flags.any_selected());
            }
            _ => {
                assert!(matches!(res, Err(UnameError::InvalidOption(_))));
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_sanitize_field_bounded_and_clean() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let mut s = String::with_capacity(2);
    s.push(char::from(b0 & 0x7f));
    s.push(char::from(b1 & 0x7f));
    let clean = sanitize_field(&s);
    assert!(clean.len() <= MAX_UTS_FIELD_BYTES);
    assert!(clean.bytes().all(|b| b >= 0x20 && b != 0x7f));
}

#[kani::proof]
#[kani::unwind(16)]
fn kani_format_uname_all_omits_unknown_pi() {
    let info = UtsInfo {
        sysname: "Elysia".to_string(),
        nodename: "n".to_string(),
        release: "7.4.0-elysia".to_string(),
        version: "v".to_string(),
        machine: "x86_64".to_string(),
    };
    let out = format_uname(&info, UnameFlags::all_fields());
    assert!(out.starts_with("Elysia "));
    assert!(out.ends_with(" ElyOS"));
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_kernel_release_major_minor_no_overflow() {
    let d0: u8 = kani::any();
    let d1: u8 = kani::any();
    if d0 <= 9 && d1 <= 9 {
        let mut s = String::with_capacity(2);
        s.push(char::from(b'0' + d0));
        s.push(char::from(b'0' + d1));
        assert_eq!(
            parse_ascii_u32_prefix(&s),
            Some(u32::from(d0) * 10 + u32::from(d1))
        );
    }
}
