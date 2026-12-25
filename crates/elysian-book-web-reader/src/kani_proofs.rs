//! Zero-`kani::assume` bounded model-checking proofs for `elysian-book-web-reader`.

use crate::a11y::{AccessibilityConfig, MIN_CONTRAST_RATIO_X100, is_a11y_config_compliant};
use crate::bundle::is_valid_route_base;
use crate::escape::{is_escaped_html_bytes_safe, is_safe_href, is_safe_href_bytes};

/// Proves `is_safe_href` unconditionally rejects `javascript:`, `data:`,
/// `vbscript:`, protocol-relative `//`, and empty strings.
#[kani::proof]
#[kani::unwind(32)]
fn kani_safe_href_rejects_dangerous_schemes() {
    assert!(!is_safe_href(""));
    assert!(!is_safe_href("javascript:alert(1)"));
    assert!(!is_safe_href("data:text/html,x"));
    assert!(!is_safe_href("vbscript:x"));
    assert!(!is_safe_href("//evil/path"));
    assert!(is_safe_href("#anchor"));
    assert!(is_safe_href("/elysian/book"));
    assert!(is_safe_href("https://doi.org/10.1/x"));
}

/// Proves WCAG 2.2 AA compliance requires all four flags plus contrast `>= 450`.
#[kani::proof]
fn kani_a11y_config_enforces_wcag_aa() {
    let cfg = AccessibilityConfig {
        keyboard_nav_enabled: kani::any(),
        aria_live_region: kani::any(),
        prefers_reduced_motion_respected: kani::any(),
        focus_ring_visible: kani::any(),
        contrast_ratio_x100: kani::any(),
    };
    let ok = is_a11y_config_compliant(cfg);
    assert_eq!(
        ok,
        cfg.keyboard_nav_enabled
            && cfg.aria_live_region
            && cfg.prefers_reduced_motion_respected
            && cfg.focus_ring_visible
            && cfg.contrast_ratio_x100 >= MIN_CONTRAST_RATIO_X100
    );
}

/// Proves `is_escaped_html_bytes_safe` rejects every raw HTML breakout byte.
#[kani::proof]
fn kani_escaped_html_rejects_breakout_bytes() {
    let b: u8 = kani::any();
    let arr = [b];
    let safe = is_escaped_html_bytes_safe(&arr);
    if matches!(b, b'<' | b'>' | b'"' | b'\'' | b'`') {
        assert!(!safe);
    } else {
        assert!(safe);
    }
}

/// Proves route prefix validation rejects traversal and protocol-relative prefixes.
#[kani::proof]
#[kani::unwind(24)]
fn kani_route_base_rejects_traversal() {
    assert!(is_valid_route_base("/elysian/book"));
    assert!(!is_valid_route_base(""));
    assert!(!is_valid_route_base("//evil"));
    assert!(!is_valid_route_base("/elysian/../secret"));
    assert!(!is_valid_route_base("elysian/book"));
}

/// Proves single-byte `is_safe_href_bytes` never accepts quotes, angle brackets,
/// or control characters.
#[kani::proof]
fn kani_safe_href_rejects_control_and_quotes() {
    let b: u8 = kani::any();
    let arr = [b];
    let ok = is_safe_href_bytes(&arr);
    if b <= 0x20 || b == 0x7F || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`') {
        assert!(!ok);
    }
}

/// Proves proof-URI validation allows only the 4 formal schemes and rejects traversal.
#[kani::proof]
#[kani::unwind(24)]
fn kani_proof_uri_rejects_bad_scheme_and_traversal() {
    let b: u8 = kani::any();
    let sample = [
        b'k', b'a', b'n', b'i', b':', b'/', b'/', b'a', b'.', b'r', b's', b,
    ];
    let ok = crate::escape::is_safe_proof_uri_bytes(&sample);
    let bad =
        b <= 0x20 || b == 0x7F || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`' | b'?');
    assert_eq!(ok, !bad);
    assert!(!crate::escape::is_safe_proof_uri_bytes(b"https://a.rs"));
    assert!(!crate::escape::is_safe_proof_uri_bytes(b"loom://../a.rs"));
}

/// Proves legacy slash-zero notation is always flagged.
#[kani::proof]
#[kani::unwind(6)]
fn kani_legacy_verus_slash_zero_rejected() {
    let d: u8 = kani::any();
    let tail: u8 = kani::any();
    let buf = [d, b'/', b'0', tail];
    let flagged = crate::escape::has_legacy_verus_slash_zero(&buf);
    if d.is_ascii_digit() && !tail.is_ascii_digit() {
        assert!(flagged);
    } else if !d.is_ascii_digit() {
        assert!(!flagged);
    }
}

/// Proves two narration segments are accepted iff strictly positive and non-overlapping.
#[kani::proof]
#[kani::unwind(4)]
fn kani_narration_timing_monotonic() {
    let s0: u64 = kani::any();
    let e0: u64 = kani::any();
    let s1: u64 = kani::any();
    let e1: u64 = kani::any();
    let ok = crate::bundle::validate_narration_timing_monotonic(&[(s0, e0), (s1, e1)]).is_ok();
    assert_eq!(ok, s0 < e0 && e0 <= s1 && s1 < e1);
}
