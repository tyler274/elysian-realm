//! Zero-`kani::assume` bounded model-checking proofs for `elysian-book-citations`.

use crate::audit::validate_bib_key;
use crate::doi::{validate_registrant_bytes, validate_suffix_bytes};
use crate::proof_narration::{MAX_COVERAGE_BPS, coverage_bps};
use crate::source_ref::{SHA1_HEX_LEN, validate_commit_sha_bytes, validate_source_path_bytes};

#[kani::proof]
#[kani::unwind(6)]
fn kani_doi_registrant_and_suffix_reject_injection() {
    let r = [
        kani::any::<u8>(),
        kani::any::<u8>(),
        kani::any::<u8>(),
        kani::any::<u8>(),
    ];
    if validate_registrant_bytes(&r).is_ok() {
        assert!(r[0].is_ascii_digit() && r[3].is_ascii_digit());
        assert!(r.iter().all(|b| b.is_ascii_digit() || *b == b'.'));
    }

    let s = [kani::any::<u8>(), kani::any::<u8>()];
    if validate_suffix_bytes(&s).is_ok() {
        assert!(s[0] > 0x20 && s[0] != 0x7F);
        assert!(s[1] > 0x20 && s[1] != 0x7F);
        assert!(!matches!(
            s[1],
            b'"' | b'\'' | b'<' | b'>' | b'#' | b'?' | b'\\' | b'.' | b',' | b';'
        ));
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_source_path_rejects_traversal_and_abs() {
    let raw = [kani::any::<u8>(), kani::any::<u8>()];
    if validate_source_path_bytes(&raw).is_ok() {
        assert!(raw[0] != b'/' && raw[1] != b'/');
        assert!(raw != *b"..");
        assert!(raw[0] != b'\\' && raw[1] != b'\\');
        assert!(raw[0] >= 0x20 && raw[1] >= 0x20 && raw[0] != 0x7F && raw[1] != 0x7F);
    }
}

#[kani::proof]
#[kani::unwind(42)]
fn kani_commit_sha_exact_len_and_lowercase_hex() {
    let first: u8 = kani::any();
    let last: u8 = kani::any();
    let mut bytes = [b'a'; SHA1_HEX_LEN];
    bytes[0] = first;
    bytes[SHA1_HEX_LEN - 1] = last;
    let ok = validate_commit_sha_bytes(&bytes).is_ok();
    let first_hex = first.is_ascii_digit() || (b'a'..=b'f').contains(&first);
    let last_hex = last.is_ascii_digit() || (b'a'..=b'f').contains(&last);
    assert_eq!(ok, first_hex && last_hex);
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_bib_key_starts_alpha_and_safe_chars() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let bytes = [b0, b1];
    let Ok(key) = core::str::from_utf8(&bytes) else {
        return;
    };
    let ok = validate_bib_key(key).is_ok();
    let expected = b0.is_ascii_alphabetic()
        && (b1.is_ascii_alphanumeric() || matches!(b1, b':' | b'_' | b'-' | b'.'));
    assert_eq!(ok, expected);
}

#[kani::proof]
fn kani_coverage_bps_bounded_and_monotone() {
    let a: usize = kani::any();
    let b: usize = kani::any();
    // Avoid symbolic 128-bit division blowup in CBMC by checking representative
    // denominators (including 0, prime, non-divisor, and 10_000). The general
    // unbounded (a, b, total) proof lives in
    // formal/verus/w70i_book_proof_narration_invariants.rs.
    for total in [0usize, 1, 3, 6, 7, 100, 10_000] {
        let ba = coverage_bps(a, total);
        let bb = coverage_bps(b, total);
        assert!(ba <= MAX_COVERAGE_BPS);
        assert!(bb <= MAX_COVERAGE_BPS);
        if total == 0 {
            assert_eq!(ba, 0);
            assert_eq!(bb, 0);
        } else if a <= b {
            assert!(ba <= bb);
        }
    }
}
