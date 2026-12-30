//! Zero-`kani::assume` bounded model-checking proofs for `elysian-book-audiobook`.

use crate::alignment::{
    MAX_TIMESTAMP_MS, is_cue_pair_monotonic_non_overlapping, is_cue_span_valid,
};
use crate::epub::{has_balanced_quotes, is_narration_item_clean};
use crate::pronunciation::{
    MAX_PRONUNCIATION_CHARS, MIN_PRONUNCIATION_CHARS, is_valid_ascii_pronunciation_byte,
};
use crate::stardict::{MAX_STARDICT_DICT_BYTES, stardict_range_in_bounds};
use crate::zip::is_safe_zip_path;

/// Proves ASCII pronunciation byte validation rejects all digits and brackets
/// across every `u8` value.
#[kani::proof]
fn kani_pronunciation_rejects_digits_and_brackets() {
    let b: u8 = kani::any();
    let ok = is_valid_ascii_pronunciation_byte(b);
    if b.is_ascii_digit() || matches!(b, b'[' | b']' | b'(' | b')' | b'{' | b'}' | b'<' | b'>') {
        assert!(!ok);
    }
    if ok {
        assert!(b.is_ascii_alphabetic() || b == b' ' || b == b'\'' || b == b'-');
    }
}

/// Proves pronunciation length constants and boundary checks match `1..=64`.
#[kani::proof]
fn kani_pronunciation_length_bounds() {
    let len: usize = kani::any();
    let ok = (MIN_PRONUNCIATION_CHARS..=MAX_PRONUNCIATION_CHARS).contains(&len);
    assert_eq!(ok, len >= 1 && len <= 64);
    assert!(!(MIN_PRONUNCIATION_CHARS..=MAX_PRONUNCIATION_CHARS).contains(&0));
    assert!(!(MIN_PRONUNCIATION_CHARS..=MAX_PRONUNCIATION_CHARS).contains(&65));
}

/// Proves StarDict `(offset, size)` bounds checking is overflow-free and
/// strictly enforces `MAX_STARDICT_DICT_BYTES`.
#[kani::proof]
fn kani_stardict_range_overflow_free() {
    let offset: u32 = kani::any();
    let size: u32 = kani::any();
    let dict_len: u32 = kani::any();
    if stardict_range_in_bounds(offset, size, dict_len) {
        assert!(dict_len <= MAX_STARDICT_DICT_BYTES);
        assert!(offset.checked_add(size).is_some());
        assert!(offset + size <= dict_len);
    }
}

/// Proves ZIP path validation rejects leading slashes, backslashes, NUL bytes,
/// and parent-directory traversal witnesses.
#[kani::proof]
#[kani::unwind(18)]
fn kani_zip_path_rejects_traversal() {
    assert!(!is_safe_zip_path(""));
    assert!(!is_safe_zip_path("/etc/passwd"));
    assert!(!is_safe_zip_path("../escape"));
    assert!(!is_safe_zip_path("OEBPS\\bad"));
    assert!(!is_safe_zip_path("bad\0name"));
    assert!(is_safe_zip_path("OEBPS/ch-0.xhtml"));
}

/// Proves narration cleanliness and quote-balance predicates reject dirty tags
/// and odd quote counts.
#[kani::proof]
#[kani::unwind(32)]
fn kani_narration_clean_and_quote_balance() {
    assert!(!is_narration_item_clean("<figure><img/></figure>"));
    assert!(!is_narration_item_clean("<table><tr></tr></table>"));
    assert!(!is_narration_item_clean("<pre><code>x</code></pre>"));
    assert!(is_narration_item_clean("<p>Pure prose.</p>"));
    assert!(has_balanced_quotes("\"hello\""));
    assert!(!has_balanced_quotes("\"unclosed"));
}

/// Proves cue span validity implies strictly positive non-overflowing duration
/// bounded by `MAX_TIMESTAMP_MS`.
#[kani::proof]
fn kani_cue_duration_bound_no_overflow() {
    let start_ms: u64 = kani::any();
    let end_ms: u64 = kani::any();
    let total_ms: u64 = kani::any();
    if is_cue_span_valid(start_ms, end_ms, total_ms) {
        assert!(total_ms <= MAX_TIMESTAMP_MS);
        assert!(start_ms < end_ms);
        assert!(end_ms <= total_ms);
        assert!(end_ms - start_ms >= 1);
    }
}

/// Proves consecutive cue monotonicity implies strict non-overlap and ordered endpoints.
#[kani::proof]
fn kani_cue_pair_monotonic_non_overlapping_sound() {
    let s1: u64 = kani::any();
    let e1: u64 = kani::any();
    let s2: u64 = kani::any();
    let e2: u64 = kani::any();
    let total_ms: u64 = kani::any();
    if is_cue_pair_monotonic_non_overlapping(s1, e1, s2, e2, total_ms) {
        assert!(s1 < e1);
        assert!(e1 <= s2);
        assert!(s2 < e2);
        assert!(e2 <= total_ms);
        assert!(total_ms <= MAX_TIMESTAMP_MS);
        assert!(s1 < s2);
        assert!(e1 < e2);
    }
}
