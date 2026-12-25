//! Proof-citation tooltip anchor URI validation (`verus://`, `kani://`,
//! `loom://`, `lean://`), legacy Verus slash-zero notation rejection, and
//! Whispersync narration-segment timing monotonicity checks.

use crate::CitationError;
use crate::source_ref::validate_source_path;

/// Maximum byte length of a proof-citation URI.
pub const MAX_PROOF_URI_LEN: usize = 512;
/// Maximum byte length of a proof-citation anchor symbol name.
pub const MAX_PROOF_SYMBOL_LEN: usize = 128;

/// Supported formal-verification proof-citation URI schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofScheme {
    /// Verus SMT / inductive proof (`verus://`).
    Verus,
    /// Kani / CBMC bounded model-checking harness (`kani://`).
    Kani,
    /// Loom DPOR concurrency test (`loom://`).
    Loom,
    /// Lean 4 mechanized theorem (`lean://`).
    Lean,
}

impl ProofScheme {
    /// Returns the canonical lowercase URI prefix including `://`.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Verus => "verus://",
            Self::Kani => "kani://",
            Self::Loom => "loom://",
            Self::Lean => "lean://",
        }
    }
}

/// Validated proof-citation tooltip anchor pointing at a formal artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofAnchor {
    /// Verification tool scheme.
    pub scheme: ProofScheme,
    /// Traversal-safe relative POSIX path to the proof file.
    pub path: String,
    /// Optional validated proof/harness/theorem symbol name.
    pub symbol: Option<String>,
    /// Optional 1-based line number (`>= 1`).
    pub line: Option<u32>,
}

/// One Whispersync narration timing segment in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NarrationSegment {
    /// Inclusive start timestamp in milliseconds.
    pub start_ms: u64,
    /// Exclusive end timestamp in milliseconds (`> start_ms`).
    pub end_ms: u64,
}

/// Classifies the URI scheme prefix from raw bytes (case-sensitive lowercase).
#[must_use]
pub fn parse_proof_scheme_bytes(bytes: &[u8]) -> Option<(ProofScheme, usize)> {
    if bytes.starts_with(b"verus://") {
        Some((ProofScheme::Verus, 8))
    } else if bytes.starts_with(b"kani://") {
        Some((ProofScheme::Kani, 7))
    } else if bytes.starts_with(b"loom://") {
        Some((ProofScheme::Loom, 7))
    } else if bytes.starts_with(b"lean://") {
        Some((ProofScheme::Lean, 7))
    } else {
        None
    }
}

fn is_safe_symbol_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'-' | b'.')
}

/// Byte-level fail-closed validator for proof-citation URIs.
///
/// Permits only `verus://`, `kani://`, `loom://`, and `lean://`, rejects
/// empty inputs, excessive length, control bytes, whitespace, quotes, angle
/// brackets, backslashes, query strings (`?`), and `..` traversal segments.
pub fn validate_proof_uri_bytes(bytes: &[u8]) -> Result<ProofScheme, CitationError> {
    if bytes.is_empty() {
        return Err(CitationError::EmptyInput);
    }
    if bytes.len() > MAX_PROOF_URI_LEN {
        return Err(CitationError::TooLong);
    }
    let (scheme, prefix_len) =
        parse_proof_scheme_bytes(bytes).ok_or(CitationError::InvalidProofUri)?;
    let rest = &bytes[prefix_len..];
    if rest.is_empty() {
        return Err(CitationError::InvalidProofUri);
    }
    let mut i = 0usize;
    while i < rest.len() {
        let b = rest[i];
        if b <= 0x20 || b == 0x7F || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`' | b'?') {
            return Err(CitationError::InvalidProofUri);
        }
        if i + 1 < rest.len() && b == b'.' && rest[i + 1] == b'.' {
            return Err(CitationError::InvalidProofUri);
        }
        i += 1;
    }
    Ok(scheme)
}

/// Parses and validates a proof-citation tooltip anchor URI of the form
/// `<scheme>://<relative/path>[#<symbol> | #L<line>]`.
pub fn parse_proof_uri(uri: &str) -> Result<ProofAnchor, CitationError> {
    let scheme = validate_proof_uri_bytes(uri.as_bytes())?;
    let rest = &uri[scheme.prefix().len()..];
    let (path, frag) = match rest.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (rest, None),
    };
    validate_source_path(path).map_err(|_| CitationError::InvalidProofUri)?;

    let (symbol, line) = match frag {
        None => (None, None),
        Some("") => return Err(CitationError::InvalidProofUri),
        Some(f) => {
            if let Some(digits) = f.strip_prefix('L')
                && !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
            {
                let n = digits
                    .parse::<u32>()
                    .map_err(|_| CitationError::InvalidLineRange)?;
                if n == 0 {
                    return Err(CitationError::InvalidLineRange);
                }
                (None, Some(n))
            } else {
                if f.len() > MAX_PROOF_SYMBOL_LEN || !f.bytes().all(is_safe_symbol_byte) {
                    return Err(CitationError::InvalidProofUri);
                }
                (Some(f.to_owned()), None)
            }
        }
    };

    Ok(ProofAnchor {
        scheme,
        path: path.to_owned(),
        symbol,
        line,
    })
}

/// Returns `true` if `bytes` contains legacy Verus slash-zero notation
/// (one or more ASCII digits immediately followed by `/0` not continued by
/// another ASCII digit, such as reporting a proof total as a fraction over zero).
#[must_use]
pub fn contains_legacy_verus_slash_zero(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i].is_ascii_digit() && bytes[i + 1] == b'/' && bytes[i + 2] == b'0' {
            let next_is_digit = i + 3 < bytes.len() && bytes[i + 3].is_ascii_digit();
            if !next_is_digit {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Rejects prose, tooltip, or badge strings that use legacy slash-zero Verus
/// notation instead of `N verified (0 errors)`.
pub fn validate_verus_report_text(text: &str) -> Result<(), CitationError> {
    if contains_legacy_verus_slash_zero(text.as_bytes()) {
        return Err(CitationError::LegacyVerusNotation);
    }
    Ok(())
}

/// Validates that a slice of Whispersync narration segments is non-empty,
/// strictly positive in duration (`start_ms < end_ms`), and monotonically
/// non-overlapping (`prev.end_ms <= cur.start_ms`).
pub fn validate_narration_segments(segments: &[NarrationSegment]) -> Result<(), CitationError> {
    if segments.is_empty() {
        return Err(CitationError::EmptyInput);
    }
    let mut prev_end: Option<u64> = None;
    for seg in segments {
        if seg.start_ms >= seg.end_ms {
            return Err(CitationError::InvalidNarrationTiming);
        }
        if let Some(pe) = prev_end
            && seg.start_ms < pe
        {
            return Err(CitationError::InvalidNarrationTiming);
        }
        prev_end = Some(seg.end_ms);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_four_proof_uri_schemes_and_rejects_bad_inputs() {
        let v = parse_proof_uri("verus://formal/verus/w74i.rs#proof_ok").unwrap();
        assert_eq!(v.scheme, ProofScheme::Verus);
        assert_eq!(v.path, "formal/verus/w74i.rs");
        assert_eq!(v.symbol.as_deref(), Some("proof_ok"));
        assert_eq!(v.line, None);

        let k = parse_proof_uri("kani://crates/foo/src/kani_proofs.rs#L42").unwrap();
        assert_eq!(k.scheme, ProofScheme::Kani);
        assert_eq!(k.line, Some(42));
        assert_eq!(k.symbol, None);

        assert_eq!(
            parse_proof_uri("loom://crates/foo/src/loom_tests.rs#loom_exact")
                .unwrap()
                .scheme,
            ProofScheme::Loom
        );
        assert_eq!(
            parse_proof_uri("lean://formal/lean/Main.lean#thm_bounds")
                .unwrap()
                .scheme,
            ProofScheme::Lean
        );

        for bad in [
            "",
            "https://example.com/a.rs",
            "javascript://alert(1)",
            "verus://",
            "verus://../secret.rs",
            "kani://a.rs?x=1",
            "loom://a.rs#<script>",
            "lean://a.rs#",
            "verus://a\\b.rs",
        ] {
            assert!(parse_proof_uri(bad).is_err(), "expected reject for {bad:?}");
        }
        assert_eq!(
            parse_proof_uri("verus://a.rs#L0"),
            Err(CitationError::InvalidLineRange)
        );
    }

    #[test]
    fn rejects_legacy_verus_slash_zero_notation_and_accepts_canonical_format() {
        assert!(validate_verus_report_text("Verus: 1242 verified (0 errors)").is_ok());
        assert!(validate_verus_report_text("Kani: 4/01 ok").is_ok());
        let bad = format!("{}{}", "19", "/0");
        assert_eq!(
            validate_verus_report_text(&format!("Verus: {bad}")),
            Err(CitationError::LegacyVerusNotation)
        );
        let bad_single = format!("{}{}", "9", "/0 errors");
        assert_eq!(
            validate_verus_report_text(&bad_single),
            Err(CitationError::LegacyVerusNotation)
        );
    }

    #[test]
    fn narration_segments_enforce_strict_duration_and_non_overlap() {
        let good = [
            NarrationSegment {
                start_ms: 0,
                end_ms: 1_500,
            },
            NarrationSegment {
                start_ms: 1_500,
                end_ms: 3_200,
            },
            NarrationSegment {
                start_ms: 4_000,
                end_ms: 5_000,
            },
        ];
        assert!(validate_narration_segments(&good).is_ok());
        assert_eq!(
            validate_narration_segments(&[]),
            Err(CitationError::EmptyInput)
        );
        assert_eq!(
            validate_narration_segments(&[NarrationSegment {
                start_ms: 100,
                end_ms: 100
            }]),
            Err(CitationError::InvalidNarrationTiming)
        );
        assert_eq!(
            validate_narration_segments(&[
                NarrationSegment {
                    start_ms: 0,
                    end_ms: 2_000
                },
                NarrationSegment {
                    start_ms: 1_999,
                    end_ms: 3_000
                },
            ]),
            Err(CitationError::InvalidNarrationTiming)
        );
    }
}
