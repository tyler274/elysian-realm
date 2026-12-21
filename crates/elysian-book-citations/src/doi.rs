//! ISO 26324 DOI syntax validation, normalization, and canonical URL emission.

use crate::CitationError;

/// Maximum permitted byte length for a normalized DOI string.
pub const MAX_DOI_LEN: usize = 256;

/// Known URL/scheme prefixes stripped by [`normalize_doi`].
const DOI_PREFIXES: [&str; 5] = [
    "https://doi.org/",
    "http://doi.org/",
    "https://dx.doi.org/",
    "http://dx.doi.org/",
    "doi:",
];

/// Strips leading/trailing ASCII whitespace and a single canonical DOI resolver
/// prefix (`https://doi.org/`, `http://dx.doi.org/`, `doi:`, etc.).
pub fn normalize_doi(raw: &str) -> Result<&str, CitationError> {
    let trimmed = raw.trim_ascii();
    if trimmed.is_empty() {
        return Err(CitationError::EmptyInput);
    }
    let mut candidate = trimmed;
    for prefix in DOI_PREFIXES {
        if let Some(rest) = strip_ascii_prefix_ci(candidate, prefix) {
            candidate = rest;
            break;
        }
    }
    if candidate.is_empty() {
        return Err(CitationError::InvalidDoi);
    }
    if candidate.len() > MAX_DOI_LEN {
        return Err(CitationError::TooLong);
    }
    Ok(candidate)
}

/// Validates that `raw` normalizes to a well-formed DOI of the form
/// `10.<registrant>/<suffix>` with:
/// - directory indicator strictly `"10."`,
/// - registrant code containing at least 4 ASCII digits (optional `.` sub-registrant
///   segments each starting/ending with an ASCII digit),
/// - exactly one separating `'/'` before the non-empty suffix,
/// - suffix free of ASCII whitespace, control characters, quotes, `<`, `>`, `#`,
///   and `?` (preventing URL/HTML injection in rendered tooltips).
pub fn validate_doi(raw: &str) -> Result<&str, CitationError> {
    let doi = normalize_doi(raw)?;
    let rest = doi.strip_prefix("10.").ok_or(CitationError::InvalidDoi)?;
    let slash_idx = rest.find('/').ok_or(CitationError::InvalidDoi)?;
    let registrant = &rest[..slash_idx];
    let suffix = &rest[slash_idx + 1..];

    validate_registrant(registrant)?;
    validate_suffix(suffix)?;
    Ok(doi)
}

/// Formats a validated DOI into its canonical `https://doi.org/<doi>` URL.
pub fn canonical_doi_url(raw: &str) -> Result<String, CitationError> {
    let doi = validate_doi(raw)?;
    let mut out = String::with_capacity("https://doi.org/".len() + doi.len());
    out.push_str("https://doi.org/");
    out.push_str(doi);
    Ok(out)
}

fn strip_ascii_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() {
        return None;
    }
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

pub(crate) fn validate_registrant_bytes(bytes: &[u8]) -> Result<(), CitationError> {
    if bytes.len() < 4 || !bytes[0].is_ascii_digit() || !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err(CitationError::InvalidDoi);
    }
    let mut digit_count = 0usize;
    let mut prev_dot = false;
    for &b in bytes {
        if b.is_ascii_digit() {
            digit_count += 1;
            prev_dot = false;
        } else if b == b'.' && !prev_dot {
            prev_dot = true;
        } else {
            return Err(CitationError::InvalidDoi);
        }
    }
    if digit_count < 4 {
        return Err(CitationError::InvalidDoi);
    }
    Ok(())
}

fn validate_registrant(registrant: &str) -> Result<(), CitationError> {
    validate_registrant_bytes(registrant.as_bytes())
}

pub(crate) fn validate_suffix_bytes(bytes: &[u8]) -> Result<(), CitationError> {
    if bytes.is_empty() {
        return Err(CitationError::InvalidDoi);
    }
    for &b in bytes {
        if b <= 0x20 || b == 0x7F {
            return Err(CitationError::InvalidDoi);
        }
        if matches!(b, b'"' | b'\'' | b'<' | b'>' | b'#' | b'?' | b'\\') {
            return Err(CitationError::InvalidDoi);
        }
    }
    // Reject trailing punctuation commonly accidentally captured from prose.
    if matches!(bytes[bytes.len() - 1], b'.' | b',' | b';') {
        return Err(CitationError::InvalidDoi);
    }
    Ok(())
}

fn validate_suffix(suffix: &str) -> Result<(), CitationError> {
    validate_suffix_bytes(suffix.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_dois_and_normalizes_prefixes() {
        assert_eq!(
            validate_doi("10.1145/1629575.1629596"),
            Ok("10.1145/1629575.1629596")
        );
        assert_eq!(
            validate_doi("  HTTPS://DOI.ORG/10.1145/2560537  "),
            Ok("10.1145/2560537")
        );
        assert_eq!(
            canonical_doi_url("doi:10.1145/2815400.2815428"),
            Ok("https://doi.org/10.1145/2815400.2815428".to_string())
        );
        assert_eq!(
            validate_doi("10.1000.10/abc-123_def"),
            Ok("10.1000.10/abc-123_def")
        );
    }

    #[test]
    fn rejects_malformed_and_injected_dois() {
        assert_eq!(validate_doi(""), Err(CitationError::EmptyInput));
        assert_eq!(
            validate_doi("11.1145/12345"),
            Err(CitationError::InvalidDoi)
        );
        assert_eq!(validate_doi("10.123/abc"), Err(CitationError::InvalidDoi));
        assert_eq!(validate_doi("10.1145/"), Err(CitationError::InvalidDoi));
        assert_eq!(
            validate_doi("10.1145/foo<script>"),
            Err(CitationError::InvalidDoi)
        );
        assert_eq!(
            validate_doi("10.1145/foo#frag"),
            Err(CitationError::InvalidDoi)
        );
        assert_eq!(
            validate_doi("10.1145/foo?bar=1"),
            Err(CitationError::InvalidDoi)
        );
        assert_eq!(validate_doi("10.1145/foo."), Err(CitationError::InvalidDoi));
        assert_eq!(
            validate_doi("10.11..45/foo"),
            Err(CitationError::InvalidDoi)
        );
        let huge = format!("10.1145/{}", "a".repeat(MAX_DOI_LEN));
        assert_eq!(validate_doi(&huge), Err(CitationError::TooLong));
    }
}
