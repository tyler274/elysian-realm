//! Integration contract validators for `DabneyMoeWebsite`:
//! static bundle CSP, SRI integrity strings, zero-secret scan, and proof
//! telemetry feed gating.

use crate::CompanionError;

/// Forbidden secret markers checked inside static web bundle artifacts.
const SECRET_MARKERS: [&str; 4] = [
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "ghp_",
    "AKIA",
];

/// Validates a Content-Security-Policy header for strict static deployment.
///
/// Requires `default-src 'self'` and rejects `'unsafe-inline'`, `'unsafe-eval'`,
/// and wildcard `*`.
pub fn validate_csp_header(csp: &str) -> Result<(), CompanionError> {
    if !csp.contains("default-src 'self'") {
        return Err(CompanionError::InvalidCsp);
    }
    if csp.contains("'unsafe-inline'") || csp.contains("'unsafe-eval'") || csp.contains('*') {
        return Err(CompanionError::InvalidCsp);
    }
    Ok(())
}

/// Validates a Subresource Integrity (SRI) digest string (`sha256-` or `sha384-`).
pub fn validate_sri_integrity(sri: &str) -> Result<(), CompanionError> {
    let payload = if let Some(rest) = sri.strip_prefix("sha384-") {
        rest
    } else if let Some(rest) = sri.strip_prefix("sha256-") {
        rest
    } else {
        return Err(CompanionError::InvalidSri);
    };
    if payload.len() < 43
        || !payload
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err(CompanionError::InvalidSri);
    }
    Ok(())
}

/// Scans a static bundle slice for forbidden credential markers.
pub fn validate_bundle_no_secrets(content: &str) -> Result<(), CompanionError> {
    for marker in SECRET_MARKERS {
        if content.contains(marker) {
            return Err(CompanionError::SecretDetected);
        }
    }
    Ok(())
}

/// Proof telemetry feed snapshot published by `DabneyMoeWebsite`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofTelemetryFeed {
    /// Total verified Verus `proof fn`s.
    pub verus_verified: u32,
    /// Must be `0`.
    pub verus_errors: u32,
    /// Total Kani harnesses verified.
    pub kani_verified: u32,
    /// Must be `0`.
    pub kani_assumes: u32,
    /// Total Loom DPOR tests passing.
    pub loom_tests: u32,
    /// Must be `0`.
    pub miri_leaks: u32,
}

/// Validates a proof telemetry feed snapshot fail-closed.
pub const fn validate_proof_telemetry(feed: &ProofTelemetryFeed) -> Result<(), CompanionError> {
    if feed.verus_verified == 0
        || feed.verus_errors != 0
        || feed.kani_verified == 0
        || feed.kani_assumes != 0
        || feed.miri_leaks != 0
    {
        return Err(CompanionError::InvalidProofTelemetry);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn website_csp_sri_secret_and_telemetry_checks() {
        assert!(validate_csp_header("default-src 'self'; script-src 'self'").is_ok());
        assert!(validate_csp_header("default-src *").is_err());
        assert!(validate_csp_header("default-src 'self'; script-src 'unsafe-inline'").is_err());

        let valid_sri = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC";
        assert!(validate_sri_integrity(valid_sri).is_ok());
        assert!(validate_sri_integrity("md5-abcd").is_err());

        assert!(validate_bundle_no_secrets("<html>clean static bundle</html>").is_ok());
        let fake_tok = alloc::format!("{}{}", "ghp_", "01234567890123456789");
        assert_eq!(
            validate_bundle_no_secrets(&fake_tok),
            Err(CompanionError::SecretDetected)
        );

        let good_feed = ProofTelemetryFeed {
            verus_verified: 120,
            verus_errors: 0,
            kani_verified: 80,
            kani_assumes: 0,
            loom_tests: 25,
            miri_leaks: 0,
        };
        assert!(validate_proof_telemetry(&good_feed).is_ok());
        assert_eq!(
            validate_proof_telemetry(&ProofTelemetryFeed {
                verus_errors: 1,
                ..good_feed
            }),
            Err(CompanionError::InvalidProofTelemetry)
        );
        assert_eq!(
            validate_proof_telemetry(&ProofTelemetryFeed {
                kani_assumes: 1,
                ..good_feed
            }),
            Err(CompanionError::InvalidProofTelemetry)
        );
    }
}
