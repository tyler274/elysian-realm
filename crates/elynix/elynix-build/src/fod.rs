//! Fixed-output derivation (FOD) SHA-256 verification (flat and recursive NAR).

use elynix_compat::{Sha256, decode_base64, decode_hex, decode_nix_base32};
use elynix_nar::{NarNode, hash_nar_node};

use crate::sandbox::BuildError;

/// FOD hashing mode corresponding to `outputHashMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FodMode {
    /// Flat file hash (`hash_algo = "sha256"`).
    Flat,
    /// Recursive NAR hash (`hash_algo = "r:sha256"`).
    Recursive,
}

/// Parsed expected SHA-256 output assertion for a fixed-output derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedFod {
    /// Flat vs recursive NAR mode.
    pub mode: FodMode,
    /// Expected 32-byte SHA-256 digest.
    pub digest: [u8; 32],
}

/// Constant-time 32-byte digest comparison.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Parse `hash_algo` (`"sha256"` or `"r:sha256"`) and `hash` (SRI, Nix base32, or hex).
pub fn parse_expected_sha256(hash_algo: &str, hash: &str) -> Result<ExpectedFod, BuildError> {
    let mode = match hash_algo {
        "sha256" => FodMode::Flat,
        "r:sha256" => FodMode::Recursive,
        other => return Err(BuildError::UnsupportedHashAlgo(other.to_string())),
    };

    let bytes = if let Some(b64) = hash.strip_prefix("sha256-") {
        decode_base64(b64).map_err(|_| BuildError::InvalidExpectedHash(hash.to_string()))?
    } else if hash.len() == 52 {
        decode_nix_base32(hash).map_err(|_| BuildError::InvalidExpectedHash(hash.to_string()))?
    } else if hash.len() == 64 {
        decode_hex(hash).map_err(|_| BuildError::InvalidExpectedHash(hash.to_string()))?
    } else {
        return Err(BuildError::InvalidExpectedHash(hash.to_string()));
    };

    let digest: [u8; 32] = bytes
        .try_into()
        .map_err(|_| BuildError::InvalidExpectedHash(hash.to_string()))?;
    Ok(ExpectedFod { mode, digest })
}

/// Verify flat fixed-output bytes against `expected` (fails closed on mode mismatch).
pub fn verify_fod_bytes(expected: ExpectedFod, data: &[u8]) -> Result<(), BuildError> {
    if expected.mode != FodMode::Flat {
        return Err(BuildError::FodHashMismatch);
    }
    let got = Sha256::digest(data);
    if !ct_eq_32(&got, &expected.digest) {
        return Err(BuildError::FodHashMismatch);
    }
    Ok(())
}

/// Verify a recursive fixed-output `NarNode` against `expected` (fails closed on mode mismatch).
pub fn verify_fod_nar(expected: ExpectedFod, node: &NarNode) -> Result<(), BuildError> {
    if expected.mode != FodMode::Recursive {
        return Err(BuildError::FodHashMismatch);
    }
    let stats = hash_nar_node(node).map_err(|e| BuildError::Nar(e.to_string()))?;
    if !ct_eq_32(&stats.sha256, &expected.digest) {
        return Err(BuildError::FodHashMismatch);
    }
    Ok(())
}
