//! Rex / PCC proof-carrying-code certificate and FIPS 204 ML-DSA envelope validator.

use alloc::string::String;

use crate::conformance::{MAX_BPF_INSNS, MAX_BPF_STACK_BYTES};

/// Current Rex/PCC certificate schema version.
pub const PCC_CERT_VERSION: u16 = 1;
/// Required domain-separation string for Rex/PCC ML-DSA envelopes.
pub const PCC_ENVELOPE_DOMAIN: &str = "elysian-rex-pcc-v1";

/// NIST FIPS 204 ML-DSA-44 public key byte length.
pub const MLDSA44_PK_LEN: usize = 1_312;
/// NIST FIPS 204 ML-DSA-44 signature byte length.
pub const MLDSA44_SIG_LEN: usize = 2_420;
/// NIST FIPS 204 ML-DSA-65 public key byte length.
pub const MLDSA65_PK_LEN: usize = 1_952;
/// NIST FIPS 204 ML-DSA-65 signature byte length.
pub const MLDSA65_SIG_LEN: usize = 3_309;
/// NIST FIPS 204 ML-DSA-87 public key byte length.
pub const MLDSA87_PK_LEN: usize = 2_592;
/// NIST FIPS 204 ML-DSA-87 signature byte length.
pub const MLDSA87_SIG_LEN: usize = 4_627;

/// NIST FIPS 204 ML-DSA security parameter set.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaLevel {
    /// NIST security category 2 (`ML-DSA-44`).
    MlDsa44 = 44,
    /// NIST security category 3 (`ML-DSA-65`).
    MlDsa65 = 65,
    /// NIST security category 5 (`ML-DSA-87`).
    MlDsa87 = 87,
}

/// Proof-carrying-code certificate attesting static safety of a Rex/eBPF program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PccCertificate {
    /// Certificate schema version (must equal [`PCC_CERT_VERSION`]).
    pub version: u16,
    /// SHA-256 digest of the verified program bytecode.
    pub program_sha256: [u8; 32],
    /// Proven maximum stack usage in bytes (`<= MAX_BPF_STACK_BYTES`).
    pub max_stack_bytes: u32,
    /// Proven maximum instruction count (`1..=MAX_BPF_INSNS`).
    pub max_insn_count: u32,
    /// Bitmask of permitted kernel helper IDs.
    pub helper_allowlist_mask: u64,
    /// Termination proof present.
    pub terminates_proven: bool,
    /// Memory-bounds safety proof present.
    pub mem_bounds_proven: bool,
    /// Type-safety proof present.
    pub type_safety_proven: bool,
    /// Kernel pointer / info-leak freedom proof present.
    pub no_leak_proven: bool,
    /// Strict expiration epoch (`now_epoch < expires_at_epoch`).
    pub expires_at_epoch: u64,
}

/// Post-quantum ML-DSA signature envelope wrapping a [`PccCertificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsaEnvelope {
    /// FIPS 204 parameter set.
    pub level: MlDsaLevel,
    /// Non-zero signing key identifier.
    pub key_id: u64,
    /// Public key byte length.
    pub public_key_len: usize,
    /// Signature byte length.
    pub signature_len: usize,
    /// Domain-separation tag (must equal [`PCC_ENVELOPE_DOMAIN`]).
    pub domain_tag: String,
    /// SHA-256 digest of the canonical encoded certificate bound by the signature.
    pub cert_sha256: [u8; 32],
    /// Result of cryptographic verification performed by the backend verifier.
    pub backend_sig_verified: bool,
}

/// Fail-closed PCC certificate and ML-DSA envelope validation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PccError {
    /// Certificate version unsupported.
    UnsupportedVersion,
    /// Stack usage exceeded [`MAX_BPF_STACK_BYTES`].
    StackLimitExceeded,
    /// Instruction count was zero or exceeded [`MAX_BPF_INSNS`].
    InsnLimitExceeded,
    /// One or more mandatory static safety proof flags were false.
    IncompleteProofObligations,
    /// Certificate expired (`now_epoch >= expires_at_epoch`).
    ExpiredCertificate,
    /// Program SHA-256 digest did not match the expected binary.
    ProgramDigestMismatch,
    /// Signing key identifier was zero.
    ZeroKeyId,
    /// Envelope domain tag did not match [`PCC_ENVELOPE_DOMAIN`].
    InvalidDomainTag,
    /// ML-DSA public key or signature length did not match FIPS 204 exactly.
    InvalidMlDsaLength,
    /// Certificate digest in envelope did not match expected certificate digest.
    CertificateDigestMismatch,
    /// Cryptographic ML-DSA signature was not verified by the backend.
    UnverifiedSignature,
}

/// Pure scalar predicate enforcing all static [`PccCertificate`] invariants
/// for bounded Kani and unbounded Verus verification.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn pcc_cert_valid_raw(
    version: u16,
    max_stack_bytes: u32,
    max_insn_count: u32,
    terminates_proven: bool,
    mem_bounds_proven: bool,
    type_safety_proven: bool,
    no_leak_proven: bool,
    now_epoch: u64,
    expires_at_epoch: u64,
) -> bool {
    version == PCC_CERT_VERSION
        && max_stack_bytes <= MAX_BPF_STACK_BYTES
        && max_insn_count > 0
        && max_insn_count <= MAX_BPF_INSNS
        && terminates_proven
        && mem_bounds_proven
        && type_safety_proven
        && no_leak_proven
        && now_epoch < expires_at_epoch
}

/// Pure scalar predicate verifying exact NIST FIPS 204 ML-DSA public key and
/// signature byte lengths for parameter level `level_code` (`44`, `65`, `87`).
#[must_use]
pub const fn mldsa_envelope_lengths_valid(level_code: u8, pk_len: usize, sig_len: usize) -> bool {
    match level_code {
        44 => pk_len == MLDSA44_PK_LEN && sig_len == MLDSA44_SIG_LEN,
        65 => pk_len == MLDSA65_PK_LEN && sig_len == MLDSA65_SIG_LEN,
        87 => pk_len == MLDSA87_PK_LEN && sig_len == MLDSA87_SIG_LEN,
        _ => false,
    }
}

/// Validates a [`PccCertificate`] and its wrapping [`MlDsaEnvelope`] against
/// `now_epoch`, `expected_program_sha256`, and `expected_cert_sha256`.
pub fn validate_pcc_envelope(
    cert: &PccCertificate,
    envelope: &MlDsaEnvelope,
    now_epoch: u64,
    expected_program_sha256: &[u8; 32],
    expected_cert_sha256: &[u8; 32],
) -> Result<(), PccError> {
    if cert.version != PCC_CERT_VERSION {
        return Err(PccError::UnsupportedVersion);
    }
    if cert.max_stack_bytes > MAX_BPF_STACK_BYTES {
        return Err(PccError::StackLimitExceeded);
    }
    if cert.max_insn_count == 0 || cert.max_insn_count > MAX_BPF_INSNS {
        return Err(PccError::InsnLimitExceeded);
    }
    if !cert.terminates_proven
        || !cert.mem_bounds_proven
        || !cert.type_safety_proven
        || !cert.no_leak_proven
    {
        return Err(PccError::IncompleteProofObligations);
    }
    if now_epoch >= cert.expires_at_epoch {
        return Err(PccError::ExpiredCertificate);
    }
    if !constant_time_eq_32(&cert.program_sha256, expected_program_sha256) {
        return Err(PccError::ProgramDigestMismatch);
    }
    if envelope.key_id == 0 {
        return Err(PccError::ZeroKeyId);
    }
    if envelope.domain_tag != PCC_ENVELOPE_DOMAIN {
        return Err(PccError::InvalidDomainTag);
    }
    if !mldsa_envelope_lengths_valid(
        envelope.level as u8,
        envelope.public_key_len,
        envelope.signature_len,
    ) {
        return Err(PccError::InvalidMlDsaLength);
    }
    if !constant_time_eq_32(&envelope.cert_sha256, expected_cert_sha256) {
        return Err(PccError::CertificateDigestMismatch);
    }
    if !envelope.backend_sig_verified {
        return Err(PccError::UnverifiedSignature);
    }

    debug_assert!(pcc_cert_valid_raw(
        cert.version,
        cert.max_stack_bytes,
        cert.max_insn_count,
        cert.terminates_proven,
        cert.mem_bounds_proven,
        cert.type_safety_proven,
        cert.no_leak_proven,
        now_epoch,
        cert.expires_at_epoch,
    ));
    Ok(())
}

/// Constant-time 32-byte digest comparison using `black_box` to inhibit short-circuiting.
#[must_use]
pub fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= core::hint::black_box(left[i] ^ right[i]);
    }
    core::hint::black_box(diff) == 0
}
