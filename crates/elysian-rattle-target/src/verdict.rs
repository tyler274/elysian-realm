//! Clean-cache `antt-core` verdict binding via `elysian-antt-bridge`.

use elysian_antt_bridge::{
    AxiomPolicy, CacheConfig, SwapEntry, parse_show_output, validate_cache_config,
    validate_swap_blueprint, verify_show_policy,
};

use crate::RattleTargetError;
use crate::target::{TargetSpec, validate_target_spec};

/// Inputs required to bind an `antt-core --show` report to a target artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerdictBinding {
    /// Target triple the artifact was compiled for.
    pub target_triple: String,
    /// Isolated offline `ANTT_CACHE_DIR` configuration.
    pub cache_config: CacheConfig,
    /// Raw text emitted by `antt-core --show`.
    pub show_text: String,
    /// Expected verified module name inside `show_text`.
    pub expected_module: String,
    /// Minimum number of verified declarations required (`>= 1`).
    pub min_verified_decls: u64,
    /// Non-zero SHA-256 digest of the compiled artifact.
    pub artifact_digest: [u8; 32],
    /// Latch epoch recorded when this binding was requested.
    pub latch_epoch: u32,
}

/// Verified binding between a clean-cache `antt-core` proof verdict and a target artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedVerdict {
    /// Verified module name.
    pub module: String,
    /// Count of verified declarations reported by `antt-core`.
    pub verified_decls: u64,
    /// Bound target triple.
    pub target_triple: String,
    /// Bound artifact SHA-256 digest.
    pub artifact_digest: [u8; 32],
    /// Number of Core-only axioms cited by the module.
    pub policy_axioms_count: usize,
    /// Latch epoch associated with this verdict.
    pub latch_epoch: u32,
}

/// Validates a target spec, isolated offline cache config, non-zero artifact
/// digest, and Core-only `antt-core --show` report via `elysian-antt-bridge`.
pub fn bind_antt_verdict(
    spec: &TargetSpec,
    binding: &VerdictBinding,
) -> Result<VerifiedVerdict, RattleTargetError> {
    validate_target_spec(spec)?;
    if binding.target_triple != spec.triple {
        return Err(RattleTargetError::VerdictRejected(
            "binding target triple does not match target spec".to_string(),
        ));
    }
    if binding.expected_module.is_empty() {
        return Err(RattleTargetError::VerdictRejected(
            "expected_module must be non-empty".to_string(),
        ));
    }
    if binding.min_verified_decls == 0 {
        return Err(RattleTargetError::VerdictRejected(
            "min_verified_decls must be >= 1".to_string(),
        ));
    }
    if binding.artifact_digest == [0u8; 32] {
        return Err(RattleTargetError::VerdictRejected(
            "artifact_digest must be non-zero".to_string(),
        ));
    }
    validate_cache_config(&binding.cache_config)
        .map_err(|e| RattleTargetError::VerdictRejected(format!("cache config rejected: {e}")))?;

    let report = parse_show_output(&binding.show_text)
        .map_err(|e| RattleTargetError::VerdictRejected(format!("malformed --show: {e}")))?;
    if report.module.as_deref() != Some(binding.expected_module.as_str()) {
        return Err(RattleTargetError::VerdictRejected(
            "reported module does not match expected_module".to_string(),
        ));
    }
    if report.error_count != 0 {
        return Err(RattleTargetError::VerdictRejected(format!(
            "antt-core reported {} error(s)",
            report.error_count
        )));
    }
    if report.verified_decls < binding.min_verified_decls {
        return Err(RattleTargetError::VerdictRejected(format!(
            "verified_decls {} below minimum {}",
            report.verified_decls, binding.min_verified_decls
        )));
    }
    verify_show_policy(&report, &AxiomPolicy::core_only())
        .map_err(|e| RattleTargetError::VerdictRejected(format!("axiom policy rejected: {e}")))?;

    Ok(VerifiedVerdict {
        module: binding.expected_module.clone(),
        verified_decls: report.verified_decls,
        target_triple: binding.target_triple.clone(),
        artifact_digest: binding.artifact_digest,
        policy_axioms_count: report.axioms.len(),
        latch_epoch: binding.latch_epoch,
    })
}

/// Validates that a swap blueprint replaces all C allocator/libc dependencies
/// using `elysian-antt-bridge::validate_swap_blueprint`.
pub fn verify_zero_c_swap_blueprint(entries: &[SwapEntry]) -> Result<(), RattleTargetError> {
    validate_swap_blueprint(entries)
        .map_err(|e| RattleTargetError::VerdictRejected(format!("swap blueprint rejected: {e}")))
}
