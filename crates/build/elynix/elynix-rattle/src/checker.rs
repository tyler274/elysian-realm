//! Refinement, linearity, totality, HIT-normalization, and disjointness checker.

use std::collections::{BTreeMap, BTreeSet};

use elynix_typed_ir::{InputRef, PolicyConstraint, validate_store_path};

use crate::RattleError;
use crate::ast::{LinearToken, PortClaim, RtConfig, RtModule};

/// Banned escape or partiality tokens rejected inside `requires`/`ensures` clauses.
const BANNED_CLAUSE_TOKENS: [&str; 9] = [
    "panic!",
    "unwrap",
    "expect",
    "todo!",
    "unimplemented!",
    "sorry",
    "admit",
    "trust_me",
    "unsafe_axiom",
];

/// Returns `true` when `expr` is non-empty and free of partiality/escape tokens.
#[must_use]
pub fn is_clause_total_safe(expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !BANNED_CLAUSE_TOKENS.iter().any(|tok| lower.contains(tok))
}

/// Validates exact-once consumption of all declared linear capability/secret tokens.
pub fn validate_linear_tokens(
    tokens: &[LinearToken],
    consumptions: &[String],
) -> Result<(), RattleError> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for tok in tokens {
        if tok.name.is_empty() {
            return Err(RattleError::LinearTokenViolation {
                token: String::new(),
                reason: "empty token name",
            });
        }
        if counts.insert(tok.name.as_str(), 0).is_some() {
            return Err(RattleError::LinearTokenViolation {
                token: tok.name.clone(),
                reason: "duplicate linear token declaration",
            });
        }
    }
    for name in consumptions {
        let Some(c) = counts.get_mut(name.as_str()) else {
            return Err(RattleError::LinearTokenViolation {
                token: name.clone(),
                reason: "consume references undeclared linear token",
            });
        };
        if *c >= 1 {
            return Err(RattleError::LinearTokenViolation {
                token: name.clone(),
                reason: "linear token consumed more than once",
            });
        }
        *c = c.saturating_add(1);
    }
    for (name, c) in counts {
        if c == 0 {
            return Err(RattleError::LinearTokenViolation {
                token: name.to_string(),
                reason: "linear token was never consumed (leak)",
            });
        }
    }
    Ok(())
}

/// Higher-Inductive-Type (HIT) normalization of derivation input references.
///
/// Deduplicates and canonically sorts `inputs` so any permutation or duplicate
/// listing yields the exact same ordered sequence.
#[must_use]
pub fn hit_normalize_inputs(inputs: &[InputRef]) -> Vec<InputRef> {
    let set: BTreeSet<InputRef> = inputs.iter().cloned().collect();
    set.into_iter().collect()
}

/// Returns `true` when two canonical absolute mount paths are equal or nested
/// on `/` path component boundaries (e.g. `/run` and `/run/log`).
#[must_use]
pub fn mounts_overlap(a: &str, b: &str) -> bool {
    let a = a.trim_end_matches('/');
    let b = b.trim_end_matches('/');
    if a == b {
        return true;
    }
    if a.is_empty() || b.is_empty() {
        return true;
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    long.starts_with(short) && long.as_bytes().get(short.len()) == Some(&b'/')
}

/// Validates a ZFS dataset name against empty, leading/trailing slash, traversal,
/// and control-byte errors.
#[must_use]
pub fn validate_zfs_dataset(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    if name.contains("//") || name.contains('\\') {
        return false;
    }
    if bytes.iter().any(|&b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        {
            return false;
        }
    }
    true
}

/// Returns `true` when two ZFS dataset names are equal or share a parent/child
/// ownership prefix on `/` component boundaries.
#[must_use]
pub fn zfs_datasets_overlap(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    long.starts_with(short) && long.as_bytes().get(short.len()) == Some(&b'/')
}

fn check_config_ghost_erasure(cfg: &RtConfig) -> Result<(), RattleError> {
    let mut ghost_names: BTreeSet<&str> = BTreeSet::new();
    for field in &cfg.fields {
        if field.is_ghost {
            ghost_names.insert(field.name.as_str());
        }
    }
    for key in cfg.env.keys() {
        if ghost_names.contains(key.as_str()) {
            return Err(RattleError::GhostLeak(key.clone()));
        }
    }
    for (out_name, _) in &cfg.outputs {
        if ghost_names.contains(out_name.as_str()) {
            return Err(RattleError::GhostLeak(out_name.clone()));
        }
    }
    Ok(())
}

fn check_config_clauses(cfg: &RtConfig) -> Result<(), RattleError> {
    if cfg.total || cfg.never_panics {
        for clause in &cfg.clauses {
            if !is_clause_total_safe(&clause.expr) {
                return Err(RattleError::TotalityViolation(
                    "clause contains empty or banned partial/escape token",
                ));
            }
        }
    } else {
        for clause in &cfg.clauses {
            if clause.expr.trim().is_empty() {
                return Err(RattleError::TotalityViolation("empty refinement clause"));
            }
        }
    }
    Ok(())
}

fn check_disjoint_resources(
    configs: &[RtConfig],
    policy: &PolicyConstraint,
) -> Result<(), RattleError> {
    let mut seen_ports: BTreeSet<PortClaim> = BTreeSet::new();
    let mut seen_mounts: Vec<String> = Vec::new();
    let mut seen_zfs: Vec<String> = Vec::new();

    for cfg in configs {
        for &claim in &cfg.ports {
            if claim.port == 0 || !seen_ports.insert(claim) {
                return Err(RattleError::PortConflict(claim.proto, claim.port));
            }
        }
        for m in &cfg.mounts {
            if validate_store_path(
                &m.path,
                policy.max_path_bytes,
                &policy.extra_denied_segments,
            )
            .is_err()
            {
                return Err(RattleError::MountConflict(m.path.clone()));
            }
            if seen_mounts.iter().any(|prev| mounts_overlap(prev, &m.path)) {
                return Err(RattleError::MountConflict(m.path.clone()));
            }
            seen_mounts.push(m.path.clone());
        }
        for z in &cfg.zfs_datasets {
            if !validate_zfs_dataset(&z.dataset) {
                return Err(RattleError::ZfsConflict(z.dataset.clone()));
            }
            if seen_zfs
                .iter()
                .any(|prev| zfs_datasets_overlap(prev, &z.dataset))
            {
                return Err(RattleError::ZfsConflict(z.dataset.clone()));
            }
            seen_zfs.push(z.dataset.clone());
        }
    }
    Ok(())
}

/// Runs all refinement, linearity, totality, ghost-erasure, and disjointness
/// checks across `module`.
pub fn check_module(module: &RtModule) -> Result<(), RattleError> {
    if module.configs.is_empty() {
        return Err(RattleError::Lowering("module contains no configs".into()));
    }
    for cfg in &module.configs {
        check_config_ghost_erasure(cfg)?;
        check_config_clauses(cfg)?;
        validate_linear_tokens(&cfg.linear_tokens, &cfg.consumptions)?;
    }
    check_disjoint_resources(&module.configs, &module.policy)?;
    Ok(())
}
