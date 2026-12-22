//! Independent, zero-dependency `lean4export` NDJSON `3.1.0` proof referee.
//!
//! Enforces `#![forbid(unsafe_code)]`, parses serialized export artifacts
//! without executing `.olean` or `lakefile.lean` code, compares normalized
//! Challenge-vs-Solution theorem statements, validates the strict axiom
//! allowlist, rejects cyclic declaration dependencies, generates Proof Atlas
//! summaries, and probes external independent kernels honestly.

#![forbid(unsafe_code)]

pub mod compare;
pub mod json;
pub mod ndjson;
pub mod runners;
pub mod verify;

#[cfg(kani)]
mod kani_proofs;

pub use compare::{
    CanonExpr, CanonLevel, CanonStatement, canonicalize_statement, compare_challenge_solution,
    normalize_expr, normalize_level,
};
pub use json::{JsonError, JsonValue, MAX_JSON_DEPTH, json_escape, parse_json};
pub use ndjson::{
    DeclKind, Declaration, ExportArtifact, Expr, Level, Literal, MAX_EXPR_DEPTH, RefereeError,
    SUPPORTED_FORMAT_VERSION, parse_ndjson,
};
pub use runners::{
    KNOWN_KERNELS, KernelProbe, probe_external_kernels, probe_single_kernel, probes_to_json,
};
pub use verify::{
    ALLOWED_AXIOMS, ProofAtlas, RefereeVerdict, TheoremAtlasEntry, build_proof_atlas,
    check_acyclic_dag, has_cycle_bitmask, is_allowed_axiom, transitive_closure, verify_submission,
};
