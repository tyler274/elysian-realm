//! Clean-room pure-safe AnTT proof engine embedding bridge (`DAB-3414`, M50.1).
//!
//! Provides isolated `ANTT_CACHE_DIR` validation, typed `antt-project.json`
//! parsing and DAG cycle checking, `antt-core --show` axiom/extension
//! allowlist verification, bounded `antt-lsp` JSON-RPC 2.0 framing helpers,
//! a typed `mimalloc -> ElyMalloc` / `libc -> elysian-sys` swap blueprint, and
//! a lock-free absorbing `AtomicAnttLatch`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod blueprint;
pub mod cache;
pub mod latch;
pub mod lsp;
pub mod project;
pub mod verifier;

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;

pub use blueprint::{
    SwapComponent, SwapEntry, SwapStatus, default_antt_swap_blueprint, validate_swap_blueprint,
};
pub use cache::{
    CacheConfig, MAX_CACHE_BYTES, MAX_CACHE_PATH_BYTES, MAX_CONCURRENT_JOBS, validate_cache_config,
    validate_isolated_cache_dir,
};
pub use latch::{
    ANTT_ACTIVE_MASK, ANTT_EPOCH_MASK, ANTT_EPOCH_SHIFT, ANTT_FAULT_BIT, AtomicAnttLatch,
    pack_antt_latch, unpack_antt_latch,
};
pub use lsp::{
    MAX_LSP_BODY_BYTES, MAX_LSP_HEADER_LINE_BYTES, MAX_LSP_HEADERS, decode_lsp_frame,
    encode_lsp_frame, is_valid_json_rpc_id, json_escape,
};
pub use project::{
    AnttModule, AnttProject, MAX_MODULE_DEPS, MAX_MODULES, MAX_PROJECT_BYTES, MAX_PROJECT_NAME_LEN,
    validate_project, validate_rel_module_path,
};
pub use verifier::{
    AxiomPolicy, MAX_AXIOMS, MAX_EXTENSIONS, MAX_SHOW_BYTES, MAX_SHOW_LINES, ShowReport,
    parse_show_output, verify_show_policy,
};

/// Errors produced by `elysian-antt-bridge` validation and framing gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnttError {
    /// Path was relative, empty, contained traversal, or targeted a denied root.
    UnsafePath(&'static str),
    /// Configured byte, entry, or job count exceeded its hard limit.
    LimitExceeded(&'static str),
    /// Project manifest or cycle check failed.
    InvalidProject(&'static str),
    /// `antt-core --show` output was malformed.
    MalformedShow(&'static str),
    /// Disallowed axiom or extension detected by the clean-cache policy gate.
    DisallowedAxiom(String),
    /// Disallowed compiler/checker extension detected.
    DisallowedExtension(String),
    /// JSON-RPC framing header or body was malformed.
    MalformedLsp(&'static str),
    /// Swap blueprint failed zero-C or invariant checks.
    InvalidBlueprint(&'static str),
    /// Latch is permanently faulted or saturated.
    Faulted,
}

impl core::fmt::Display for AnttError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsafePath(what) => write!(f, "unsafe path: {what}"),
            Self::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
            Self::InvalidProject(what) => write!(f, "invalid project: {what}"),
            Self::MalformedShow(what) => write!(f, "malformed --show output: {what}"),
            Self::DisallowedAxiom(ax) => write!(f, "disallowed axiom: {ax}"),
            Self::DisallowedExtension(ext) => write!(f, "disallowed extension: {ext}"),
            Self::MalformedLsp(what) => write!(f, "malformed LSP frame: {what}"),
            Self::InvalidBlueprint(what) => write!(f, "invalid swap blueprint: {what}"),
            Self::Faulted => write!(f, "AnTT bridge latch is faulted"),
        }
    }
}

impl std::error::Error for AnttError {}
