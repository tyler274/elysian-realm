//! Clean-room optional GHC 9.12+ Haskell bridge and cross-frontend
//! differential `.drv` hash oracle for `elynix` (`DAB-3295`, Milestone M48.4).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bridge;
pub mod latch;
pub mod oracle;
pub mod schema;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use bridge::{
    BridgeStatus, GhcVersion, MAX_GHC_TIMEOUT_MS, MIN_GHC_MAJOR, MIN_GHC_MINOR, clamp_timeout_ms,
    is_supported_ghc_version, parse_ghc_version, probe_ghc, run_ghc_emitter, validate_bridge_path,
};
pub use latch::{
    AtomicOracleLatch, ORACLE_FAULT_BIT, ORACLE_MISMATCH_MASK, ORACLE_MISMATCH_SHIFT,
    ORACLE_VERIFIED_MASK, pack_oracle_latch, unpack_oracle_latch,
};
pub use oracle::{
    FixtureReport, OracleFixture, OracleReport, default_fixtures, format_oracle_json,
    hash_drv_aterm, run_differential_oracle, run_fixture_across_frontends,
};
pub use schema::{
    HsBridgeError, MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_STRING_BYTES, MAX_WIRE_BYTES, SCHEMA_ID,
    emit_typed_module_json, json_escape, parse_typed_module_json,
};
