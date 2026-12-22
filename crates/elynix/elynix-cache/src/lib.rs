//! Pure-safe Nix binary cache protocol, NAR integrity verifier, and atomic
//! upload deduplication table (`DAB-745`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dedup;
pub mod protocol;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use dedup::DedupTable;
pub use protocol::{
    CacheError, CacheInfo, MemoryBinaryCache, fetch_and_verify_narinfo, serve_narinfo,
    validate_cache_rel_path, verify_nar_stream,
};
