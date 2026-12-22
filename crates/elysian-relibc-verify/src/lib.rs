//! Pure-safe `#![no_std]` formal verification models for `elysian-relibc`
//! dynamic linking (`ld_so`), memory/string helpers, ring buffers, and
//! lock-free TLS/once initialization (`DAB-614`).

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ldso;
pub mod mem_str;
pub mod tls_once;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use ldso::{
    LdsoError, PAGE_SIZE_4K, RelocEntry, RelocKind, RelroSegment, SymbolVersion,
    check_relro_protection, match_symbol_version, sanitize_rpath_entry, validate_relocation,
};
pub use mem_str::{BoundedRing, CopyError, memcpy_model, strlcpy_model};
pub use tls_once::{OnceState, TlsOnceInit};
