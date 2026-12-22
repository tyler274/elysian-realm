//! Clean-room `.narinfo` parser, fingerprint canonicalizer, and pure-Rust Ed25519 verifier.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ed25519;
pub mod narinfo;
pub mod sha512;

#[cfg(kani)]
mod kani_proofs;

pub use ed25519::verify_ed25519;
pub use narinfo::{
    NarInfo, NarInfoError, Signature, TrustedKey, parse_narinfo, parse_nix_sha256,
    parse_trusted_key,
};
pub use sha512::Sha512;
