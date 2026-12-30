//! Clean-room Nix wire-format primitives for ElyNix.
//!
//! All modules are zero-dependency and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod base32;
pub mod sha256;
pub mod store_path;

#[cfg(kani)]
mod kani_proofs;

pub use base32::{
    NIX_BASE32_ALPHABET, decode_base64, decode_hex, decode_nix_base32, encode_base64, encode_hex,
    encode_nix_base32,
};
pub use sha256::Sha256;
pub use store_path::{
    DEFAULT_STORE_DIR, StorePath, StorePathError, compress_hash, fixed_output_store_path,
    make_store_path, output_store_path, source_store_path, text_store_path,
};
