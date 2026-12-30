//! Clean-room streaming canonical Nix Archive (NAR) codec and SHA-256 hasher.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codec;

#[cfg(kani)]
mod kani_proofs;

pub use codec::{
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_ENTRIES, DEFAULT_MAX_NODE_BYTES, DirEntry, NAR_MAGIC, NarError,
    NarLimits, NarNode, NarStats, decode_nar, decode_nar_with_limits, dump_path_stats, encode_nar,
    encoded_nar_len, hash_nar_node, validate_entry_name,
};
