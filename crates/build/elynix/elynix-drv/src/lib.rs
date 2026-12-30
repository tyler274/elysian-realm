//! Clean-room canonical Nix ATerm (`.drv`) parser, serializer, and DAG validator.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aterm;

#[cfg(kani)]
mod kani_proofs;

pub use aterm::{
    Derivation, DrvError, DrvOutput, EnvVar, InputDrv, parse_drv, to_aterm, validate_dag,
};
