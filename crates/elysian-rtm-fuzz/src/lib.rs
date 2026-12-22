//! Pure-safe RTM completeness verifier and `.elysiatrace` (`ELYSIATRC1`)
//! crash minimizer / concurrent corpus promoter (`DAB-225`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod corpus;
pub mod elysiatrace;
pub mod rtm;
mod sync;

#[cfg(kani)]
mod kani_proofs;
