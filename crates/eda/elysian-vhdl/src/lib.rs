//! Clean-room pure-Rust `#![no_std]` (`+ alloc`) VHDL (`1993-2019`) lexer,
//! bounded-depth parser, and elaborator targeting `elysian-eda-ir`.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod lexer;
pub mod parser;

pub use parser::{VhdlError, parse_vhdl};

#[cfg(kani)]
mod kani_proofs;
