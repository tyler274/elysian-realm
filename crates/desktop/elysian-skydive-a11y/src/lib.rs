#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Accessible Skydive-grade voice/chat overlay and session orchestrator state
//! machine (`DAB-721`).
//!
//! Zero runtime dependencies, zero `unsafe` code, and decoupled from
//! `crates/desktop/elysian-ai-copilot/`.

pub mod focus_tree;
pub mod session;
pub mod voice_turn;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;
