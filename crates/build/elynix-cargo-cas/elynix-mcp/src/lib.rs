//! Pure-safe JSON-RPC 2.0 stdio MCP server and multiplexed LSP bridge sharing
//! a deduplicated CoW `target/ra-cow` Cargo directory.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod confinement;
pub mod lsp;
pub mod server;

#[cfg(kani)]
mod kani_proofs;
