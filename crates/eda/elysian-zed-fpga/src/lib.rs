//! Clean-room `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` Zed FPGA
//! extension manifest, sandbox capability gate, Tree-sitter grammar specs,
//! and zero-config project discovery crate.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod discovery;
pub mod extension;
pub mod grammars;
pub mod latch;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use discovery::{
    DiscoveredProject, DiscoveryError, MAX_CONFIG_BYTES, MAX_PATH_BYTES, MAX_PROJECT_FILES,
    ProjectKind, discover_filelist, validate_project_rel_path,
};
pub use extension::{
    ExtensionCapability, ExtensionError, ZedExtensionManifest, is_capability_allowed,
    validate_manifest,
};
pub use grammars::{GRAMMAR_SPECS, GrammarSpec, HdlLanguage, detect_language};
pub use latch::{
    AtomicExtensionLatch, EXT_PHASE_ACTIVE, EXT_PHASE_FAILED, EXT_PHASE_REVOKED,
    EXT_PHASE_SANDBOXED, EXT_PHASE_SHIFT, EXT_PHASE_UNLOADED, ExtensionPhase, ExtensionSnapshot,
    MAX_EXT_EPOCH, pack_ext_state, unpack_ext_state,
};
