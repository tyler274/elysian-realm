#![forbid(unsafe_code)]

//! Elysian-Realm OS stack library and CLI.
//!
//! Provides a `#![forbid(unsafe_code)]` Rust implementation of:
//! - Hybrid UEFI LiveUSB planning, guarded flashing, and SHA-256 verification ([`live_usb`]).
//! - Declarative, plan-first multi-pool ZFS storage provisioning with native
//!   `aes-256-gcm` encryption, mirrored FAT32 Stage-1 ESPs for `PhiLia093`,
//!   deadlock-free Tier-0 `zswap` + Tier-1 encrypted raw/RAID1 swap, and
//!   fail-closed secret/ZVOL-swap validation ([`provision`]).
//! - Plan-first OS installation workflow and interactive TUI ([`install`], [`tui`]).
//! - Rootless OCI container management and privilege brokering ([`oci`], [`ctr`], [`privilege`], [`ocap`]).
//! - Post-quantum SSH (`mlkem768x25519-sha256`), offline AI/MCP tooling, and stack oracles
//!   ([`ssh`], [`live_ai`], [`elysian_ai`], [`oracle`]).
//!
//! Releases follow Semantic Versioning 2.0.0 and are published to `crates.io`
//! exclusively from tagged GitHub Releases after RustDoc, test, and dry-run gates.

pub mod cli;
pub mod cpu;
pub mod ctr;
pub mod ctr_gui;
pub mod elysian_ai;
pub mod guest_agent;
pub mod install;
pub mod isolation_audit;
pub mod json;
pub mod live_ai;
pub mod live_usb;
pub mod ocap;
pub mod oci;
pub mod oci_edera;
pub mod oracle;
pub mod privilege;
pub mod profiles;
pub mod provision;
pub mod rkmod;
pub mod ssh;
pub mod tui;
pub mod zero_c;

/// Semantic version of the `elysian-realm` crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Stack component metadata reported by `elysian-realm info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackComponent {
    pub name: &'static str,
    pub role: &'static str,
    pub repository: &'static str,
    pub notes: &'static str,
}

/// Core repositories comprising the Elysian-Realm OS stack.
pub const STACK_COMPONENTS: &[StackComponent] = &[
    StackComponent {
        name: "elysia",
        role: "kernel",
        repository: "https://github.com/tyler274/Elysia",
        notes: "High-assurance, Linux-compatible Rust OS kernel (Elysia; tyler274/moss-kernel archived)",
    },
    StackComponent {
        name: "sprout",
        role: "bootloader",
        repository: "https://github.com/tyler274/PhiLia093",
        notes: "PhiLia093 UEFI Secure Boot + Boot-on-ZFS bootloader (derived from Edera Sprout, Apache-2.0; opt-in, useSprout = false default; compatibility alias)",
    },
    StackComponent {
        name: "philia093",
        role: "bootloader-crate",
        repository: "https://github.com/tyler274/PhiLia093",
        notes: "PhiLia093 UEFI bootloader (derived from Edera Sprout, Apache-2.0; useSprout = false default)",
    },
    StackComponent {
        name: "elymalloc",
        role: "allocator",
        repository: "https://github.com/tyler274/ElyMalloc",
        notes: "Hardened Rust memory allocator",
    },
    StackComponent {
        name: "elyld",
        role: "linker",
        repository: "https://github.com/tyler274/ElyLD",
        notes: "Fast Rust ELF linker",
    },
    StackComponent {
        name: "elysian-realm",
        role: "os-stack-cli",
        repository: "https://github.com/tyler274/elysian-realm",
        notes: "LiveUSB builder, ZFS provisioner, installer, NixOS modules, and oracles",
    },
];
