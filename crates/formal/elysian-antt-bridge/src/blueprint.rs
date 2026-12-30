//! Typed `mimalloc -> ElyMalloc` and `libc -> elysian-sys` swap blueprint model
//! for `tyler274/rattle/antt`.

use crate::AnttError;

/// Subsystem targeted by the zero-C AnTT swap blueprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapComponent {
    /// Global heap allocator (`mimalloc` -> `ElyMalloc`).
    Allocator,
    /// OS syscall layer (`libc` -> `elysian-sys`).
    SyscallRuntime,
    /// Subprocess proof-worker sandbox isolation.
    Sandbox,
    /// Proof-cache filesystem storage (`ANTT_CACHE_DIR`).
    CacheStorage,
}

/// Readiness status of one swap blueprint entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapStatus {
    /// Planned blueprint; upstream repo edit pending.
    Planned,
    /// Replacement crate ready in `elysian-realm`.
    ReadyToWire,
    /// Verified active with zero C dependency.
    Complete,
}

/// One component mapping inside the AnTT zero-C swap blueprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapEntry {
    /// Subsystem being replaced.
    pub component: SwapComponent,
    /// Legacy dependency removed.
    pub legacy_dep: &'static str,
    /// Elysian Realm replacement crate.
    pub replacement_crate: &'static str,
    /// Required safety invariant enforced across the swap.
    pub safety_invariant: &'static str,
    /// Current readiness status.
    pub status: SwapStatus,
    /// True when zero C code or foreign allocator remains in this component.
    pub zero_c_verified: bool,
}

/// Returns the canonical zero-C swap blueprint for `tyler274/rattle/antt`.
#[must_use]
pub fn default_antt_swap_blueprint() -> Vec<SwapEntry> {
    vec![
        SwapEntry {
            component: SwapComponent::Allocator,
            legacy_dep: "mimalloc",
            replacement_crate: "elymalloc",
            safety_invariant: "no foreign C malloc/free; hardened quarantine and guard pages",
            status: SwapStatus::ReadyToWire,
            zero_c_verified: true,
        },
        SwapEntry {
            component: SwapComponent::SyscallRuntime,
            legacy_dep: "libc",
            replacement_crate: "elysian-sys",
            safety_invariant: "direct x86_64/aarch64 syscall trampoline with zero libc dep",
            status: SwapStatus::ReadyToWire,
            zero_c_verified: true,
        },
        SwapEntry {
            component: SwapComponent::Sandbox,
            legacy_dep: "ambient_process_env",
            replacement_crate: "elysian-antt-bridge",
            safety_invariant: "offline_only=true, clean env, bounded jobs/bytes",
            status: SwapStatus::Complete,
            zero_c_verified: true,
        },
        SwapEntry {
            component: SwapComponent::CacheStorage,
            legacy_dep: "shared_tmp_cache",
            replacement_crate: "elysian-antt-bridge",
            safety_invariant: "isolated ANTT_CACHE_DIR outside /tmp and protected roots",
            status: SwapStatus::Complete,
            zero_c_verified: true,
        },
    ]
}

/// Validates that a swap blueprint covers both allocator and syscall runtime
/// replacements and contains zero C-dependent entries.
pub fn validate_swap_blueprint(entries: &[SwapEntry]) -> Result<(), AnttError> {
    if entries.is_empty() {
        return Err(AnttError::InvalidBlueprint("swap blueprint is empty"));
    }
    let mut has_alloc = false;
    let mut has_syscall = false;
    for e in entries {
        if !e.zero_c_verified {
            return Err(AnttError::InvalidBlueprint(
                "blueprint entry is not zero-C verified",
            ));
        }
        if e.replacement_crate.is_empty() || e.legacy_dep.is_empty() {
            return Err(AnttError::InvalidBlueprint(
                "blueprint entry has empty crate name",
            ));
        }
        if e.replacement_crate == "libc" || e.replacement_crate == "mimalloc" {
            return Err(AnttError::InvalidBlueprint(
                "blueprint replacement must not reference legacy C crate",
            ));
        }
        match e.component {
            SwapComponent::Allocator => has_alloc = true,
            SwapComponent::SyscallRuntime => has_syscall = true,
            _ => {}
        }
    }
    if !has_alloc || !has_syscall {
        return Err(AnttError::InvalidBlueprint(
            "blueprint must cover both Allocator and SyscallRuntime",
        ));
    }
    Ok(())
}
