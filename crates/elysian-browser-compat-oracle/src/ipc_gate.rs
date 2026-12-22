//! GPU sandbox IPC credit ring and differential browser/Electron usability
//! verdicts (`DAB-262`, `DAB-257`).

#[cfg(loom)]
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(not(loom))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::macos_macho::{DarwinBrowserCapabilities, is_macos_browser_usable};
use crate::windows_pe::{WineDxvkCapabilities, is_windows_browser_usable};

/// Maximum permitted single GPU-sandbox IPC payload (16 MiB).
pub const MAX_GPU_IPC_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum permitted in-flight GPU-sandbox IPC credits.
pub const MAX_GPU_IPC_CREDITS: u64 = 64;

/// Overall differential usability verdict across Windows and macOS browser
/// targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsabilityVerdict {
    /// Target satisfies all required loader, IPC, graphics, and sandbox gates.
    Pass,
    /// Target fails closed because at least one required gate is unavailable.
    FailClosed,
}

/// Pure GPU-sandbox IPC bounds check extracted for zero-`kani::assume` proofs.
#[must_use]
pub const fn gpu_ipc_message_allowed(
    payload_bytes: u64,
    sandbox_active: bool,
    peer_revoked: bool,
) -> bool {
    sandbox_active && !peer_revoked && payload_bytes > 0 && payload_bytes <= MAX_GPU_IPC_BYTES
}

/// Compute differential usability verdict for a compiled Windows browser/Electron
/// binary.
#[must_use]
pub const fn evaluate_windows_usability(caps: WineDxvkCapabilities) -> UsabilityVerdict {
    if is_windows_browser_usable(caps) {
        UsabilityVerdict::Pass
    } else {
        UsabilityVerdict::FailClosed
    }
}

/// Compute differential usability verdict for a compiled macOS browser/Electron
/// binary.
#[must_use]
pub const fn evaluate_macos_usability(caps: DarwinBrowserCapabilities) -> UsabilityVerdict {
    if is_macos_browser_usable(caps) {
        UsabilityVerdict::Pass
    } else {
        UsabilityVerdict::FailClosed
    }
}

/// Lock-free GPU-sandbox IPC credit gate supporting concurrent revocation under
/// Loom DPOR.
#[derive(Debug)]
pub struct GpuIpcCreditGate {
    credits: AtomicU64,
    revoked: AtomicBool,
}

impl Default for GpuIpcCreditGate {
    fn default() -> Self {
        Self::new(MAX_GPU_IPC_CREDITS)
    }
}

impl GpuIpcCreditGate {
    /// Construct a new gate bounded to `MAX_GPU_IPC_CREDITS`.
    #[must_use]
    pub fn new(initial_credits: u64) -> Self {
        let clamped = if initial_credits > MAX_GPU_IPC_CREDITS {
            MAX_GPU_IPC_CREDITS
        } else {
            initial_credits
        };
        Self {
            credits: AtomicU64::new(clamped),
            revoked: AtomicBool::new(false),
        }
    }

    /// Observe currently available IPC credits.
    #[must_use]
    pub fn available_credits(&self) -> u64 {
        self.credits.load(Ordering::Acquire)
    }

    /// Permanently revoke this GPU-sandbox peer and drain remaining credits.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        let _ = self.credits.swap(0, Ordering::AcqRel);
    }

    /// Attempt to consume one IPC credit; fails closed when revoked or empty.
    #[must_use]
    pub fn try_acquire(&self) -> bool {
        if self.revoked.load(Ordering::Acquire) {
            return false;
        }
        let mut current = self.credits.load(Ordering::Acquire);
        while current > 0 {
            if self.revoked.load(Ordering::Acquire) {
                return false;
            }
            match self.credits.compare_exchange(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return !self.revoked.load(Ordering::Acquire),
                Err(observed) => current = observed,
            }
        }
        false
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn usability_and_credit_gate_fail_closed() {
        let win_ok = WineDxvkCapabilities {
            wine_loader_ok: true,
            ntsync_ok: true,
            sud_ok: true,
            dxvk_ok: true,
            gpu_sandbox_ok: true,
        };
        assert_eq!(evaluate_windows_usability(win_ok), UsabilityVerdict::Pass);
        let mut win_no_sandbox = win_ok;
        win_no_sandbox.gpu_sandbox_ok = false;
        assert_eq!(
            evaluate_windows_usability(win_no_sandbox),
            UsabilityVerdict::FailClosed
        );

        let mac_ok = DarwinBrowserCapabilities {
            darwin_mach_ipc_ok: true,
            metal_vulkan_ok: true,
            arch_or_translation_ok: true,
            gpu_sandbox_ok: true,
        };
        assert_eq!(evaluate_macos_usability(mac_ok), UsabilityVerdict::Pass);

        let gate = GpuIpcCreditGate::new(2);
        assert!(gate.try_acquire());
        gate.revoke();
        assert!(!gate.try_acquire());
        assert_eq!(gate.available_credits(), 0);
    }
}
