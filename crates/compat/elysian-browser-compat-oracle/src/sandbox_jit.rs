//! Chromium, Firefox, and Electron multi-process sandbox policy validator and
//! strict W^X JIT toggle (`DAB-273`, `DAB-268`).

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(all(test, loom)))]
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum representable 62-bit epoch for [`AtomicJitWxToggle`].
pub const MAX_JIT_EPOCH: u64 = (1u64 << 62) - 1;

const STATE_MASK: u64 = 0x3;
const EPOCH_SHIFT: u32 = 2;

/// Target browser or desktop-shell engine family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFamily {
    /// Chromium / Blink multi-process browser.
    Chromium,
    /// Firefox / Gecko multi-process browser.
    Firefox,
    /// Electron embedded Chromium desktop application.
    Electron,
}

/// Process sandbox isolation role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessRole {
    /// Privileged broker / main UI process.
    BrowserMain,
    /// Untrusted web content renderer process.
    Renderer,
    /// Hardware-facing GPU compositor / shader process.
    Gpu,
    /// Isolated network stack process.
    Network,
    /// Auxiliary utility worker process.
    Utility,
}

/// Multi-layer OS sandbox and JIT W^X policy contract for one process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxJitPolicy {
    /// Browser engine family.
    pub family: BrowserFamily,
    /// Role of this process inside the multi-process sandbox.
    pub role: ProcessRole,
    /// seccomp-bpf syscall filter enforced.
    pub seccomp_enforced: bool,
    /// Capsicum capability mode enforced.
    pub capsicum_enforced: bool,
    /// Landlock filesystem restriction enforced.
    pub landlock_enforced: bool,
    /// User/PID/mount namespace isolation active.
    pub userns_isolated: bool,
    /// Strict W^X JIT page-permission toggling enforced (never RWX).
    pub strict_wx_jit: bool,
    /// JIT code region currently mapped writable (`PROT_READ | PROT_WRITE`).
    pub jit_rw_active: bool,
    /// JIT code region currently mapped executable (`PROT_READ | PROT_EXEC`).
    pub jit_rx_active: bool,
    /// Electron `nodeIntegration` enabled (forbidden in untrusted renderers).
    pub node_integration_enabled: bool,
    /// Electron `contextIsolation` enabled (required in renderers).
    pub context_isolation_enabled: bool,
    /// Electron renderer `sandbox` flag enabled (required in renderers).
    pub sandbox_flag_enabled: bool,
}

/// Fail-closed violation returned by [`validate_sandbox_jit_policy`] and
/// [`AtomicJitWxToggle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxError {
    /// Simultaneous RWX or missing strict W^X enforcement.
    JitWxViolation,
    /// Required seccomp-bpf filter missing.
    SeccompRequired,
    /// Required Capsicum capability restriction missing.
    CapsicumRequired,
    /// Required Landlock filesystem restriction missing.
    LandlockRequired,
    /// Required namespace isolation missing.
    UserNsRequired,
    /// Electron renderer must not enable Node.js integration.
    ElectronNodeIntegrationForbidden,
    /// Electron renderer must enable context isolation.
    ElectronContextIsolationRequired,
    /// Electron renderer must keep Chromium sandbox enabled.
    ElectronSandboxDisabled,
    /// Illegal JIT page-state transition.
    InvalidJitTransition,
    /// Supplied epoch does not match or exceeds [`MAX_JIT_EPOCH`].
    EpochMismatch,
}

/// Validates multi-process sandbox layering and strict W^X JIT policy.
pub const fn validate_sandbox_jit_policy(policy: SandboxJitPolicy) -> Result<(), SandboxError> {
    if !policy.strict_wx_jit || (policy.jit_rw_active && policy.jit_rx_active) {
        return Err(SandboxError::JitWxViolation);
    }
    if !matches!(policy.role, ProcessRole::BrowserMain) {
        if !policy.seccomp_enforced {
            return Err(SandboxError::SeccompRequired);
        }
        if !policy.capsicum_enforced {
            return Err(SandboxError::CapsicumRequired);
        }
        if !policy.landlock_enforced {
            return Err(SandboxError::LandlockRequired);
        }
        if !policy.userns_isolated {
            return Err(SandboxError::UserNsRequired);
        }
    }
    if matches!(policy.family, BrowserFamily::Electron)
        && matches!(policy.role, ProcessRole::Renderer)
    {
        if policy.node_integration_enabled {
            return Err(SandboxError::ElectronNodeIntegrationForbidden);
        }
        if !policy.context_isolation_enabled {
            return Err(SandboxError::ElectronContextIsolationRequired);
        }
        if !policy.sandbox_flag_enabled {
            return Err(SandboxError::ElectronSandboxDisabled);
        }
    }
    Ok(())
}

/// Permission state of a JIT code arena page enforcing strict W^X.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum JitPageState {
    /// Non-writable, non-executable (`PROT_NONE` or `PROT_READ`).
    Empty = 0,
    /// Writable for code emission (`PROT_READ | PROT_WRITE`, non-executable).
    Writable = 1,
    /// Executable for dispatch (`PROT_READ | PROT_EXEC`, non-writable).
    Executable = 2,
    /// Absorbing fault state after a W^X violation.
    Poisoned = 3,
}

impl JitPageState {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0x3 {
            1 => Self::Writable,
            2 => Self::Executable,
            3 => Self::Poisoned,
            _ => Self::Empty,
        }
    }
}

/// Packs `(state, epoch)` into a single atomic word.
#[inline]
#[must_use]
pub const fn pack_jit_word(state: JitPageState, epoch: u64) -> u64 {
    ((epoch & MAX_JIT_EPOCH) << EPOCH_SHIFT) | (state as u64)
}

/// Unpacks a single atomic word into `(state, epoch)`.
#[inline]
#[must_use]
pub const fn unpack_jit_word(word: u64) -> (JitPageState, u64) {
    (
        JitPageState::from_bits((word & STATE_MASK) as u8),
        word >> EPOCH_SHIFT,
    )
}

/// Single-word lock-free strict W^X JIT toggle latch verified under Loom DPOR.
pub struct AtomicJitWxToggle {
    word: AtomicU64,
}

impl Default for AtomicJitWxToggle {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicJitWxToggle {
    /// Constructs a new JIT page latch in [`JitPageState::Empty`] at epoch `0`.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Constructs a new JIT page latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns a coherent `(JitPageState, epoch)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (JitPageState, u64) {
        unpack_jit_word(self.word.load(Ordering::Acquire))
    }

    /// Transitions `Empty | Executable -> Writable` with an epoch bump.
    pub fn begin_write(&self, expected_epoch: u64) -> Result<u64, SandboxError> {
        if expected_epoch >= MAX_JIT_EPOCH {
            return Err(SandboxError::EpochMismatch);
        }
        let cur = self.word.load(Ordering::Acquire);
        let (st, ep) = unpack_jit_word(cur);
        if ep != expected_epoch {
            return Err(SandboxError::EpochMismatch);
        }
        if !matches!(st, JitPageState::Empty | JitPageState::Executable) {
            return Err(SandboxError::InvalidJitTransition);
        }
        let next_ep = expected_epoch + 1;
        match self.word.compare_exchange(
            cur,
            pack_jit_word(JitPageState::Writable, next_ep),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next_ep),
            Err(_) => Err(SandboxError::EpochMismatch),
        }
    }

    /// Transitions `Writable -> Executable` with an epoch bump.
    pub fn seal_executable(&self, expected_epoch: u64) -> Result<u64, SandboxError> {
        if expected_epoch >= MAX_JIT_EPOCH {
            return Err(SandboxError::EpochMismatch);
        }
        let cur = self.word.load(Ordering::Acquire);
        let (st, ep) = unpack_jit_word(cur);
        if ep != expected_epoch {
            return Err(SandboxError::EpochMismatch);
        }
        if st != JitPageState::Writable {
            return Err(SandboxError::InvalidJitTransition);
        }
        let next_ep = expected_epoch + 1;
        match self.word.compare_exchange(
            cur,
            pack_jit_word(JitPageState::Executable, next_ep),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(next_ep),
            Err(_) => Err(SandboxError::EpochMismatch),
        }
    }

    /// Atomically transitions any non-`Poisoned` state to absorbing `Poisoned`.
    pub fn poison(&self) -> Result<u64, SandboxError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (st, ep) = unpack_jit_word(cur);
            if st == JitPageState::Poisoned {
                return Err(SandboxError::InvalidJitTransition);
            }
            if ep >= MAX_JIT_EPOCH {
                return Err(SandboxError::EpochMismatch);
            }
            let next_ep = ep + 1;
            match self.word.compare_exchange_weak(
                cur,
                pack_jit_word(JitPageState::Poisoned, next_ep),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_ep),
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn electron_renderer_ok() -> SandboxJitPolicy {
        SandboxJitPolicy {
            family: BrowserFamily::Electron,
            role: ProcessRole::Renderer,
            seccomp_enforced: true,
            capsicum_enforced: true,
            landlock_enforced: true,
            userns_isolated: true,
            strict_wx_jit: true,
            jit_rw_active: false,
            jit_rx_active: true,
            node_integration_enabled: false,
            context_isolation_enabled: true,
            sandbox_flag_enabled: true,
        }
    }

    #[test]
    fn sandbox_and_jit_wx_fail_closed() {
        let ok = electron_renderer_ok();
        assert_eq!(validate_sandbox_jit_policy(ok), Ok(()));

        let rwx = SandboxJitPolicy {
            jit_rw_active: true,
            jit_rx_active: true,
            ..ok
        };
        assert_eq!(
            validate_sandbox_jit_policy(rwx),
            Err(SandboxError::JitWxViolation)
        );

        let node_on = SandboxJitPolicy {
            node_integration_enabled: true,
            ..ok
        };
        assert_eq!(
            validate_sandbox_jit_policy(node_on),
            Err(SandboxError::ElectronNodeIntegrationForbidden)
        );

        let no_capsicum = SandboxJitPolicy {
            capsicum_enforced: false,
            ..ok
        };
        assert_eq!(
            validate_sandbox_jit_policy(no_capsicum),
            Err(SandboxError::CapsicumRequired)
        );

        let toggle = AtomicJitWxToggle::new();
        let e1 = toggle.begin_write(0).unwrap();
        let e2 = toggle.seal_executable(e1).unwrap();
        assert_eq!(toggle.snapshot(), (JitPageState::Executable, e2));
        assert_eq!(
            toggle.begin_write(e2 | (1u64 << 62)),
            Err(SandboxError::EpochMismatch)
        );
        let e3 = toggle.poison().unwrap();
        assert_eq!(toggle.snapshot(), (JitPageState::Poisoned, e3));
        assert_eq!(
            toggle.begin_write(e3),
            Err(SandboxError::InvalidJitTransition)
        );
    }
}
