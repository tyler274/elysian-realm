//! L1 sub-host dogfood component catalog and honest readiness summarization.

use crate::DogfoodError;

/// Developer toolchain and agentic components exercised inside the L1 VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DogfoodComponent {
    /// Antigravity `agy` / `antigravity` CLI.
    AntigravityCli,
    /// Antigravity GUI IDE (requires display + authenticated user session).
    AntigravityIde,
    /// Zed editor with Agent Client Protocol (ACP) integration.
    ZedAcp,
    /// Local multi-agent swarm coordinator/worker harness.
    LocalSwarm,
    /// Native `cargo` + `rustc` build/test toolchain.
    CargoToolchain,
    /// Native standalone Verus verifier (`N verified (0 errors)`).
    VerusProver,
    /// Native Kani / CBMC bounded model checker (`0` `kani::assume`).
    KaniVerifier,
}

/// Honest execution verdict for one dogfood component probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentStatus {
    /// Executed and verified live inside the target environment.
    Pass,
    /// Blocked on physical hardware / passthrough (`DAB-638`).
    HardwareBlocked,
    /// Blocked on interactive display, auth, or unbooted L1 guest session.
    EnvBlocked,
    /// Executed and failed assertion/contract.
    Fail,
}

/// Single component probe outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentProbe {
    /// Audited component.
    pub component: DogfoodComponent,
    /// Honest outcome.
    pub status: ComponentStatus,
    /// True when full verification requires an interactive user display/auth session.
    pub requires_user_session: bool,
}

/// Aggregated L1 dogfood readiness report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DogfoodReport {
    /// Total probe entries evaluated.
    pub total: usize,
    /// Count of [`ComponentStatus::Pass`].
    pub passed: usize,
    /// Count of [`ComponentStatus::HardwareBlocked`].
    pub hardware_blocked: usize,
    /// Count of [`ComponentStatus::EnvBlocked`].
    pub env_blocked: usize,
    /// Count of [`ComponentStatus::Fail`].
    pub failed: usize,
    /// True iff `failed == 0`, `passed > 0`, and core toolchain passed.
    pub core_toolchain_ready: bool,
}

/// Summarizes component probes fail-closed without disguising blocked or
/// failed entries as passes.
pub fn summarize_report(probes: &[ComponentProbe]) -> Result<DogfoodReport, DogfoodError> {
    if probes.is_empty() {
        return Err(DogfoodError::EmptyInput);
    }
    let mut passed = 0usize;
    let mut hardware_blocked = 0usize;
    let mut env_blocked = 0usize;
    let mut failed = 0usize;
    let mut cargo_ok = false;

    for p in probes {
        match p.status {
            ComponentStatus::Pass => {
                passed += 1;
                if p.component == DogfoodComponent::CargoToolchain {
                    cargo_ok = true;
                }
            }
            ComponentStatus::HardwareBlocked => hardware_blocked += 1,
            ComponentStatus::EnvBlocked => env_blocked += 1,
            ComponentStatus::Fail => failed += 1,
        }
    }

    Ok(DogfoodReport {
        total: probes.len(),
        passed,
        hardware_blocked,
        env_blocked,
        failed,
        core_toolchain_ready: failed == 0 && cargo_ok,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn summarizes_honest_blocked_and_fail_states() {
        let probes = [
            ComponentProbe {
                component: DogfoodComponent::CargoToolchain,
                status: ComponentStatus::Pass,
                requires_user_session: false,
            },
            ComponentProbe {
                component: DogfoodComponent::AntigravityIde,
                status: ComponentStatus::EnvBlocked,
                requires_user_session: true,
            },
            ComponentProbe {
                component: DogfoodComponent::ZedAcp,
                status: ComponentStatus::HardwareBlocked,
                requires_user_session: true,
            },
        ];
        let rep = summarize_report(&probes).unwrap();
        assert_eq!(rep.total, 3);
        assert_eq!(rep.passed, 1);
        assert_eq!(rep.env_blocked, 1);
        assert_eq!(rep.hardware_blocked, 1);
        assert_eq!(rep.failed, 0);
        assert!(rep.core_toolchain_ready);

        let with_fail = [
            probes[0],
            ComponentProbe {
                component: DogfoodComponent::VerusProver,
                status: ComponentStatus::Fail,
                requires_user_session: false,
            },
        ];
        assert!(!summarize_report(&with_fail).unwrap().core_toolchain_ready);
        assert_eq!(summarize_report(&[]), Err(DogfoodError::EmptyInput));
    }
}
