//! PID 1 supervisor state, zombie reaping, cgroup v2 placement, restart backoff,
//! sliding-window start limits, and `Condition*`/`Assert*` evaluation.

use std::collections::{BTreeMap, VecDeque};

use elysian_systemd_core::MAX_UNITS;
use elysian_systemd_core::parser::validate_unit_name;
use elysian_systemd_core::state::{ActiveState, SubState, UnitEvent, transition_active_state};

use crate::{
    DEFAULT_RESTART_DELAY_MS, DEFAULT_START_LIMIT_BURST, DEFAULT_START_LIMIT_INTERVAL_MS,
    InitError, MAX_BACKOFF_MS, MAX_RESTART_BURST,
};

/// Restart policy for a supervised service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartPolicy {
    /// Never automatically restart.
    No,
    /// Restart only on non-zero exit code or signal.
    OnFailure,
    /// Always restart when the main process exits.
    Always,
}

/// Rate-limit and exponential backoff settings for one service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestartConfig {
    /// Restart policy.
    pub policy: RestartPolicy,
    /// Base delay in milliseconds before the first restart.
    pub base_delay_ms: u64,
    /// Maximum starts allowed inside `interval_ms` (clamped to [`MAX_RESTART_BURST`]).
    pub start_limit_burst: u32,
    /// Sliding window duration in milliseconds.
    pub start_limit_interval_ms: u64,
}

impl Default for RestartConfig {
    fn default() -> Self {
        Self {
            policy: RestartPolicy::OnFailure,
            base_delay_ms: DEFAULT_RESTART_DELAY_MS,
            start_limit_burst: DEFAULT_START_LIMIT_BURST,
            start_limit_interval_ms: DEFAULT_START_LIMIT_INTERVAL_MS,
        }
    }
}

/// Compute bounded exponential restart backoff delay in milliseconds using
/// checked/saturating arithmetic (never overflows, never exceeds [`MAX_BACKOFF_MS`]).
#[must_use]
pub fn backoff_delay_ms(base_ms: u64, attempt: u32) -> u64 {
    let shift = attempt.min(63);
    let factor = 1u64 << shift;
    base_ms.saturating_mul(factor).min(MAX_BACKOFF_MS)
}

/// Outcome returned when PID 1 reaps a zombie process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReapOutcome {
    /// Reaped PID was not owned by any tracked unit (orphan absorbed safely).
    OrphanReaped {
        /// Reaped process ID.
        pid: u32,
        /// Exit status code.
        exit_code: i32,
    },
    /// Tracked service exited cleanly and stays stopped.
    StoppedClean {
        /// Service unit name.
        unit: String,
    },
    /// Tracked service exited and is scheduled for restart after `delay_ms`.
    RestartScheduled {
        /// Service unit name.
        unit: String,
        /// Backoff delay in milliseconds.
        delay_ms: u64,
        /// Consecutive failure/restart attempt index (0-based).
        attempt: u32,
    },
    /// Tracked service failed (either policy forbids restart or burst limit hit).
    MarkedFailed {
        /// Service unit name.
        unit: String,
        /// Whether the sliding-window start limit triggered failure.
        rate_limited: bool,
    },
}

/// One supervised service entry inside [`Pid1Supervisor`].
#[derive(Clone, Debug)]
pub struct SupervisedUnit {
    /// Validated unit name.
    pub name: String,
    /// Coarse lifecycle state.
    pub active_state: ActiveState,
    /// Fine-grained sub-state.
    pub sub_state: SubState,
    /// Current main process ID, if running.
    pub main_pid: Option<u32>,
    /// Canonical cgroup v2 relative path under `/sys/fs/cgroup`.
    pub cgroup_path: String,
    /// Restart policy and rate-limit configuration.
    pub restart: RestartConfig,
    /// Consecutive restart attempts since last clean start/reset.
    pub restart_attempts: u32,
    /// Recent start timestamps (ms) for sliding-window rate limiting.
    start_timestamps_ms: VecDeque<u64>,
}

/// Pure PID 1 supervisor state machine (zero I/O, deterministic under Miri/Kani).
#[derive(Clone, Debug, Default)]
pub struct Pid1Supervisor {
    units: BTreeMap<String, SupervisedUnit>,
    pid_to_unit: BTreeMap<u32, String>,
}

impl Pid1Supervisor {
    /// Create an empty PID 1 supervisor.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a service unit with validated cgroup v2 placement.
    pub fn register_service(
        &mut self,
        name: &str,
        slice: &str,
        restart: RestartConfig,
    ) -> Result<(), InitError> {
        if !self.units.contains_key(name) && self.units.len() >= MAX_UNITS {
            return Err(InitError::CapacityExceeded("MAX_UNITS"));
        }
        validate_unit_name(name).map_err(|_| InitError::InvalidCgroupPath(name.to_string()))?;
        let cgroup_path = build_cgroup_v2_path(slice, name)?;
        let clamped_restart = RestartConfig {
            start_limit_burst: restart.start_limit_burst.min(MAX_RESTART_BURST),
            ..restart
        };
        self.units.insert(
            name.to_string(),
            SupervisedUnit {
                name: name.to_string(),
                active_state: ActiveState::Inactive,
                sub_state: SubState::Dead,
                main_pid: None,
                cgroup_path,
                restart: clamped_restart,
                restart_attempts: 0,
                start_timestamps_ms: VecDeque::new(),
            },
        );
        Ok(())
    }

    /// Record a service start attempt at monotonic timestamp `now_ms`.
    /// Returns `Ok(false)` when `StartLimitBurst` is exceeded (marks unit `Failed`).
    pub fn record_start(&mut self, name: &str, pid: u32, now_ms: u64) -> Result<bool, InitError> {
        if pid == 0 {
            return Err(InitError::InvalidNotifyPayload(
                "service PID must be nonzero",
            ));
        }
        if let Some(owner) = self.pid_to_unit.get(&pid)
            && owner != name
        {
            return Err(InitError::CapacityExceeded(
                "PID already tracked by another unit",
            ));
        }
        let unit = self
            .units
            .get_mut(name)
            .ok_or_else(|| InitError::UnknownUnit(name.to_string()))?;

        prune_window(
            &mut unit.start_timestamps_ms,
            now_ms,
            unit.restart.start_limit_interval_ms,
        );
        if unit.restart.start_limit_burst > 0
            && unit.start_timestamps_ms.len()
                >= usize::try_from(unit.restart.start_limit_burst).unwrap_or(usize::MAX)
        {
            unit.active_state = ActiveState::Failed;
            unit.sub_state = SubState::Failed;
            return Ok(false);
        }

        if let Some(prev_pid) = unit.main_pid.take()
            && prev_pid != pid
        {
            self.pid_to_unit.remove(&prev_pid);
        }
        unit.start_timestamps_ms.push_back(now_ms);
        let next = transition_active_state(unit.active_state, UnitEvent::Start)
            .unwrap_or(ActiveState::Activating);
        unit.active_state = next;
        unit.sub_state = SubState::Running;
        unit.main_pid = Some(pid);
        self.pid_to_unit.insert(pid, name.to_string());
        Ok(true)
    }

    /// Mark a service `Active` (e.g. after `READY=1`).
    pub fn mark_ready(&mut self, name: &str) -> Result<(), InitError> {
        let unit = self
            .units
            .get_mut(name)
            .ok_or_else(|| InitError::UnknownUnit(name.to_string()))?;
        if let Ok(next) = transition_active_state(unit.active_state, UnitEvent::Ready) {
            unit.active_state = next;
            unit.sub_state = SubState::Running;
        }
        Ok(())
    }

    /// Reap a terminated child PID, safely handling orphan PIDs and enforcing
    /// restart backoff and sliding-window burst limits.
    pub fn reap_zombie(&mut self, pid: u32, exit_code: i32, now_ms: u64) -> ReapOutcome {
        let Some(unit_name) = self.pid_to_unit.remove(&pid) else {
            return ReapOutcome::OrphanReaped { pid, exit_code };
        };
        let Some(unit) = self.units.get_mut(&unit_name) else {
            return ReapOutcome::OrphanReaped { pid, exit_code };
        };
        unit.main_pid = None;

        let should_restart = match unit.restart.policy {
            RestartPolicy::No => false,
            RestartPolicy::OnFailure => exit_code != 0,
            RestartPolicy::Always => true,
        };

        if !should_restart {
            if exit_code == 0 {
                unit.active_state = ActiveState::Inactive;
                unit.sub_state = SubState::Dead;
                unit.restart_attempts = 0;
                return ReapOutcome::StoppedClean { unit: unit_name };
            }
            unit.active_state = ActiveState::Failed;
            unit.sub_state = SubState::Failed;
            return ReapOutcome::MarkedFailed {
                unit: unit_name,
                rate_limited: false,
            };
        }

        prune_window(
            &mut unit.start_timestamps_ms,
            now_ms,
            unit.restart.start_limit_interval_ms,
        );
        if unit.restart.start_limit_burst > 0
            && unit.start_timestamps_ms.len()
                >= usize::try_from(unit.restart.start_limit_burst).unwrap_or(usize::MAX)
        {
            unit.active_state = ActiveState::Failed;
            unit.sub_state = SubState::Failed;
            return ReapOutcome::MarkedFailed {
                unit: unit_name,
                rate_limited: true,
            };
        }

        let attempt = unit.restart_attempts;
        unit.restart_attempts = unit.restart_attempts.saturating_add(1);
        let delay_ms = backoff_delay_ms(unit.restart.base_delay_ms, attempt);
        unit.active_state = ActiveState::Activating;
        unit.sub_state = SubState::AutoRestart;
        ReapOutcome::RestartScheduled {
            unit: unit_name,
            delay_ms,
            attempt,
        }
    }

    /// Look up a supervised unit by name.
    #[must_use]
    pub fn unit(&self, name: &str) -> Option<&SupervisedUnit> {
        self.units.get(name)
    }
}

fn prune_window(timestamps: &mut VecDeque<u64>, now_ms: u64, interval_ms: u64) {
    let cutoff = now_ms.saturating_sub(interval_ms);
    while let Some(&front) = timestamps.front() {
        if front < cutoff {
            timestamps.pop_front();
        } else {
            break;
        }
    }
}

/// Build a canonical cgroup v2 path under `/sys/fs/cgroup`, rejecting traversal,
/// NUL, and control characters.
pub fn build_cgroup_v2_path(slice: &str, unit: &str) -> Result<String, InitError> {
    if !is_safe_cgroup_component(slice) || !is_safe_cgroup_component(unit) {
        return Err(InitError::InvalidCgroupPath(format!("{slice}/{unit}")));
    }
    if !slice.ends_with(".slice") {
        return Err(InitError::InvalidCgroupPath(slice.to_string()));
    }
    Ok(format!("/sys/fs/cgroup/{slice}/{unit}"))
}

fn is_safe_cgroup_component(comp: &str) -> bool {
    !comp.is_empty()
        && !comp.contains('/')
        && !comp.contains('\\')
        && !comp.contains("..")
        && comp.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Kind of `Condition*` or `Assert*` check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionKind {
    /// `PathExists` / `ConditionPathExists`.
    PathExists(String),
    /// `PathIsDirectory`.
    PathIsDirectory(String),
    /// `Virtualization`.
    Virtualization(String),
    /// `KernelCommandLine`.
    KernelCommandLine(String),
    /// `Environment`.
    Environment(String),
}

/// One parsed `Condition*` or `Assert*` directive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConditionCheck {
    /// True for `Assert*` (failure marks unit failed); false for `Condition*` (skip).
    pub is_assert: bool,
    /// True when prefixed with `!`.
    pub negated: bool,
    /// Predicate to evaluate.
    pub kind: ConditionKind,
}

/// Outcome of evaluating a list of `Condition*` / `Assert*` checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConditionOutcome {
    /// All checks passed.
    Passed,
    /// A `Condition*` returned false (unit should be skipped cleanly).
    Skipped,
    /// An `Assert*` returned false (unit must fail).
    AssertFailed,
}

/// Read-only host environment facts queried during `Condition*`/`Assert*` evaluation.
pub trait HostFacts {
    /// Return true if `path` exists.
    fn path_exists(&self, path: &str) -> bool;
    /// Return true if `path` is a directory.
    fn path_is_dir(&self, path: &str) -> bool;
    /// Return active virtualization identifier (e.g. `"kvm"`, `"none"`).
    fn virtualization(&self) -> &str;
    /// Return true if `token` appears on the kernel command line.
    fn has_cmdline_token(&self, token: &str) -> bool;
    /// Return true if `entry` (`KEY` or `KEY=VALUE`) matches environment.
    fn has_env(&self, entry: &str) -> bool;
}

/// Evaluate `Condition*` and `Assert*` directives deterministically.
#[must_use]
pub fn evaluate_conditions(checks: &[ConditionCheck], facts: &dyn HostFacts) -> ConditionOutcome {
    for c in checks {
        let raw = match &c.kind {
            ConditionKind::PathExists(p) => facts.path_exists(p),
            ConditionKind::PathIsDirectory(p) => facts.path_is_dir(p),
            ConditionKind::Virtualization(v) => facts.virtualization() == v,
            ConditionKind::KernelCommandLine(tok) => facts.has_cmdline_token(tok),
            ConditionKind::Environment(e) => facts.has_env(e),
        };
        let passed = if c.negated { !raw } else { raw };
        if !passed {
            return if c.is_assert {
                ConditionOutcome::AssertFailed
            } else {
                ConditionOutcome::Skipped
            };
        }
    }
    ConditionOutcome::Passed
}
