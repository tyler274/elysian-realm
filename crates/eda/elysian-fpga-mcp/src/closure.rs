//! Fail-closed consent-gated closed-loop synth/P&R/STA/sim/HIL timing closure.

use crate::policy::{AtomicRevocationLatch, McpError, ToolConsent, ToolRiskClass, authorize_tool};

/// Hard ceiling on closed-loop optimization iterations.
pub const MAX_CLOSURE_ITERS: u32 = 32;
/// Hard ceiling on cumulative runtime budget (milliseconds).
pub const MAX_RUNTIME_MS: u64 = 300_000;
/// Hard ceiling on mapped cell utilization budget.
pub const MAX_CELL_BUDGET: u32 = 1_000_000;

/// Configured resource and iteration ceilings for a closure run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosureBudgets {
    /// Maximum iterations permitted (`1..=MAX_CLOSURE_ITERS`).
    pub max_iters: u32,
    /// Maximum runtime permitted (`1..=MAX_RUNTIME_MS`).
    pub max_runtime_ms: u64,
    /// Maximum cells permitted (`1..=MAX_CELL_BUDGET`).
    pub max_cells: u32,
}

impl Default for ClosureBudgets {
    fn default() -> Self {
        Self {
            max_iters: MAX_CLOSURE_ITERS,
            max_runtime_ms: MAX_RUNTIME_MS,
            max_cells: MAX_CELL_BUDGET,
        }
    }
}

/// Validates and clamps caller-supplied budgets within hard safety ceilings.
pub const fn clamp_budgets(b: ClosureBudgets) -> ClosureBudgets {
    let max_iters = if b.max_iters == 0 {
        1
    } else if b.max_iters > MAX_CLOSURE_ITERS {
        MAX_CLOSURE_ITERS
    } else {
        b.max_iters
    };
    let max_runtime_ms = if b.max_runtime_ms == 0 {
        1
    } else if b.max_runtime_ms > MAX_RUNTIME_MS {
        MAX_RUNTIME_MS
    } else {
        b.max_runtime_ms
    };
    let max_cells = if b.max_cells == 0 {
        1
    } else if b.max_cells > MAX_CELL_BUDGET {
        MAX_CELL_BUDGET
    } else {
        b.max_cells
    };
    ClosureBudgets {
        max_iters,
        max_runtime_ms,
        max_cells,
    }
}

/// Discrete stage within the automated FPGA timing closure pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosureStage {
    /// RTL synthesis.
    Synth,
    /// Place and route.
    PlaceAndRoute,
    /// Static timing analysis.
    StaticTiming,
    /// Cycle-accurate simulation verification.
    Simulate,
    /// Volatile hardware-in-the-loop (HIL) confirmation.
    HilVerify,
    /// Timing met, simulation passed, and HIL confirmed.
    Converged,
    /// Halted due to error, revocation, budget exhaustion, or missing hardware.
    Aborted,
}

impl ClosureStage {
    /// Returns the consent tier required to enter this stage.
    #[must_use]
    pub const fn required_risk(self) -> ToolRiskClass {
        match self {
            Self::HilVerify => ToolRiskClass::HardwareMutating,
            Self::Synth | Self::PlaceAndRoute | Self::StaticTiming | Self::Simulate => {
                ToolRiskClass::Compute
            }
            Self::Converged | Self::Aborted => ToolRiskClass::ReadOnly,
        }
    }
}

/// Snapshot of metrics evaluated after each closure stage step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosureMetrics {
    /// Target worst-negative-slack floor in picoseconds.
    pub target_slack_ps: i32,
    /// Measured worst-negative-slack in picoseconds.
    pub measured_slack_ps: i32,
    /// Mapped LUT/FF/DSP cell count.
    pub cells_used: u32,
    /// Cumulative elapsed runtime in milliseconds.
    pub elapsed_ms: u64,
    /// Whether cycle-accurate simulation passed cleanly.
    pub sim_passed: bool,
    /// Whether an authorized physical HIL target is attached.
    pub hil_available: bool,
}

/// Outcome produced by a single step of [`ClosureSession::advance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosureOutcome {
    /// Transitioned to the next stage in progress.
    InProgress(ClosureStage),
    /// Timing closed, simulation passed, and HIL verified.
    Converged,
    /// Pipeline cannot finish HIL because no physical board is attached.
    HardwareBlocked,
}

/// Stateful controller enforcing strict stage order, budgets, and consent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosureSession {
    /// Current pipeline stage.
    pub stage: ClosureStage,
    /// Completed loop iterations.
    pub iter: u32,
    /// Clamped safety budgets.
    pub budgets: ClosureBudgets,
}

impl ClosureSession {
    /// Creates a new closure session starting at [`ClosureStage::Synth`].
    #[must_use]
    pub const fn new(budgets: ClosureBudgets) -> Self {
        Self {
            stage: ClosureStage::Synth,
            iter: 0,
            budgets: clamp_budgets(budgets),
        }
    }

    /// Advances the closure loop by one validated, consent-gated transition.
    pub fn advance(
        &mut self,
        metrics: ClosureMetrics,
        consent: ToolConsent,
        now_ms: u64,
        latch: &AtomicRevocationLatch,
    ) -> Result<ClosureOutcome, McpError> {
        if matches!(self.stage, ClosureStage::Converged | ClosureStage::Aborted) {
            return Err(McpError::InvalidTransition);
        }
        if let Err(err) = authorize_tool(self.stage.required_risk(), consent, now_ms, latch) {
            self.stage = ClosureStage::Aborted;
            return Err(err);
        }
        if metrics.elapsed_ms > self.budgets.max_runtime_ms
            || metrics.cells_used > self.budgets.max_cells
        {
            self.stage = ClosureStage::Aborted;
            return Err(McpError::BudgetExhausted);
        }

        match self.stage {
            ClosureStage::Synth => {
                self.stage = ClosureStage::PlaceAndRoute;
                Ok(ClosureOutcome::InProgress(self.stage))
            }
            ClosureStage::PlaceAndRoute => {
                self.stage = ClosureStage::StaticTiming;
                Ok(ClosureOutcome::InProgress(self.stage))
            }
            ClosureStage::StaticTiming => {
                if metrics.measured_slack_ps >= metrics.target_slack_ps {
                    self.stage = ClosureStage::Simulate;
                    Ok(ClosureOutcome::InProgress(self.stage))
                } else {
                    let next_iter = self.iter.checked_add(1).ok_or(McpError::Overflow)?;
                    if next_iter >= self.budgets.max_iters {
                        self.stage = ClosureStage::Aborted;
                        return Err(McpError::BudgetExhausted);
                    }
                    self.iter = next_iter;
                    self.stage = ClosureStage::Synth;
                    Ok(ClosureOutcome::InProgress(self.stage))
                }
            }
            ClosureStage::Simulate => {
                if metrics.sim_passed {
                    self.stage = ClosureStage::HilVerify;
                    Ok(ClosureOutcome::InProgress(self.stage))
                } else {
                    let next_iter = self.iter.checked_add(1).ok_or(McpError::Overflow)?;
                    if next_iter >= self.budgets.max_iters {
                        self.stage = ClosureStage::Aborted;
                        return Err(McpError::BudgetExhausted);
                    }
                    self.iter = next_iter;
                    self.stage = ClosureStage::Synth;
                    Ok(ClosureOutcome::InProgress(self.stage))
                }
            }
            ClosureStage::HilVerify => {
                if !metrics.hil_available {
                    self.stage = ClosureStage::Aborted;
                    return Ok(ClosureOutcome::HardwareBlocked);
                }
                if metrics.measured_slack_ps >= metrics.target_slack_ps && metrics.sim_passed {
                    self.stage = ClosureStage::Converged;
                    Ok(ClosureOutcome::Converged)
                } else {
                    self.stage = ClosureStage::Aborted;
                    Err(McpError::InvalidTransition)
                }
            }
            ClosureStage::Converged | ClosureStage::Aborted => Err(McpError::InvalidTransition),
        }
    }
}
