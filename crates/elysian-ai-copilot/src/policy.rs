//! Fail-closed local tool-execution policy and confirmation-gate state machine.
//!
//! Covers `mcp-nixos` (read-only), `elysian-rebuild` (mutating), and
//! `elysian-zfs-rollback` (destructive). Mutating and destructive actions can
//! never execute without explicit review, matching request ID, matching plan
//! digest, and matching confirmation phrase.

/// Supported local tools exposed to the offline co-pilot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    /// Read-only offline NixOS/Elysian option lookup (`mcp-nixos`).
    McpNixos,
    /// Declarative system switch/rebuild (`elysian-rebuild`, mutating).
    ElysianRebuild,
    /// ZFS snapshot rollback (`elysian-zfs-rollback`, destructive).
    ElysianZfsRollback,
}

impl ToolKind {
    /// Risk classification for this tool.
    #[must_use]
    pub const fn risk(self) -> RiskLevel {
        match self {
            Self::McpNixos => RiskLevel::ReadOnly,
            Self::ElysianRebuild => RiskLevel::Mutating,
            Self::ElysianZfsRollback => RiskLevel::Destructive,
        }
    }

    /// Canonical confirmation phrase required from the user for mutating/destructive tools.
    #[must_use]
    pub const fn required_confirm_phrase(self) -> Option<&'static str> {
        match self {
            Self::McpNixos => None,
            Self::ElysianRebuild => Some("CONFIRM REBUILD"),
            Self::ElysianZfsRollback => Some("CONFIRM ZFS ROLLBACK"),
        }
    }
}

/// Risk tier governing whether explicit confirmation is mandatory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    /// Read-only inspection; cannot mutate host state.
    ReadOnly,
    /// Modifies active system generation or configuration.
    Mutating,
    /// Destructively alters persistent storage state.
    Destructive,
}

/// Confirmation-gate state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmationState {
    /// No pending tool action.
    Idle,
    /// Plan presented to user; awaiting explicit confirmation.
    PendingReview {
        /// Unique request identifier.
        request_id: u64,
        /// FNV-1a or SHA-derived digest of the reviewed plan.
        plan_digest: u64,
        /// Tool awaiting confirmation.
        tool: ToolKind,
    },
    /// Explicitly confirmed by user; single-shot authorization ready.
    Confirmed {
        /// Unique request identifier.
        request_id: u64,
        /// Digest of the confirmed plan.
        plan_digest: u64,
        /// Confirmed tool.
        tool: ToolKind,
    },
    /// Explicitly denied or cancelled by user.
    Denied {
        /// Denied request identifier.
        request_id: u64,
    },
    /// Consumed once; cannot be replayed.
    Executed {
        /// Executed request identifier.
        request_id: u64,
    },
}

/// Pure-safe boolean gate extracted for exhaustive zero-`kani::assume` proofs.
#[must_use]
pub const fn can_execute_mutating(
    is_confirmed_state: bool,
    request_id_matches: bool,
    plan_digest_matches: bool,
    phrase_matches: bool,
    cancelled: bool,
) -> bool {
    is_confirmed_state && request_id_matches && plan_digest_matches && phrase_matches && !cancelled
}

/// Proposed local tool invocation checked before execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRequest {
    /// Monotonic request identifier.
    pub request_id: u64,
    /// Requested tool.
    pub tool: ToolKind,
    /// Digest binding this request to its exact reviewed plan.
    pub plan_digest: u64,
    /// Argument list (validated against shell/control injection).
    pub args: Vec<String>,
}

/// Errors produced by policy validation or confirmation-gate enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Argument contained shell metacharacters or control bytes.
    UnsafeArgument,
    /// Another request is already active in the confirmation gate.
    Busy,
    /// Attempted to confirm or execute without a matching pending/confirmed state.
    ConfirmationRequired,
    /// Request ID or plan digest did not match the reviewed plan.
    PlanMismatch,
    /// User confirmation phrase did not match the required phrase verbatim.
    PhraseMismatch,
    /// Attempted to replay an already-executed or denied request.
    ReplayForbidden,
}

/// Validate a tool argument list against control bytes and shell metacharacters.
pub fn validate_args(args: &[String]) -> Result<(), PolicyError> {
    if args.len() > 32 {
        return Err(PolicyError::UnsafeArgument);
    }
    for arg in args {
        if arg.len() > 256 {
            return Err(PolicyError::UnsafeArgument);
        }
        for ch in arg.chars() {
            let code = ch as u32;
            if code < 0x20 || code == 0x7F || matches!(ch, ';' | '|' | '&' | '`' | '$') {
                return Err(PolicyError::UnsafeArgument);
            }
        }
    }
    Ok(())
}

/// Stateful confirmation-gate policy engine for local co-pilot tool calls.
#[derive(Debug, Clone, Copy)]
pub struct ToolPolicyEngine {
    state: ConfirmationState,
}

impl Default for ToolPolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ToolPolicyEngine {
    /// Create a fresh policy engine in [`ConfirmationState::Idle`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: ConfirmationState::Idle,
        }
    }

    /// Inspect current confirmation-gate state.
    #[must_use]
    pub const fn state(&self) -> ConfirmationState {
        self.state
    }

    /// Submit a request for review (or immediate read-only validation).
    pub fn request(&mut self, req: &ToolRequest) -> Result<ConfirmationState, PolicyError> {
        validate_args(&req.args)?;
        if req.tool.risk() == RiskLevel::ReadOnly {
            return Ok(self.state);
        }
        if matches!(
            self.state,
            ConfirmationState::PendingReview { .. } | ConfirmationState::Confirmed { .. }
        ) {
            return Err(PolicyError::Busy);
        }
        self.state = ConfirmationState::PendingReview {
            request_id: req.request_id,
            plan_digest: req.plan_digest,
            tool: req.tool,
        };
        Ok(self.state)
    }

    /// Explicitly approve a pending request using exact ID, digest, and phrase.
    pub fn confirm(
        &mut self,
        request_id: u64,
        plan_digest: u64,
        typed_phrase: &str,
    ) -> Result<ConfirmationState, PolicyError> {
        let ConfirmationState::PendingReview {
            request_id: pending_id,
            plan_digest: pending_digest,
            tool,
        } = self.state
        else {
            return Err(match self.state {
                ConfirmationState::Executed { .. } | ConfirmationState::Denied { .. } => {
                    PolicyError::ReplayForbidden
                }
                _ => PolicyError::ConfirmationRequired,
            });
        };
        if request_id != pending_id || plan_digest != pending_digest {
            self.state = ConfirmationState::Denied {
                request_id: pending_id,
            };
            return Err(PolicyError::PlanMismatch);
        }
        let Some(expected) = tool.required_confirm_phrase() else {
            return Err(PolicyError::ConfirmationRequired);
        };
        if typed_phrase != expected {
            self.state = ConfirmationState::Denied {
                request_id: pending_id,
            };
            return Err(PolicyError::PhraseMismatch);
        }
        self.state = ConfirmationState::Confirmed {
            request_id: pending_id,
            plan_digest: pending_digest,
            tool,
        };
        Ok(self.state)
    }

    /// Cancel/deny any active pending or confirmed request.
    pub fn cancel(&mut self) {
        self.state = match self.state {
            ConfirmationState::PendingReview { request_id, .. }
            | ConfirmationState::Confirmed { request_id, .. } => {
                ConfirmationState::Denied { request_id }
            }
            other => other,
        };
    }

    /// Authorize single-shot execution of `req`, consuming any confirmation token.
    pub fn authorize_execution(&mut self, req: &ToolRequest) -> Result<(), PolicyError> {
        validate_args(&req.args)?;
        if req.tool.risk() == RiskLevel::ReadOnly {
            return Ok(());
        }
        match self.state {
            ConfirmationState::Confirmed {
                request_id,
                plan_digest,
                tool,
            } => {
                let allowed = can_execute_mutating(
                    true,
                    req.request_id == request_id && tool == req.tool,
                    req.plan_digest == plan_digest,
                    true,
                    false,
                );
                if !allowed {
                    self.state = ConfirmationState::Denied { request_id };
                    return Err(PolicyError::PlanMismatch);
                }
                self.state = ConfirmationState::Executed { request_id };
                Ok(())
            }
            ConfirmationState::Executed { .. } | ConfirmationState::Denied { .. } => {
                Err(PolicyError::ReplayForbidden)
            }
            ConfirmationState::Idle | ConfirmationState::PendingReview { .. } => {
                Err(PolicyError::ConfirmationRequired)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_allowed_and_mutating_requires_exact_single_shot_confirmation() {
        let mut engine = ToolPolicyEngine::new();
        let ro = ToolRequest {
            request_id: 1,
            tool: ToolKind::McpNixos,
            plan_digest: 0xAA,
            args: vec!["search".to_owned(), "kmscon".to_owned()],
        };
        engine.request(&ro).unwrap();
        engine.authorize_execution(&ro).unwrap();

        let bad_arg = ToolRequest {
            args: vec!["ok;rm -rf /".to_owned()],
            ..ro.clone()
        };
        assert_eq!(engine.request(&bad_arg), Err(PolicyError::UnsafeArgument));

        let rb = ToolRequest {
            request_id: 2,
            tool: ToolKind::ElysianZfsRollback,
            plan_digest: 0xDEAD_BEEF,
            args: vec!["rpool/nixos/root@pre-upgrade".to_owned()],
        };
        // Cannot execute without review + confirmation.
        assert_eq!(
            engine.authorize_execution(&rb),
            Err(PolicyError::ConfirmationRequired)
        );
        engine.request(&rb).unwrap();
        assert_eq!(
            engine.authorize_execution(&rb),
            Err(PolicyError::ConfirmationRequired)
        );
        // Wrong phrase denies and prevents replay.
        assert_eq!(
            engine.confirm(2, 0xDEAD_BEEF, "yes"),
            Err(PolicyError::PhraseMismatch)
        );
        assert_eq!(
            engine.authorize_execution(&rb),
            Err(PolicyError::ReplayForbidden)
        );

        // Fresh confirmed request executes exactly once.
        let rb2 = ToolRequest {
            request_id: 3,
            ..rb
        };
        engine.request(&rb2).unwrap();
        engine
            .confirm(3, 0xDEAD_BEEF, "CONFIRM ZFS ROLLBACK")
            .unwrap();
        engine.authorize_execution(&rb2).unwrap();
        assert_eq!(
            engine.authorize_execution(&rb2),
            Err(PolicyError::ReplayForbidden)
        );
    }
}
