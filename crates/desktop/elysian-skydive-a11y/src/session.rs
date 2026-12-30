//! Qwen4 prompt-budget tracker and fail-closed PipeWire/AT-SPI2/`mcp-nixos`
//! session orchestrator (`DAB-721`).

/// Errors returned by [`PromptBudget`] or [`SkydiveSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// Requested tokens would exceed `max_tokens - reserved_system_tokens`.
    PromptBudgetExceeded,
    /// Privileged (`root`) caller refused for prompt-initiated action.
    PrivilegeBoundaryViolation,
    /// Tool argument contained forbidden control bytes or shell metacharacters.
    ForbiddenArgument,
    /// Confirmation state does not authorize the requested mutating tool.
    ConfirmationRequired,
    /// Confirmation was bound to a different turn epoch.
    StaleTurnEpoch,
    /// No pending tool request is awaiting confirmation.
    NoPendingRequest,
    /// Confirmation phrase did not match the required exact phrase.
    ConfirmationDenied,
}

/// Caller privilege level enforced at the session boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerPrivilege {
    /// Standard unprivileged user session.
    Unprivileged {
        /// Numeric POSIX user ID (must be non-zero).
        uid: u32,
    },
    /// Root / UID 0 caller (denied for prompt-initiated tool execution).
    Root,
}

impl CallerPrivilege {
    /// Returns `true` when this caller represents UID 0 / root.
    #[must_use]
    pub const fn is_root(self) -> bool {
        matches!(self, Self::Root | Self::Unprivileged { uid: 0 })
    }
}

/// Monotonic Qwen4 prompt-context token budget protecting reserved system
/// tokens from eviction or overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromptBudget {
    /// Total context window limit.
    pub max_tokens: u32,
    /// Tokens reserved for system safety instructions.
    pub reserved_system_tokens: u32,
    /// Tokens already consumed in the current prompt.
    pub used_tokens: u32,
}

impl PromptBudget {
    /// Construct a bounded budget; clamps `reserved_system_tokens` to
    /// `max_tokens`.
    #[must_use]
    pub const fn new(max_tokens: u32, reserved_system_tokens: u32) -> Self {
        let reserved = if reserved_system_tokens > max_tokens {
            max_tokens
        } else {
            reserved_system_tokens
        };
        Self {
            max_tokens,
            reserved_system_tokens: reserved,
            used_tokens: 0,
        }
    }

    /// Remaining user/overlay token capacity without dipping into reserved
    /// system tokens.
    #[must_use]
    pub const fn remaining(&self) -> u32 {
        let ceiling = self.max_tokens.saturating_sub(self.reserved_system_tokens);
        ceiling.saturating_sub(self.used_tokens)
    }

    /// Attempt to consume `tokens` monotonically without overflowing or
    /// exceeding the non-reserved budget ceiling.
    pub fn try_consume(&mut self, tokens: u32) -> Result<u32, SessionError> {
        let ceiling = self.max_tokens.saturating_sub(self.reserved_system_tokens);
        let next = self
            .used_tokens
            .checked_add(tokens)
            .ok_or(SessionError::PromptBudgetExceeded)?;
        if next > ceiling {
            return Err(SessionError::PromptBudgetExceeded);
        }
        self.used_tokens = next;
        Ok(next)
    }
}

/// Tool operations mediated by the Skydive session orchestrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionToolKind {
    /// Read-only NixOS option query through `mcp-nixos`.
    McpNixosQuery,
    /// Mutating NixOS configuration patch via `mcp-nixos`.
    McpNixosApply,
    /// Mutating system rebuild (`elysian-rebuild`).
    ElysianRebuild,
    /// Destructive ZFS rollback (`elysian-zfs-rollback`).
    ElysianZfsRollback,
}

impl SessionToolKind {
    /// Returns `true` for any operation that mutates system or store state.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::McpNixosQuery)
    }

    /// Exact confirmation phrase required to approve a mutating tool.
    #[must_use]
    pub const fn required_phrase(self) -> &'static str {
        match self {
            Self::McpNixosQuery => "",
            Self::McpNixosApply => "CONFIRM APPLY",
            Self::ElysianRebuild => "CONFIRM REBUILD",
            Self::ElysianZfsRollback => "CONFIRM ROLLBACK",
        }
    }
}

/// Pure fail-closed boolean authorization gate extracted for exhaustive
/// zero-`kani::assume` proofs.
#[must_use]
pub const fn can_dispatch_tool(
    tool_mutating: bool,
    caller_is_root: bool,
    confirmed: bool,
    epoch_matches: bool,
    args_clean: bool,
) -> bool {
    if caller_is_root || !args_clean {
        return false;
    }
    if tool_mutating {
        confirmed && epoch_matches
    } else {
        true
    }
}

/// Validate tool arguments against control bytes, shell metacharacters, and
/// path traversal segments.
pub fn validate_session_args(args: &[String]) -> Result<(), SessionError> {
    for arg in args {
        if arg.contains("..") {
            return Err(SessionError::ForbiddenArgument);
        }
        for ch in arg.chars() {
            let code = ch as u32;
            if code < 0x20 || code == 0x7F || matches!(ch, ';' | '|' | '&' | '`' | '$' | '\0') {
                return Err(SessionError::ForbiddenArgument);
            }
        }
    }
    Ok(())
}

/// Pending confirmation-gated tool request bound to a specific voice/chat turn
/// epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingToolRequest {
    /// Turn epoch that proposed this action.
    pub turn_epoch: u64,
    /// Target tool operation.
    pub tool: SessionToolKind,
    /// Validated arguments.
    pub args: Vec<String>,
    /// Whether the user explicitly confirmed this exact request.
    pub confirmed: bool,
}

/// Orchestrator binding prompt budgets, privilege boundaries, and single-shot
/// confirmation to the active turn epoch.
#[derive(Debug, Clone)]
pub struct SkydiveSession {
    budget: PromptBudget,
    pending: Option<PendingToolRequest>,
}

impl SkydiveSession {
    /// Create a new session with the given prompt token budget.
    #[must_use]
    pub const fn new(budget: PromptBudget) -> Self {
        Self {
            budget,
            pending: None,
        }
    }

    /// Borrow the current [`PromptBudget`].
    #[must_use]
    pub const fn budget(&self) -> &PromptBudget {
        &self.budget
    }

    /// Charge tokens against the prompt budget before invoking Qwen4.
    pub fn charge_prompt_tokens(&mut self, tokens: u32) -> Result<u32, SessionError> {
        self.budget.try_consume(tokens)
    }

    /// Queue a tool request for review after validating arguments and caller
    /// privilege. Read-only queries may bypass confirmation; mutating tools
    /// always require explicit single-shot confirmation bound to `turn_epoch`.
    pub fn stage_request(
        &mut self,
        caller: CallerPrivilege,
        turn_epoch: u64,
        tool: SessionToolKind,
        args: Vec<String>,
    ) -> Result<(), SessionError> {
        if caller.is_root() {
            return Err(SessionError::PrivilegeBoundaryViolation);
        }
        validate_session_args(&args)?;
        self.pending = Some(PendingToolRequest {
            turn_epoch,
            tool,
            args,
            confirmed: !tool.is_mutating(),
        });
        Ok(())
    }

    /// Confirm the staged request only if `turn_epoch` and `phrase` match
    /// verbatim. Any mismatch clears the pending request (fail closed).
    pub fn confirm_pending(&mut self, turn_epoch: u64, phrase: &str) -> Result<(), SessionError> {
        let Some(req) = self.pending.as_mut() else {
            return Err(SessionError::NoPendingRequest);
        };
        if req.turn_epoch != turn_epoch {
            self.pending = None;
            return Err(SessionError::StaleTurnEpoch);
        }
        if req.tool.is_mutating() && phrase != req.tool.required_phrase() {
            self.pending = None;
            return Err(SessionError::ConfirmationDenied);
        }
        req.confirmed = true;
        Ok(())
    }

    /// Consume and authorize the staged request for `caller` and `active_epoch`.
    pub fn authorize_dispatch(
        &mut self,
        caller: CallerPrivilege,
        active_epoch: u64,
    ) -> Result<(SessionToolKind, Vec<String>), SessionError> {
        let Some(req) = self.pending.take() else {
            return Err(SessionError::NoPendingRequest);
        };
        let args_clean = validate_session_args(&req.args).is_ok();
        let epoch_matches = req.turn_epoch == active_epoch;
        if caller.is_root() {
            return Err(SessionError::PrivilegeBoundaryViolation);
        }
        if !args_clean {
            return Err(SessionError::ForbiddenArgument);
        }
        if !can_dispatch_tool(
            req.tool.is_mutating(),
            caller.is_root(),
            req.confirmed,
            epoch_matches,
            args_clean,
        ) {
            return Err(if !epoch_matches {
                SessionError::StaleTurnEpoch
            } else {
                SessionError::ConfirmationRequired
            });
        }
        Ok((req.tool, req.args))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_enforces_privilege_budget_and_single_shot_confirmation() {
        let mut session = SkydiveSession::new(PromptBudget::new(1024, 256));
        assert_eq!(session.charge_prompt_tokens(500), Ok(500));
        assert_eq!(
            session.charge_prompt_tokens(300),
            Err(SessionError::PromptBudgetExceeded)
        );
        assert_eq!(session.budget().remaining(), 268);

        let user = CallerPrivilege::Unprivileged { uid: 1000 };
        assert_eq!(
            session.stage_request(
                CallerPrivilege::Root,
                1,
                SessionToolKind::McpNixosQuery,
                vec![]
            ),
            Err(SessionError::PrivilegeBoundaryViolation)
        );
        assert_eq!(
            session.stage_request(
                user,
                1,
                SessionToolKind::McpNixosApply,
                vec!["services;rm".to_string()]
            ),
            Err(SessionError::ForbiddenArgument)
        );

        session
            .stage_request(
                user,
                2,
                SessionToolKind::ElysianRebuild,
                vec!["switch".to_string()],
            )
            .unwrap();
        assert_eq!(
            session.confirm_pending(2, "CONFIRM APPLY"),
            Err(SessionError::ConfirmationDenied)
        );
        assert_eq!(
            session.authorize_dispatch(user, 2),
            Err(SessionError::NoPendingRequest)
        );

        session
            .stage_request(
                user,
                3,
                SessionToolKind::ElysianRebuild,
                vec!["switch".to_string()],
            )
            .unwrap();
        session.confirm_pending(3, "CONFIRM REBUILD").unwrap();
        assert_eq!(
            session.authorize_dispatch(user, 4),
            Err(SessionError::StaleTurnEpoch)
        );

        session
            .stage_request(
                user,
                5,
                SessionToolKind::ElysianZfsRollback,
                vec!["rpool@clean".to_string()],
            )
            .unwrap();
        session.confirm_pending(5, "CONFIRM ROLLBACK").unwrap();
        assert!(session.authorize_dispatch(user, 5).is_ok());
        assert_eq!(
            session.authorize_dispatch(user, 5),
            Err(SessionError::NoPendingRequest)
        );
    }
}
