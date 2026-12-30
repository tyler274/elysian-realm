//! `Execute` mode agent cursor via AT-SPI2 actions and capability-gated `uinput`.
//!
//! Enforces three stacked fail-closed gates on every action:
//! 1. `OverlayMode::Guide` unconditionally forbids execution.
//! 2. `elysian_agent_guardrails::KillSwitch` absorbing latch and voice-interrupt epoch.
//! 3. `CapSet` + single-use `ApprovalToken` consumption via `TokenLedger`.

use elysian_agent_guardrails::{
    ApprovalToken, CapSet, Capability, HighStakesAction, KillSwitch, TokenLedger,
    check_action_permitted,
};

use crate::OverlayError;
use crate::guide::authorize_guide_input;
use crate::panel::OverlayMode;

/// Structured AT-SPI2 accessibility tree action executed on a target node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtSpiAction {
    /// Request keyboard focus on an accessibility node.
    Focus {
        /// Stable AT-SPI2 node identifier.
        node_id: u64,
    },
    /// Invoke the default click/press action on an accessibility node.
    Click {
        /// Stable AT-SPI2 node identifier.
        node_id: u64,
    },
    /// Set text/numeric value of an editable accessibility node.
    SetValue {
        /// Stable AT-SPI2 node identifier.
        node_id: u64,
    },
    /// Select an item inside a list/menu accessibility node.
    Select {
        /// Stable AT-SPI2 node identifier.
        node_id: u64,
    },
}

/// Capability-gated synthetic `uinput` cursor/keyboard event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UinputEvent {
    /// Move the dedicated agent cursor to `(x, y)`.
    PointerMove {
        /// Target X coordinate.
        x: i32,
        /// Target Y coordinate.
        y: i32,
    },
    /// Synthesize a pointer button click.
    ButtonClick {
        /// Linux `BTN_*` button code.
        button_code: u16,
    },
    /// Synthesize a single key press/release pair.
    KeyTap {
        /// Linux `KEY_*` key code.
        key_code: u16,
    },
}

/// Action dispatched by the dedicated agent cursor in `Execute` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecuteAction {
    /// Semantic accessibility action via AT-SPI2.
    AtSpi(AtSpiAction),
    /// Synthetic hardware-level input via `uinput` (always requires `InputInject` + HITL).
    Uinput(UinputEvent),
}

impl ExecuteAction {
    /// Maps this action to its guardrail [`HighStakesAction`] class.
    #[must_use]
    pub const fn guardrail_class(self) -> HighStakesAction {
        match self {
            Self::AtSpi(AtSpiAction::Focus { .. }) => HighStakesAction::Standard,
            Self::AtSpi(
                AtSpiAction::Click { .. }
                | AtSpiAction::SetValue { .. }
                | AtSpiAction::Select { .. },
            )
            | Self::Uinput(_) => HighStakesAction::InputInjection,
        }
    }

    /// Returns the minimum capability set required to run this action.
    #[must_use]
    pub const fn required_caps(self) -> CapSet {
        match self {
            Self::AtSpi(AtSpiAction::Focus { .. }) => CapSet::singleton(Capability::ReadOnly),
            Self::AtSpi(_) | Self::Uinput(_) => CapSet::singleton(Capability::InputInject),
        }
    }
}

/// Request submitted to [`ExecuteController::authorize_and_record`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecuteRequest {
    /// Active overlay mode (`Guide` always fails closed).
    pub mode: OverlayMode,
    /// Action requested by the agent.
    pub action: ExecuteAction,
    /// Domain-separated 64-bit digest of the action payload.
    pub action_digest: u64,
    /// Optional single-use HITL approval token.
    pub hitl_token: Option<ApprovalToken>,
    /// Current monotonic tick for token expiry verification.
    pub now_tick: u64,
    /// Expected voice-interrupt epoch from [`KillSwitch::snapshot`].
    pub expected_epoch: u64,
}

/// Receipt proving an [`ExecuteAction`] cleared every guardrail check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecuteReceipt {
    /// Authorized action.
    pub action: ExecuteAction,
    /// Consumed HITL token identifier, if one was required.
    pub consumed_token_id: Option<u64>,
    /// Epoch under which the action was authorized.
    pub epoch: u64,
}

/// Controller enforcing capability, HITL, mode, and kill-switch gates in `Execute` mode.
#[derive(Clone, Debug)]
pub struct ExecuteController {
    granted_caps: CapSet,
    ledger: TokenLedger,
    executed_count: u64,
}

impl ExecuteController {
    /// Creates a new controller with the granted capability ceiling.
    #[must_use]
    pub const fn new(granted_caps: CapSet) -> Self {
        Self {
            granted_caps,
            ledger: TokenLedger::new(),
            executed_count: 0,
        }
    }

    /// Returns how many execute actions have been authorized so far.
    #[must_use]
    pub const fn executed_count(&self) -> u64 {
        self.executed_count
    }

    /// Validates an [`ExecuteRequest`] against mode, kill-switch, capabilities, and HITL ledger.
    pub fn authorize_and_record(
        &mut self,
        req: ExecuteRequest,
        kill_switch: &KillSwitch,
    ) -> Result<ExecuteReceipt, OverlayError> {
        authorize_guide_input(req.mode)?;
        kill_switch.check_fence(req.expected_epoch)?;

        let class = req.action.guardrail_class();
        let required = req.action.required_caps();
        if class.requires_hitl() || required.is_high_stakes() {
            // Check capability coverage before consuming a token so missing caps never burn tokens.
            check_action_permitted(self.granted_caps, required, class, true)?;
            let Some(token) = req.hitl_token else {
                return Err(OverlayError::Guardrail(
                    elysian_agent_guardrails::GuardrailError::HitlApprovalRequired,
                ));
            };
            self.ledger
                .consume(token, req.action_digest, required, req.now_tick)?;
            self.executed_count = self.executed_count.saturating_add(1);
            Ok(ExecuteReceipt {
                action: req.action,
                consumed_token_id: Some(token.token_id),
                epoch: req.expected_epoch,
            })
        } else {
            check_action_permitted(self.granted_caps, required, class, false)?;
            self.executed_count = self.executed_count.saturating_add(1);
            Ok(ExecuteReceipt {
                action: req.action,
                consumed_token_id: None,
                epoch: req.expected_epoch,
            })
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use elysian_agent_guardrails::GuardrailError;

    #[test]
    fn execute_enforces_mode_caps_hitl_and_kill_switch() {
        let ks = KillSwitch::new();
        let ro = CapSet::singleton(Capability::ReadOnly);
        let inj = CapSet::singleton(Capability::InputInject);
        let mut ctrl = ExecuteController::new(ro.union(inj));

        let focus = ExecuteAction::AtSpi(AtSpiAction::Focus { node_id: 1 });
        // Guide mode rejects even low-stakes Focus.
        assert_eq!(
            ctrl.authorize_and_record(
                ExecuteRequest {
                    mode: OverlayMode::Guide,
                    action: focus,
                    action_digest: 1,
                    hitl_token: None,
                    now_tick: 10,
                    expected_epoch: 0,
                },
                &ks
            ),
            Err(OverlayError::GuideModeForbidsInput)
        );
        // Execute mode permits Focus without HITL.
        let r = ctrl
            .authorize_and_record(
                ExecuteRequest {
                    mode: OverlayMode::Execute,
                    action: focus,
                    action_digest: 1,
                    hitl_token: None,
                    now_tick: 10,
                    expected_epoch: 0,
                },
                &ks,
            )
            .unwrap();
        assert_eq!(r.consumed_token_id, None);

        // uinput click requires HITL token and rejects replay.
        let click = ExecuteAction::Uinput(UinputEvent::ButtonClick { button_code: 0x110 });
        assert_eq!(
            ctrl.authorize_and_record(
                ExecuteRequest {
                    mode: OverlayMode::Execute,
                    action: click,
                    action_digest: 0xABC,
                    hitl_token: None,
                    now_tick: 10,
                    expected_epoch: 0,
                },
                &ks
            ),
            Err(OverlayError::Guardrail(
                GuardrailError::HitlApprovalRequired
            ))
        );
        let tok = ApprovalToken {
            token_id: 7,
            action_digest: 0xABC,
            approved_caps: inj,
            expires_at_tick: 20,
        };
        assert!(
            ctrl.authorize_and_record(
                ExecuteRequest {
                    mode: OverlayMode::Execute,
                    action: click,
                    action_digest: 0xABC,
                    hitl_token: Some(tok),
                    now_tick: 15,
                    expected_epoch: 0,
                },
                &ks
            )
            .is_ok()
        );
        assert_eq!(
            ctrl.authorize_and_record(
                ExecuteRequest {
                    mode: OverlayMode::Execute,
                    action: click,
                    action_digest: 0xABC,
                    hitl_token: Some(tok),
                    now_tick: 15,
                    expected_epoch: 0,
                },
                &ks
            ),
            Err(OverlayError::Guardrail(GuardrailError::TokenReplayed))
        );

        // Tripped kill switch blocks everything forever.
        ks.trip();
        assert_eq!(
            ctrl.authorize_and_record(
                ExecuteRequest {
                    mode: OverlayMode::Execute,
                    action: focus,
                    action_digest: 2,
                    hitl_token: None,
                    now_tick: 16,
                    expected_epoch: 0,
                },
                &ks
            ),
            Err(OverlayError::Guardrail(GuardrailError::KillSwitchEngaged))
        );
    }
}
