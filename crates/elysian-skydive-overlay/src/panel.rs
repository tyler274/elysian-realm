//! Global Skydive overlay panel model (`Ctrl+Space` / `Super+Space`).

use elysian_agent_guardrails::KillSwitch;
use elysian_llm_router::ActiveRouteSlot;

use crate::OverlayError;

/// Maximum normalized audio waveform sample level (`1000` = `100.0%`).
pub const MAX_WAVEFORM_LEVEL: u16 = 1000;

/// Global shortcut that toggles the Skydive overlay panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayHotkey {
    /// `Ctrl+Space` global toggle.
    CtrlSpace,
    /// `Super+Space` global toggle.
    SuperSpace,
}

/// Overlay visibility state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelVisibility {
    /// Panel dismissed; desktop unobstructed.
    Hidden,
    /// Panel visible on the Wayland overlay layer.
    Visible,
}

/// Operating mode badge displayed in the global overlay panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayMode {
    /// Non-destructive visual guidance only (zero input injection).
    Guide,
    /// Dedicated agent cursor gated by AT-SPI2 / `uinput` capabilities and HITL.
    Execute,
}

/// Live audio waveform snapshot rendered inside the overlay panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioWaveformSample {
    /// Normalized RMS level (`0..=MAX_WAVEFORM_LEVEL`).
    pub rms: u16,
    /// Normalized peak level (`0..=MAX_WAVEFORM_LEVEL`, `>= rms`).
    pub peak: u16,
    /// `true` when voice activity detection indicates active speech.
    pub speaking: bool,
}

impl AudioWaveformSample {
    /// Validates and constructs a bounded waveform sample.
    pub const fn new(rms: u16, peak: u16, speaking: bool) -> Result<Self, OverlayError> {
        if rms > MAX_WAVEFORM_LEVEL || peak > MAX_WAVEFORM_LEVEL || peak < rms {
            return Err(OverlayError::InvalidWaveformSample);
        }
        Ok(Self {
            rms,
            peak,
            speaking,
        })
    }
}

/// Provider/account pill synchronized with [`ActiveRouteSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderPill {
    /// Active provider identifier.
    pub provider_id: u32,
    /// Monotonic hot-swap generation observed from [`ActiveRouteSlot`].
    pub generation: u32,
}

/// Global overlay panel state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobalPanelState {
    /// Whether the panel is currently shown.
    pub visibility: PanelVisibility,
    /// Active overlay mode badge (`Guide` by default).
    pub mode: OverlayMode,
    /// Latest validated live audio waveform metadata.
    pub waveform: AudioWaveformSample,
    /// Currently displayed provider/account pill.
    pub provider: ProviderPill,
    /// `true` once the panic kill switch has preempted the panel.
    pub kill_engaged: bool,
}

impl GlobalPanelState {
    /// Creates a hidden panel initialized in safe [`OverlayMode::Guide`] mode.
    #[must_use]
    pub fn new(route_slot: &ActiveRouteSlot) -> Self {
        let (provider_id, generation) = route_slot.load_active();
        Self {
            visibility: PanelVisibility::Hidden,
            mode: OverlayMode::Guide,
            waveform: AudioWaveformSample {
                rms: 0,
                peak: 0,
                speaking: false,
            },
            provider: ProviderPill {
                provider_id,
                generation,
            },
            kill_engaged: false,
        }
    }

    /// Handles a `Ctrl+Space` or `Super+Space` toggle hotkey.
    pub fn toggle_hotkey(&mut self, _hotkey: OverlayHotkey) -> PanelVisibility {
        if self.kill_engaged {
            self.visibility = PanelVisibility::Hidden;
            self.mode = OverlayMode::Guide;
            return self.visibility;
        }
        self.visibility = match self.visibility {
            PanelVisibility::Hidden => PanelVisibility::Visible,
            PanelVisibility::Visible => PanelVisibility::Hidden,
        };
        self.visibility
    }

    /// Switches between [`OverlayMode::Guide`] and [`OverlayMode::Execute`].
    ///
    /// Fails closed to [`OverlayMode::Guide`] once the kill switch is engaged.
    pub fn set_mode(
        &mut self,
        next: OverlayMode,
        kill_switch: &KillSwitch,
    ) -> Result<OverlayMode, OverlayError> {
        if kill_switch.snapshot().killed || self.kill_engaged {
            self.kill_engaged = true;
            self.mode = OverlayMode::Guide;
            return Err(OverlayError::Guardrail(
                elysian_agent_guardrails::GuardrailError::KillSwitchEngaged,
            ));
        }
        self.mode = next;
        Ok(self.mode)
    }

    /// Updates the panel's live waveform sample.
    pub fn update_waveform(&mut self, sample: AudioWaveformSample) {
        self.waveform = sample;
    }

    /// Atomically hot-swaps the displayed provider/account pill via [`ActiveRouteSlot`].
    pub fn hotswap_provider(&mut self, route_slot: &ActiveRouteSlot, new_provider_id: u32) {
        let (provider_id, generation) = route_slot.swap_active(new_provider_id);
        self.provider = ProviderPill {
            provider_id,
            generation,
        };
    }

    /// Engages instant panic kill-switch preemption, returning to hidden `Guide` mode.
    pub fn panic_preempt(&mut self, kill_switch: &KillSwitch) {
        kill_switch.trip();
        self.kill_engaged = true;
        self.mode = OverlayMode::Guide;
        self.visibility = PanelVisibility::Hidden;
        self.waveform = AudioWaveformSample {
            rms: 0,
            peak: 0,
            speaking: false,
        };
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn panel_toggle_hotswap_and_panic_preempt() {
        let route = ActiveRouteSlot::new(1);
        let ks = KillSwitch::new();
        let mut panel = GlobalPanelState::new(&route);
        assert_eq!(panel.visibility, PanelVisibility::Hidden);
        assert_eq!(panel.mode, OverlayMode::Guide);
        assert_eq!(
            panel.provider,
            ProviderPill {
                provider_id: 1,
                generation: 0
            }
        );

        assert_eq!(
            panel.toggle_hotkey(OverlayHotkey::CtrlSpace),
            PanelVisibility::Visible
        );
        assert_eq!(
            panel.set_mode(OverlayMode::Execute, &ks),
            Ok(OverlayMode::Execute)
        );
        panel.hotswap_provider(&route, 7);
        assert_eq!(
            panel.provider,
            ProviderPill {
                provider_id: 7,
                generation: 1
            }
        );
        assert_eq!(
            AudioWaveformSample::new(300, 200, true),
            Err(OverlayError::InvalidWaveformSample)
        );
        let wf = AudioWaveformSample::new(120, 450, true).unwrap();
        panel.update_waveform(wf);
        assert_eq!(panel.waveform, wf);

        panel.panic_preempt(&ks);
        assert!(panel.kill_engaged);
        assert_eq!(panel.mode, OverlayMode::Guide);
        assert_eq!(panel.visibility, PanelVisibility::Hidden);
        assert_eq!(
            panel.toggle_hotkey(OverlayHotkey::SuperSpace),
            PanelVisibility::Hidden
        );
        assert!(panel.set_mode(OverlayMode::Execute, &ks).is_err());
    }
}
