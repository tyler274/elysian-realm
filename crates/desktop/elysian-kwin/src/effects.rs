//! Deterministic compositor effects scheduler (Overview, Present Windows, Alt-Tab).

use crate::KwinError;
use crate::workspace::WindowId;

/// Maximum concurrent animations tracked by the scheduler.
pub const MAX_ACTIVE_EFFECTS: usize = 32;
/// Progress scale representing 100% completion (`1000` permille).
pub const EFFECT_PROGRESS_MAX: u16 = 1000;

/// Built-in KWin-parity shell effect kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectKind {
    /// Grid overview of desktops and windows.
    Overview,
    /// Spread view of windows on the current desktop or all desktops.
    PresentWindows,
    /// Keyboard MRU window switcher overlay.
    AltTab,
    /// Animated virtual desktop switch transition.
    DesktopSwitch,
    /// Window map/open animation.
    WindowOpen,
    /// Window unmap/close animation.
    WindowClose,
}

impl EffectKind {
    /// Returns `true` when this effect is mutually exclusive with other full-screen
    /// window-picker overlays (`Overview` vs `PresentWindows`).
    pub const fn is_picker_overlay(self) -> bool {
        matches!(self, Self::Overview | Self::PresentWindows)
    }
}

/// One scheduled or in-flight effect transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveEffect {
    /// Effect kind.
    pub kind: EffectKind,
    /// Optional target window for per-window transitions.
    pub target_window: Option<WindowId>,
    /// Elapsed time in milliseconds.
    pub elapsed_ms: u32,
    /// Total duration in milliseconds (always `>= 1`).
    pub duration_ms: u32,
    /// Linear completion ratio in permille (`0..=1000`).
    pub progress_permille: u16,
    /// Smoothstep eased completion ratio in permille (`0..=1000`).
    pub eased_permille: u16,
}

impl ActiveEffect {
    /// Creates a new active effect starting at `elapsed_ms = 0`.
    pub const fn new(kind: EffectKind, target_window: Option<WindowId>, duration_ms: u32) -> Self {
        let clamped_dur = if duration_ms == 0 { 1 } else { duration_ms };
        Self {
            kind,
            target_window,
            elapsed_ms: 0,
            duration_ms: clamped_dur,
            progress_permille: 0,
            eased_permille: 0,
        }
    }

    /// Returns `true` when the effect reached completion.
    pub const fn is_finished(&self) -> bool {
        self.progress_permille >= EFFECT_PROGRESS_MAX
    }

    /// Advances the effect by `delta_ms` milliseconds using integer smoothstep easing.
    pub const fn advance(&mut self, delta_ms: u32) {
        self.elapsed_ms = self.elapsed_ms.saturating_add(delta_ms);
        let raw = compute_progress_permille(self.elapsed_ms, self.duration_ms);
        self.progress_permille = raw;
        self.eased_permille = smoothstep_permille(raw);
    }
}

/// Integer linear progress calculation guaranteed within `0..=EFFECT_PROGRESS_MAX`.
pub const fn compute_progress_permille(elapsed_ms: u32, duration_ms: u32) -> u16 {
    if duration_ms == 0 || elapsed_ms >= duration_ms {
        return EFFECT_PROGRESS_MAX;
    }
    let scaled = (elapsed_ms as u64).saturating_mul(EFFECT_PROGRESS_MAX as u64);
    let ratio = scaled / (duration_ms as u64);
    if ratio > EFFECT_PROGRESS_MAX as u64 {
        EFFECT_PROGRESS_MAX
    } else {
        ratio as u16
    }
}

/// Integer cubic smoothstep (`3t^2 - 2t^3`) mapped onto `0..=1000`.
pub const fn smoothstep_permille(t_permille: u16) -> u16 {
    let t = if t_permille > EFFECT_PROGRESS_MAX {
        EFFECT_PROGRESS_MAX as u64
    } else {
        t_permille as u64
    };
    let t2 = t * t;
    let num = t2 * (3000 - 2 * t);
    let out = num / 1_000_000;
    if out > EFFECT_PROGRESS_MAX as u64 {
        EFFECT_PROGRESS_MAX
    } else {
        out as u16
    }
}

/// Active Alt-Tab switcher state backed by a snapshot of MRU window IDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AltTabState {
    /// Snapshot of candidate windows ordered from most to least recent.
    pub candidates: Vec<WindowId>,
    /// Currently highlighted index inside `candidates`.
    pub selected_index: usize,
    /// Whether the switcher overlay is currently visible.
    pub active: bool,
}

impl AltTabState {
    /// Returns the currently highlighted window ID, if any.
    pub fn selected(&self) -> Option<WindowId> {
        if !self.active {
            return None;
        }
        self.candidates.get(self.selected_index).copied()
    }
}

/// Bounded scheduler driving compositor animations and shell overlays.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectScheduler {
    active: Vec<ActiveEffect>,
    alt_tab: AltTabState,
    ticks_total: u64,
}

impl EffectScheduler {
    /// Creates an empty scheduler.
    pub const fn new() -> Self {
        Self {
            active: Vec::new(),
            alt_tab: AltTabState {
                candidates: Vec::new(),
                selected_index: 0,
                active: false,
            },
            ticks_total: 0,
        }
    }

    /// Triggers an effect transition. Picker overlays (`Overview` and
    /// `PresentWindows`) cancel one another so only one is active at a time.
    pub fn trigger(
        &mut self,
        kind: EffectKind,
        target_window: Option<WindowId>,
        duration_ms: u32,
    ) -> Result<(), KwinError> {
        if kind.is_picker_overlay() {
            self.active.retain(|e| !e.kind.is_picker_overlay());
            self.alt_tab.active = false;
        }
        if self.active.len() >= MAX_ACTIVE_EFFECTS {
            return Err(KwinError::LimitExceeded(
                "active effects exceed MAX_ACTIVE_EFFECTS",
            ));
        }
        self.active
            .push(ActiveEffect::new(kind, target_window, duration_ms));
        Ok(())
    }

    /// Toggles `kind` (`Overview` or `PresentWindows`): cancels it if running,
    /// otherwise activates it and cancels any competing picker overlay.
    pub fn toggle_picker(&mut self, kind: EffectKind, duration_ms: u32) -> Result<bool, KwinError> {
        if !kind.is_picker_overlay() {
            return Err(KwinError::InvalidCommand(
                "toggle_picker requires Overview or PresentWindows",
            ));
        }
        if self.is_active(kind) {
            self.active.retain(|e| e.kind != kind);
            return Ok(false);
        }
        self.trigger(kind, None, duration_ms)?;
        Ok(true)
    }

    /// Starts or advances an Alt-Tab cycle over `mru_windows`.
    pub fn alt_tab_step(&mut self, mru_windows: &[WindowId], reverse: bool) -> Option<WindowId> {
        if mru_windows.is_empty() {
            self.alt_tab = AltTabState::default();
            return None;
        }
        if !self.alt_tab.active || self.alt_tab.candidates != mru_windows {
            self.active.retain(|e| !e.kind.is_picker_overlay());
            self.alt_tab.candidates = mru_windows.to_vec();
            self.alt_tab.active = true;
            self.alt_tab.selected_index = if mru_windows.len() > 1 {
                if reverse { mru_windows.len() - 1 } else { 1 }
            } else {
                0
            };
        } else if reverse {
            self.alt_tab.selected_index = if self.alt_tab.selected_index == 0 {
                self.alt_tab.candidates.len() - 1
            } else {
                self.alt_tab.selected_index - 1
            };
        } else {
            self.alt_tab.selected_index =
                (self.alt_tab.selected_index + 1) % self.alt_tab.candidates.len();
        }
        self.alt_tab.selected()
    }

    /// Commits the current Alt-Tab selection and closes the overlay.
    pub fn alt_tab_commit(&mut self) -> Option<WindowId> {
        let picked = self.alt_tab.selected();
        self.alt_tab = AltTabState::default();
        self.active.retain(|e| e.kind != EffectKind::AltTab);
        picked
    }

    /// Cancels an active Alt-Tab cycle without changing focus.
    pub fn alt_tab_cancel(&mut self) {
        self.alt_tab = AltTabState::default();
        self.active.retain(|e| e.kind != EffectKind::AltTab);
    }

    /// Returns the currently highlighted Alt-Tab target, if active.
    pub fn alt_tab_selected(&self) -> Option<WindowId> {
        self.alt_tab.selected()
    }

    /// Advances all running effects by `delta_ms` milliseconds and removes
    /// completed non-picker transitions.
    pub fn tick(&mut self, delta_ms: u32) -> usize {
        self.ticks_total = self.ticks_total.saturating_add(1);
        for effect in &mut self.active {
            effect.advance(delta_ms);
        }
        self.active
            .retain(|e| e.kind.is_picker_overlay() || !e.is_finished());
        self.active.len()
    }

    /// Returns `true` when at least one effect of `kind` is currently active.
    pub fn is_active(&self, kind: EffectKind) -> bool {
        self.active.iter().any(|e| e.kind == kind)
    }

    /// Number of currently tracked active effects.
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Total number of scheduler ticks executed.
    pub fn ticks_total(&self) -> u64 {
        self.ticks_total
    }

    /// Read-only view of active effects.
    pub fn active_effects(&self) -> &[ActiveEffect] {
        &self.active
    }
}
