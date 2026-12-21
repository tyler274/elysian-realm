//! 6-step installer state machine with strict **RED LOCKED** existing-ZPool
//! protection (`agents` 18 features, `rpool` 19 features), keyboard/pointer
//! input handling, and fail-closed confirmation invariants.

use crate::layout::{ControlId, Layout, Viewport};
use crate::theme::ThemeKind;

/// Maximum disks displayed simultaneously in the safety inspector.
pub const MAX_DISKS: usize = 3;
/// Maximum passphrase length held in the masked confirmation buffer.
pub const MAX_PASSPHRASE_BYTES: usize = 128;

/// Ordered 6-step Wayland installer flow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InstallStep {
    /// Step 1: Welcome + accessibility (WCAG AAA & Qwen3-TTS) toggles.
    #[default]
    Welcome,
    /// Step 2: Disk & Existing-ZPool Safety Inspector (**RED LOCKED** badges).
    DiskSafety,
    /// Step 3: Encryption mode & masked passphrase confirmation.
    Encryption,
    /// Step 4: ZFS layout & non-destructive dry-run plan diff.
    LayoutPlan,
    /// Step 5: Offline Qwen4 / Qwen3-TTS Assistant Drawer.
    Assistant,
    /// Step 6: Final explicit confirmation & summary.
    ConfirmSummary,
}

impl InstallStep {
    /// All 6 steps in strict lifecycle order.
    pub const ALL: [Self; 6] = [
        Self::Welcome,
        Self::DiskSafety,
        Self::Encryption,
        Self::LayoutPlan,
        Self::Assistant,
        Self::ConfirmSummary,
    ];

    /// 1-based step number (`1..=6`).
    #[inline]
    pub const fn number(self) -> u8 {
        match self {
            Self::Welcome => 1,
            Self::DiskSafety => 2,
            Self::Encryption => 3,
            Self::LayoutPlan => 4,
            Self::Assistant => 5,
            Self::ConfirmSummary => 6,
        }
    }

    /// Short navigation rail title.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Welcome => "1. Welcome",
            Self::DiskSafety => "2. Disk Safety",
            Self::Encryption => "3. Encryption",
            Self::LayoutPlan => "4. Layout Plan",
            Self::Assistant => "5. AI Assistant",
            Self::ConfirmSummary => "6. Confirm",
        }
    }

    /// Full screen header title.
    #[inline]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Welcome => "Welcome to Elysian Realm Installer",
            Self::DiskSafety => "Disk & Existing-ZPool Safety Inspector",
            Self::Encryption => "Native ZFS Encryption & Passphrase",
            Self::LayoutPlan => "Storage Layout & Dry-Run Plan Diff",
            Self::Assistant => "Offline Qwen4 / Qwen3-TTS Assistant",
            Self::ConfirmSummary => "Confirm Dry-Run Installation Plan",
        }
    }

    /// Previous step, or `None` at step 1.
    #[inline]
    pub const fn prev(self) -> Option<Self> {
        match self {
            Self::Welcome => None,
            Self::DiskSafety => Some(Self::Welcome),
            Self::Encryption => Some(Self::DiskSafety),
            Self::LayoutPlan => Some(Self::Encryption),
            Self::Assistant => Some(Self::LayoutPlan),
            Self::ConfirmSummary => Some(Self::Assistant),
        }
    }

    /// Next step, or `None` at step 6.
    #[inline]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::Welcome => Some(Self::DiskSafety),
            Self::DiskSafety => Some(Self::Encryption),
            Self::Encryption => Some(Self::LayoutPlan),
            Self::LayoutPlan => Some(Self::Assistant),
            Self::Assistant => Some(Self::ConfirmSummary),
            Self::ConfirmSummary => None,
        }
    }
}

/// Reason a storage device is permanently locked against installer writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockedReason {
    /// Device carries a detected live OpenZFS pool label (e.g. `agents`, `rpool`).
    ExistingZpool,
    /// Device has an active read-only policy lock.
    ReadOnlyPolicy,
}

/// Compact summary of OpenZFS active features on an existing detected pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZpoolFeatureSummary {
    /// Active OpenZFS feature count (e.g. `18` for `agents`, `19` for `rpool`).
    pub active_count: u8,
    /// `true` if `large_dnode` is active (`rpool`).
    pub large_dnode: bool,
    /// `true` if `block_cloning` / `block_cloning_endian` are active.
    pub block_cloning: bool,
    /// `true` if `encryption` is active on any dataset.
    pub encrypted: bool,
}

/// Read-only metadata for a detected existing OpenZFS pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExistingZpool {
    /// Pool name (e.g. `"agents"`, `"rpool"`).
    pub name: &'static str,
    /// Pool topology label (`"single"` or `"2-way mirror"`).
    pub topology: &'static str,
    /// Pool ashift value (`12` = 4 KiB).
    pub ashift: u8,
    /// Human-readable compression setting.
    pub compression: &'static str,
    /// Encryption summary (`"aes-256-gcm/passphrase"` or mixed).
    pub encryption_desc: &'static str,
    /// Active feature flags summary.
    pub features: ZpoolFeatureSummary,
}

/// Storage device entry shown in the Disk & Existing-ZPool Safety Inspector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskEntry {
    /// Stable display name (never opens live `/dev/nvme*`).
    pub name: &'static str,
    /// Hardware model string.
    pub model: &'static str,
    /// Hardware serial identifier.
    pub serial: &'static str,
    /// Human-readable capacity label.
    pub capacity: &'static str,
    /// Detected existing OpenZFS pool (`Some` always implies locked).
    pub existing_zpool: Option<ExistingZpool>,
    /// Explicit lock reason (`Some` forbids selection and confirmation).
    pub locked_reason: Option<LockedReason>,
}

impl DiskEntry {
    /// Returns `true` if this device must be rendered **RED LOCKED** and can
    /// never be selected or formatted.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        self.locked_reason.is_some() || self.existing_zpool.is_some()
    }
}

/// Outcome of attempting to select a disk slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionOutcome {
    /// Unlocked scratch disk selected.
    Selected(usize),
    /// Refused because the slot belongs to a **RED LOCKED** ZPool or policy lock.
    RefusedLocked(usize),
    /// Out-of-bounds slot index.
    OutOfBounds,
}

/// Encryption policy selectable on step 3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EncryptionMode {
    /// Native OpenZFS `aes-256-gcm` with passphrase confirmation.
    #[default]
    Aes256GcmPassphrase,
    /// Native OpenZFS `aes-256-gcm` with raw 32-byte key file.
    Aes256GcmRawKey,
    /// Native OpenZFS `aes-256-gcm` with TPM2 `PolicyPCR` sealed key.
    Aes256GcmTpm2Sealed,
}

impl EncryptionMode {
    /// Cycle to the next encryption option.
    #[inline]
    pub const fn cycle(self) -> Self {
        match self {
            Self::Aes256GcmPassphrase => Self::Aes256GcmRawKey,
            Self::Aes256GcmRawKey => Self::Aes256GcmTpm2Sealed,
            Self::Aes256GcmTpm2Sealed => Self::Aes256GcmPassphrase,
        }
    }

    /// Display label.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Aes256GcmPassphrase => "aes-256-gcm (passphrase)",
            Self::Aes256GcmRawKey => "aes-256-gcm (raw 32B key)",
            Self::Aes256GcmTpm2Sealed => "aes-256-gcm (TPM2 PolicyPCR)",
        }
    }

    /// `true` when matching passphrase confirmation is mandatory.
    #[inline]
    pub const fn requires_passphrase(self) -> bool {
        matches!(self, Self::Aes256GcmPassphrase)
    }
}

/// Discrete keyboard / pointer focus action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusAction {
    /// Advance focus forward (Tab / Down).
    Next,
    /// Move focus backward (Shift-Tab / Up).
    Prev,
    /// Activate the currently focused control (Enter / Space).
    Activate,
}

/// High-level input event processed by [`InstallerState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputEvent {
    /// Keyboard focus navigation or activation.
    Focus(FocusAction),
    /// Toggle WCAG AAA high-contrast theme (`Alt+A` / `h`).
    ToggleContrast,
    /// Toggle Qwen3-TTS offline voice narration (`Alt+T`).
    ToggleTts,
    /// Toggle offline assistant drawer (`Alt+D`).
    ToggleAssistant,
    /// Jump directly to a step (`F1`..=`F6`).
    JumpStep(InstallStep),
    /// Step forward (`Right` / Next).
    StepNext,
    /// Step backward (`Left` / Esc / Back).
    StepBack,
    /// Pointer click at viewport pixel coordinates `(x, y)`.
    PointerClick {
        /// Horizontal pixel position.
        x: u32,
        /// Vertical pixel position.
        y: u32,
    },
    /// Attempt to select a disk slot directly by index.
    SelectDisk(usize),
    /// Attempt to trigger final dry-run confirmation.
    Confirm,
}

/// Pure-safe read-only synthetic fixture reflecting Cyrene's live ZPools
/// (`agents` 18 features, `rpool` 19 features) plus one explicit scratch disk.
///
/// Strictly static metadata; never probes or modifies live `/dev/nvme*`.
pub const fn default_cyrene_fixture() -> [DiskEntry; MAX_DISKS] {
    [
        DiskEntry {
            name: "nvme-agents",
            model: "Samsung SSD 980 PRO 2TB",
            serial: "FIXTURE-AGENTS-RO",
            capacity: "1.81T",
            existing_zpool: Some(ExistingZpool {
                name: "agents",
                topology: "single",
                ashift: 12,
                compression: "zstd",
                encryption_desc: "mixed off + agents/coda aes-256-gcm/raw",
                features: ZpoolFeatureSummary {
                    active_count: 18,
                    large_dnode: false,
                    block_cloning: true,
                    encrypted: true,
                },
            }),
            locked_reason: Some(LockedReason::ExistingZpool),
        },
        DiskEntry {
            name: "nvme-rpool",
            model: "CT4000P310SSD8 4TB (x2)",
            serial: "FIXTURE-RPOOL-RO",
            capacity: "3.59T",
            existing_zpool: Some(ExistingZpool {
                name: "rpool",
                topology: "2-way mirror",
                ashift: 12,
                compression: "zstd",
                encryption_desc: "root aes-256-gcm/passphrase + swap zle",
                features: ZpoolFeatureSummary {
                    active_count: 19,
                    large_dnode: true,
                    block_cloning: true,
                    encrypted: true,
                },
            }),
            locked_reason: Some(LockedReason::ExistingZpool),
        },
        DiskEntry {
            name: "nvme-scratch0",
            model: "QEMU NVMe Scratch",
            serial: "ELYSIA-SCRATCH-01",
            capacity: "128G",
            existing_zpool: None,
            locked_reason: None,
        },
    ]
}

/// Complete deterministic state of the 6-step installer GUI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallerState {
    /// Active step (`1..=6`).
    pub step: InstallStep,
    /// Active color theme (`Elysia` or `HighContrastAaa`).
    pub theme: ThemeKind,
    /// Offline Qwen3-TTS voice narration enabled flag.
    pub tts_enabled: bool,
    /// Offline Qwen4 / Qwen3-TTS assistant drawer open flag.
    pub assistant_open: bool,
    /// Discovered disk entries (locked ZPools + optional scratch device).
    pub disks: [DiskEntry; MAX_DISKS],
    /// Selected unlocked scratch disk index (`None` until explicitly chosen).
    pub selected_disk: Option<usize>,
    /// Selected encryption policy.
    pub encryption: EncryptionMode,
    /// Masked passphrase length (`0..=MAX_PASSPHRASE_BYTES`).
    passphrase_len: usize,
    /// Confirmation passphrase length (`0..=MAX_PASSPHRASE_BYTES`).
    confirm_len: usize,
    /// Whether passphrase and confirmation bytes match exactly (constant-time).
    pub passphrase_matches: bool,
    /// Whether the dry-run confirmation phrase matches the selected scratch serial.
    pub confirm_serial_ack: bool,
    /// Keyboard focus index within the active layout controls.
    pub focus_index: usize,
    /// True once a dry-run install plan has been validly confirmed.
    pub committed_dry_run: bool,
    /// Last user-visible safety/status banner message.
    pub status_banner: &'static str,
    /// Last refused locked-ZPool attempt count (for audit/UX telemetry).
    pub locked_refusal_count: u32,
}

impl Default for InstallerState {
    fn default() -> Self {
        Self::new(default_cyrene_fixture())
    }
}

impl InstallerState {
    /// Create a fresh installer state from `disks`.
    pub const fn new(disks: [DiskEntry; MAX_DISKS]) -> Self {
        Self {
            step: InstallStep::Welcome,
            theme: ThemeKind::Elysia,
            tts_enabled: false,
            assistant_open: false,
            disks,
            selected_disk: None,
            encryption: EncryptionMode::Aes256GcmPassphrase,
            passphrase_len: 0,
            confirm_len: 0,
            passphrase_matches: false,
            confirm_serial_ack: false,
            focus_index: 0,
            committed_dry_run: false,
            status_banner: "Dry-run preview mode: existing ZPools are RED LOCKED.",
            locked_refusal_count: 0,
        }
    }

    /// Returns masked passphrase length without exposing secret bytes.
    #[inline]
    pub const fn passphrase_len(&self) -> usize {
        self.passphrase_len
    }

    /// Returns confirmation passphrase length without exposing secret bytes.
    #[inline]
    pub const fn confirm_len(&self) -> usize {
        self.confirm_len
    }

    /// Validate and store masked passphrase comparison result (constant-time),
    /// retaining zero secret bytes in installer UI state.
    pub fn set_passphrase_pair(&mut self, pass: &[u8], confirm: &[u8]) {
        self.passphrase_len = pass.len().min(MAX_PASSPHRASE_BYTES);
        self.confirm_len = confirm.len().min(MAX_PASSPHRASE_BYTES);
        let len_eq = pass.len() == confirm.len();
        let min_len = pass.len().min(confirm.len());
        let mut diff = 0u8;
        let mut i = 0usize;
        while i < min_len {
            diff |= pass[i] ^ confirm[i];
            i += 1;
        }
        self.passphrase_matches = len_eq && diff == 0 && pass.len() >= 12;
        self.committed_dry_run = false;
        self.status_banner = if self.passphrase_matches {
            "Passphrase confirmed (masked; bytes discarded from UI state)."
        } else {
            "Passphrase must match and be at least 12 bytes."
        };
    }

    /// Acknowledge the exact serial number of the currently selected scratch disk.
    pub fn acknowledge_selected_serial(&mut self, typed_serial: &str) -> bool {
        let Some(idx) = self.selected_disk else {
            self.confirm_serial_ack = false;
            return false;
        };
        if idx >= MAX_DISKS || self.disks[idx].is_locked() {
            self.selected_disk = None;
            self.confirm_serial_ack = false;
            self.locked_refusal_count = self.locked_refusal_count.saturating_add(1);
            self.status_banner = "LOCKED: cannot acknowledge a protected ZPool device.";
            return false;
        }
        let ok = typed_serial == self.disks[idx].serial;
        self.confirm_serial_ack = ok;
        self.committed_dry_run = false;
        self.status_banner = if ok {
            "Scratch disk serial confirmed for dry-run plan."
        } else {
            "Serial mismatch: dry-run confirmation remains locked."
        };
        ok
    }

    /// Returns `true` if the currently selected disk is strictly unlocked.
    #[inline]
    pub const fn has_valid_unlocked_selection(&self) -> bool {
        let Some(idx) = self.selected_disk else {
            return false;
        };
        idx < MAX_DISKS && !self.disks[idx].is_locked()
    }

    /// Returns `true` if encryption requirements are satisfied.
    #[inline]
    pub const fn encryption_ready(&self) -> bool {
        if self.encryption.requires_passphrase() {
            self.passphrase_matches && self.passphrase_len >= 12
        } else {
            true
        }
    }

    /// Returns `true` if final dry-run confirmation is strictly allowed.
    #[inline]
    pub const fn can_confirm_install(&self) -> bool {
        self.has_valid_unlocked_selection() && self.encryption_ready() && self.confirm_serial_ack
    }

    /// Attempt to select disk slot `idx`, unconditionally refusing **RED LOCKED**
    /// existing ZPools or read-only policy locks.
    pub const fn try_select_disk(&mut self, idx: usize) -> SelectionOutcome {
        if idx >= MAX_DISKS {
            return SelectionOutcome::OutOfBounds;
        }
        if self.disks[idx].is_locked() {
            self.locked_refusal_count = self.locked_refusal_count.saturating_add(1);
            self.status_banner = "LOCKED: existing ZPool is read-only and cannot be selected.";
            return SelectionOutcome::RefusedLocked(idx);
        }
        if !matches!(self.selected_disk, Some(prev) if prev == idx) {
            self.confirm_serial_ack = false;
            self.committed_dry_run = false;
        }
        self.selected_disk = Some(idx);
        self.status_banner = "Scratch target selected (non-destructive dry-run only).";
        SelectionOutcome::Selected(idx)
    }

    /// Attempt to commit the non-destructive dry-run plan.
    pub const fn try_confirm_install(&mut self) -> bool {
        if !self.can_confirm_install() {
            self.committed_dry_run = false;
            self.status_banner =
                "Refused: select unlocked scratch disk, valid encryption, and serial ack.";
            return false;
        }
        self.committed_dry_run = true;
        self.status_banner = "Dry-run plan confirmed (zero live disk writes executed).";
        true
    }

    /// Process a control activation by semantic ID.
    pub const fn activate_control(&mut self, id: ControlId) {
        match id {
            ControlId::Back => {
                if let Some(p) = self.step.prev() {
                    self.step = p;
                    self.focus_index = 0;
                }
            }
            ControlId::Next => {
                if let Some(n) = self.step.next() {
                    let allowed = match self.step {
                        InstallStep::DiskSafety => self.has_valid_unlocked_selection(),
                        InstallStep::Encryption => self.encryption_ready(),
                        _ => true,
                    };
                    if allowed {
                        self.step = n;
                        self.focus_index = 0;
                    } else {
                        self.status_banner = "Step locked: complete required safety check first.";
                    }
                }
            }
            ControlId::ToggleContrast => {
                self.theme = match self.theme {
                    ThemeKind::Elysia => ThemeKind::HighContrastAaa,
                    ThemeKind::HighContrastAaa => ThemeKind::Elysia,
                };
                self.status_banner = match self.theme {
                    ThemeKind::Elysia => "Theme: Elysia crystalline palette.",
                    ThemeKind::HighContrastAaa => "Theme: WCAG AAA high-contrast enabled.",
                };
            }
            ControlId::ToggleTts => {
                self.tts_enabled = !self.tts_enabled;
                self.status_banner = if self.tts_enabled {
                    "Offline Qwen3-TTS narration enabled."
                } else {
                    "Offline Qwen3-TTS narration muted."
                };
            }
            ControlId::ToggleAssistant => {
                self.assistant_open = !self.assistant_open;
            }
            ControlId::DiskSlot(idx) => {
                let _ = self.try_select_disk(idx);
            }
            ControlId::CycleEncryption => {
                self.encryption = self.encryption.cycle();
                self.committed_dry_run = false;
            }
            ControlId::ConfirmInstall => {
                let _ = self.try_confirm_install();
            }
        }
    }

    /// Process a keyboard or pointer event against `viewport`.
    pub const fn handle_event(&mut self, event: InputEvent, viewport: Viewport) {
        let layout = Layout::compute(viewport, self.step, self.assistant_open);
        match event {
            InputEvent::Focus(FocusAction::Next) => {
                if layout.control_count > 0 {
                    self.focus_index = (self.focus_index + 1) % layout.control_count;
                }
            }
            InputEvent::Focus(FocusAction::Prev) => {
                if layout.control_count > 0 {
                    self.focus_index = if self.focus_index == 0 {
                        layout.control_count - 1
                    } else {
                        self.focus_index - 1
                    };
                }
            }
            InputEvent::Focus(FocusAction::Activate) => {
                if self.focus_index < layout.control_count
                    && let Some(ctrl) = layout.controls[self.focus_index]
                {
                    self.activate_control(ctrl.id);
                }
            }
            InputEvent::ToggleContrast => self.activate_control(ControlId::ToggleContrast),
            InputEvent::ToggleTts => self.activate_control(ControlId::ToggleTts),
            InputEvent::ToggleAssistant => self.activate_control(ControlId::ToggleAssistant),
            InputEvent::JumpStep(target) => {
                // Direct jumps into later steps still enforce DiskSafety & Encryption gates.
                let allowed = match target {
                    InstallStep::Welcome | InstallStep::DiskSafety => true,
                    InstallStep::Encryption => self.has_valid_unlocked_selection(),
                    InstallStep::LayoutPlan
                    | InstallStep::Assistant
                    | InstallStep::ConfirmSummary => {
                        self.has_valid_unlocked_selection() && self.encryption_ready()
                    }
                };
                if allowed {
                    self.step = target;
                    self.focus_index = 0;
                } else {
                    self.status_banner = "Navigation blocked until safety prerequisites pass.";
                }
            }
            InputEvent::StepNext => self.activate_control(ControlId::Next),
            InputEvent::StepBack => self.activate_control(ControlId::Back),
            InputEvent::PointerClick { x, y } => {
                if let Some(ctrl_id) = layout.hit_test(x, y) {
                    self.activate_control(ctrl_id);
                }
            }
            InputEvent::SelectDisk(idx) => {
                let _ = self.try_select_disk(idx);
            }
            InputEvent::Confirm => {
                let _ = self.try_confirm_install();
            }
        }
    }
}
