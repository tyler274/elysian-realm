//! Pure-safe, zero-I/O state machine for the Elysian-Realm LiveUSB installer TUI.
//!
//! This module intentionally imports neither `crossterm` nor `ratatui` and performs
//! no filesystem, process, or terminal I/O so that it can be verified directly
//! under Miri (Tree Borrows) and Kani.

/// Exact confirmation phrase required to unlock destructive execution.
pub const CONFIRM_PHRASE: &str = "ERASE-AND-INSTALL";

/// Maximum accepted length of the destructive confirmation input buffer.
pub const MAX_CONFIRM_LEN: usize = 32;

/// Upper bound on selectable storage disks in the wizard.
pub const MAX_DISKS: usize = 8;

/// Minimum terminal width for the full (non-compact) layout.
pub const COMPACT_MIN_WIDTH: u16 = 50;

/// Minimum terminal height for the full (non-compact) layout.
pub const COMPACT_MIN_HEIGHT: u16 = 16;

/// Ordered steps of the 6-step LiveUSB OS installer wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WizardStep {
    #[default]
    Welcome,
    Storage,
    Encryption,
    Bootloader,
    Review,
    Execute,
}

impl WizardStep {
    /// All wizard steps in lifecycle order.
    pub const ALL: [WizardStep; 6] = [
        WizardStep::Welcome,
        WizardStep::Storage,
        WizardStep::Encryption,
        WizardStep::Bootloader,
        WizardStep::Review,
        WizardStep::Execute,
    ];

    /// 0-based index of this step.
    pub const fn index(self) -> usize {
        match self {
            Self::Welcome => 0,
            Self::Storage => 1,
            Self::Encryption => 2,
            Self::Bootloader => 3,
            Self::Review => 4,
            Self::Execute => 5,
        }
    }

    /// 1-based step number for display.
    pub const fn number(self) -> u8 {
        (self.index() as u8) + 1
    }

    /// Construct a step from a 0-based index (clamping out-of-range values).
    pub const fn from_index(idx: usize) -> Self {
        match idx {
            0 => Self::Welcome,
            1 => Self::Storage,
            2 => Self::Encryption,
            3 => Self::Bootloader,
            4 => Self::Review,
            _ => Self::Execute,
        }
    }

    /// Full step title.
    pub const fn title(self) -> &'static str {
        match self {
            Self::Welcome => "Welcome & Environment",
            Self::Storage => "Storage Topology & Disks",
            Self::Encryption => "Encryption & Swap Safety",
            Self::Bootloader => "Bootloader & Profile",
            Self::Review => "Plan Review & Confirmation",
            Self::Execute => "Execution & zdb Verify",
        }
    }

    /// Short label for the step indicator bar.
    pub const fn short_title(self) -> &'static str {
        match self {
            Self::Welcome => "Welcome",
            Self::Storage => "Storage",
            Self::Encryption => "Encrypt",
            Self::Bootloader => "Boot",
            Self::Review => "Review",
            Self::Execute => "Execute",
        }
    }

    /// Number of focusable controls on this step (always >= 1).
    pub const fn item_count(self) -> usize {
        match self {
            Self::Welcome => 1,
            Self::Storage => 5,
            Self::Encryption => 4,
            Self::Bootloader => 3,
            Self::Review => 4,
            Self::Execute => 1,
        }
    }
}

/// Supported OpenZFS `rpool` vdev topologies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Topology {
    Single,
    #[default]
    Mirror,
    Raidz1,
    Raidz2,
    Raidz3,
}

impl Topology {
    /// All supported topologies in order.
    pub const ALL: [Topology; 5] = [
        Topology::Single,
        Topology::Mirror,
        Topology::Raidz1,
        Topology::Raidz2,
        Topology::Raidz3,
    ];

    /// Minimum number of disks required for this topology.
    pub const fn min_disks(self) -> usize {
        match self {
            Self::Single => 1,
            Self::Mirror => 2,
            Self::Raidz1 => 3,
            Self::Raidz2 => 4,
            Self::Raidz3 => 5,
        }
    }

    /// Canonical CLI/spec string name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Mirror => "mirror",
            Self::Raidz1 => "raidz1",
            Self::Raidz2 => "raidz2",
            Self::Raidz3 => "raidz3",
        }
    }

    /// Cycle forward through topologies.
    pub const fn next(self) -> Self {
        match self {
            Self::Single => Self::Mirror,
            Self::Mirror => Self::Raidz1,
            Self::Raidz1 => Self::Raidz2,
            Self::Raidz2 => Self::Raidz3,
            Self::Raidz3 => Self::Single,
        }
    }

    /// Cycle backward through topologies.
    pub const fn prev(self) -> Self {
        match self {
            Self::Single => Self::Raidz3,
            Self::Mirror => Self::Single,
            Self::Raidz1 => Self::Mirror,
            Self::Raidz2 => Self::Raidz1,
            Self::Raidz3 => Self::Raidz2,
        }
    }
}

/// Native OpenZFS `aes-256-gcm` key mode.
///
/// Raw key material and passphrases are never stored, logged, or rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyMode {
    #[default]
    PassphrasePrompt,
    RawKeyFile,
}

impl KeyMode {
    /// OpenZFS encryption algorithm (fixed to native `aes-256-gcm`).
    pub const fn algorithm(self) -> &'static str {
        "aes-256-gcm"
    }

    /// OpenZFS `keyformat` property value.
    pub const fn keyformat(self) -> &'static str {
        match self {
            Self::PassphrasePrompt => "passphrase",
            Self::RawKeyFile => "raw",
        }
    }

    /// Toggle between passphrase prompt and raw keyfile modes.
    pub const fn toggle(self) -> Self {
        match self {
            Self::PassphrasePrompt => Self::RawKeyFile,
            Self::RawKeyFile => Self::PassphrasePrompt,
        }
    }

    /// Safe human-readable description (never contains secret material).
    pub const fn display_summary(self) -> &'static str {
        match self {
            Self::PassphrasePrompt => "aes-256-gcm / passphrase (prompt at zpool create)",
            Self::RawKeyFile => "aes-256-gcm / raw (file:/// keyfile, bytes never echoed)",
        }
    }
}

/// Tier-1 swap backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SwapBackend {
    #[default]
    Partition,
    MdadmRaid1,
    Zvol,
}

impl SwapBackend {
    /// Canonical CLI/spec string name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Partition => "partition",
            Self::MdadmRaid1 => "mdadm-raid1",
            Self::Zvol => "zvol",
        }
    }

    /// Cycle forward through swap backends.
    pub const fn next(self) -> Self {
        match self {
            Self::Partition => Self::MdadmRaid1,
            Self::MdadmRaid1 => Self::Zvol,
            Self::Zvol => Self::Partition,
        }
    }

    /// Cycle backward through swap backends.
    pub const fn prev(self) -> Self {
        match self {
            Self::Partition => Self::Zvol,
            Self::MdadmRaid1 => Self::Partition,
            Self::Zvol => Self::MdadmRaid1,
        }
    }

    /// Whether this backend uses an unsafe ZVOL swap device.
    pub const fn is_zvol(self) -> bool {
        matches!(self, Self::Zvol)
    }
}

/// Honest verification / step execution status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerifyStatus {
    #[default]
    Pending,
    Pass,
    Fail,
    Skipped,
}

impl VerifyStatus {
    /// Canonical lowercase status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Skipped => "skipped",
        }
    }

    /// Compact uppercase badge for terminal rendering.
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Skipped => "SKIPPED",
        }
    }
}

/// Environment summary displayed on Step 1 (Welcome).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvSummary {
    pub is_tty_stdin: bool,
    pub is_tty_stdout: bool,
    pub is_headless: bool,
    pub live_usb_mode: bool,
    pub oracle_count: usize,
    pub hostname: String,
    pub arch: String,
}

impl Default for EnvSummary {
    fn default() -> Self {
        Self {
            is_tty_stdin: false,
            is_tty_stdout: false,
            is_headless: true,
            live_usb_mode: false,
            oracle_count: 6,
            hostname: "elysian-live".into(),
            arch: "x86_64".into(),
        }
    }
}

/// Recorded execution or verification log line on Step 6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionEntry {
    pub phase: String,
    pub step: String,
    pub status: VerifyStatus,
    pub detail: String,
}

/// Overflow-free layout geometry computed for any terminal size `(width, height)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutGeometry {
    pub width: u16,
    pub height: u16,
    pub header_height: u16,
    pub body_height: u16,
    pub footer_height: u16,
    pub compact_mode: bool,
}

/// Compute non-overlapping, overflow-free vertical layout heights for `(width, height)`.
pub const fn compute_layout_geometry(width: u16, height: u16) -> LayoutGeometry {
    let compact_mode = width < COMPACT_MIN_WIDTH || height < COMPACT_MIN_HEIGHT;
    if height == 0 {
        return LayoutGeometry {
            width,
            height: 0,
            header_height: 0,
            body_height: 0,
            footer_height: 0,
            compact_mode: true,
        };
    }
    let header_height: u16 = if compact_mode {
        1
    } else if height >= 20 {
        3
    } else {
        2
    };
    let footer_height: u16 = if compact_mode { 1 } else { 2 };
    let used = header_height.saturating_add(footer_height);
    if used > height {
        let clamped_header = 1;
        let clamped_footer = height.saturating_sub(clamped_header);
        LayoutGeometry {
            width,
            height,
            header_height: clamped_header,
            body_height: 0,
            footer_height: clamped_footer,
            compact_mode: true,
        }
    } else {
        LayoutGeometry {
            width,
            height,
            header_height,
            body_height: height.saturating_sub(used),
            footer_height,
            compact_mode,
        }
    }
}

/// Pure keyboard input events handled by [`WizardState::handle_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardKey {
    Up,
    Down,
    Left,
    Right,
    Next,
    Prev,
    Toggle,
    Enter,
    Backspace,
    Char(char),
    ConfirmExecute,
    Quit,
}

/// High-level action returned by [`WizardState::handle_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardAction {
    Continue,
    Quit,
    StartExecute,
}

/// Fixed-capacity ASCII buffer for the destructive confirmation phrase.
///
/// Zero heap allocations; stores only printable ASCII bytes so `as_str()` is
/// always valid UTF-8 and bounded by [`MAX_CONFIRM_LEN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmBuffer {
    buf: [u8; MAX_CONFIRM_LEN],
    len: usize,
}

impl Default for ConfirmBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfirmBuffer {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MAX_CONFIRM_LEN],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len.min(MAX_CONFIRM_LEN)]
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    pub fn push_ascii(&mut self, c: char) {
        if self.len < MAX_CONFIRM_LEN && c.is_ascii() {
            self.buf[self.len] = c as u8;
            self.len += 1;
        }
    }

    pub fn pop(&mut self) {
        if self.len > 0 {
            self.len -= 1;
            self.buf[self.len] = 0;
        }
    }

    pub fn set_str(&mut self, s: &str) {
        self.buf = [0u8; MAX_CONFIRM_LEN];
        self.len = 0;
        let bytes = s.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && i < MAX_CONFIRM_LEN {
            if bytes[i].is_ascii() {
                self.buf[self.len] = bytes[i];
                self.len += 1;
            }
            i += 1;
        }
    }

    pub fn matches_phrase(&self, phrase: &str) -> bool {
        let a = self.as_bytes();
        let b = phrase.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0usize;
        while i < b.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Complete deterministic state of the 6-step LiveUSB OS installer wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizardState {
    pub step: WizardStep,
    pub focus_index: usize,
    pub env: EnvSummary,
    // Step 2: Storage Topology & Disks
    pub topology: Topology,
    pub disk_count: usize,
    pub with_bpool: bool,
    pub include_agents: bool,
    pub using_image_files: bool,
    pub allow_image_files: bool,
    // Step 3: Encryption & Swap Safety
    pub key_mode: KeyMode,
    pub raw_key_path: String,
    pub zswap_enabled: bool,
    pub swap_backend: SwapBackend,
    pub allow_zvol_swap: bool,
    // Step 4: Bootloader & Profile
    pub profile: String,
    pub flake_ref: String,
    pub mount_root: String,
    pub enable_sprout: bool,
    pub verify_zdb: bool,
    // Step 5: Plan Review & Destructive Confirmation Gate
    pub dry_run: bool,
    pub preflight_ok: bool,
    pub preflight_issues: [&'static str; 4],
    pub preflight_issue_count: usize,
    pub planned_step_count: usize,
    pub confirm_input: ConfirmBuffer,
    pub editing_confirm: bool,
    // Step 6: Execution & zdb Verification
    pub execute_triggered: bool,
    pub execution_log: Vec<ExecutionEntry>,
    pub zdb_status: VerifyStatus,
    pub status_message: &'static str,
}

impl Default for WizardState {
    fn default() -> Self {
        Self::new(EnvSummary::default())
    }
}

/// Return `true` when `bytes` is a safe absolute POSIX path with no control
/// bytes (`\n`, `\r`, `\0`) and no `..` path segment.
///
/// Written as a single linear byte scan (avoiding `str::split` / `memchr`) so
/// it stays trivially analyzable under CBMC/Kani without unwinding blowup.
pub fn is_safe_abs_path(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes[0] != b'/' {
        return false;
    }
    let mut seg_start = 1usize;
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' || b == 0 {
            return false;
        }
        if b == b'/' {
            if i.saturating_sub(seg_start) == 2
                && bytes[seg_start] == b'.'
                && bytes[seg_start + 1] == b'.'
            {
                return false;
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    !(bytes.len().saturating_sub(seg_start) == 2
        && bytes[seg_start] == b'.'
        && bytes[seg_start + 1] == b'.')
}

impl WizardState {
    /// Construct a new wizard state with all fail-closed safe defaults.
    pub fn new(env: EnvSummary) -> Self {
        let mut state = Self {
            step: WizardStep::Welcome,
            focus_index: 0,
            env,
            topology: Topology::Mirror,
            disk_count: 2,
            with_bpool: false,
            include_agents: true,
            using_image_files: false,
            allow_image_files: false,
            key_mode: KeyMode::PassphrasePrompt,
            raw_key_path: "/etc/zfs/keys/rpool.key".into(),
            zswap_enabled: true,
            swap_backend: SwapBackend::Partition,
            allow_zvol_swap: false,
            profile: "cyrene".into(),
            flake_ref: ".#Cyrene".into(),
            mount_root: "/mnt".into(),
            enable_sprout: false,
            verify_zdb: true,
            dry_run: true,
            preflight_ok: false,
            preflight_issues: [""; 4],
            preflight_issue_count: 0,
            planned_step_count: 0,
            confirm_input: ConfirmBuffer::new(),
            editing_confirm: false,
            execute_triggered: false,
            execution_log: Vec::new(),
            zdb_status: VerifyStatus::Skipped,
            status_message: "Plan-first dry-run mode active (safe default)",
        };
        state.recompute_preflight();
        state
    }

    /// Whether the selected disk count satisfies the active ZFS topology.
    pub fn is_valid_disk_selection(&self) -> bool {
        if self.disk_count == 0 || self.disk_count > MAX_DISKS {
            return false;
        }
        match self.topology {
            Topology::Single => self.disk_count == 1,
            other => self.disk_count >= other.min_disks(),
        }
    }

    /// Whether the swap configuration satisfies the ZVOL deadlock guard.
    pub const fn is_safe_swap_selection(&self) -> bool {
        !self.swap_backend.is_zvol() || self.allow_zvol_swap
    }

    /// Whether file-backed image mode is explicitly opted in when requested.
    pub const fn is_safe_image_selection(&self) -> bool {
        !self.using_image_files || self.allow_image_files
    }

    /// Whether the configured encryption key mode/path is structurally valid.
    pub fn is_valid_key_mode(&self) -> bool {
        match self.key_mode {
            KeyMode::PassphrasePrompt => true,
            KeyMode::RawKeyFile => is_safe_abs_path(self.raw_key_path.as_bytes()),
        }
    }

    /// Return the active slice of preflight failure reasons (empty when `preflight_ok`).
    pub fn preflight_issues(&self) -> &[&'static str] {
        &self.preflight_issues[..self.preflight_issue_count.min(4)]
    }

    /// Recompute `preflight_ok` and `preflight_issues` deterministically with zero allocation.
    pub fn recompute_preflight(&mut self) {
        self.preflight_issues = [""; 4];
        let mut count = 0usize;
        if !self.is_valid_disk_selection() {
            self.preflight_issues[count] = "disk count does not match selected ZFS topology";
            count += 1;
        }
        if !self.is_safe_image_selection() {
            self.preflight_issues[count] =
                "image-file targets require explicit allow_image_files opt-in";
            count += 1;
        }
        if !self.is_safe_swap_selection() {
            self.preflight_issues[count] =
                "ZVOL swap refused unless allow_zvol_swap is explicitly enabled";
            count += 1;
        }
        if !self.is_valid_key_mode() {
            self.preflight_issues[count] = "raw key mode requires an absolute path without '..'";
            count += 1;
        }
        self.preflight_issue_count = count;
        self.preflight_ok = count == 0;
    }

    /// Exact match check against [`CONFIRM_PHRASE`].
    pub fn confirm_phrase_matches(&self) -> bool {
        self.confirm_input.matches_phrase(CONFIRM_PHRASE)
    }

    /// Single source of truth for the destructive execution gate.
    ///
    /// Execution is reachable if and only if all three conditions hold:
    /// `preflight_ok && confirm_phrase_matches() && !dry_run`.
    pub fn can_execute(&self) -> bool {
        self.preflight_ok && self.confirm_phrase_matches() && !self.dry_run
    }

    /// Resolve the OpenZFS `keylocation` string for plan generation (never secret bytes).
    pub fn keylocation(&self) -> String {
        match self.key_mode {
            KeyMode::PassphrasePrompt => "prompt".into(),
            KeyMode::RawKeyFile => format!("file://{}", self.raw_key_path),
        }
    }

    /// Clamp `focus_index` to valid bounds for the current step.
    pub fn clamp_focus(&mut self) {
        let count = self.step.item_count();
        if count == 0 {
            self.focus_index = 0;
        } else if self.focus_index >= count {
            self.focus_index = count - 1;
        }
    }

    /// Enforce fail-closed state invariant: `Execute` is unreachable without `can_execute()`.
    fn enforce_execute_gate(&mut self) {
        if !self.can_execute() && (self.step == WizardStep::Execute || self.execute_triggered) {
            self.step = WizardStep::Review;
            self.execute_triggered = false;
            self.clamp_focus();
        }
    }

    /// Attempt to transition from Step 5 (`Review`) into Step 6 (`Execute`).
    fn try_execute(&mut self) -> WizardAction {
        self.recompute_preflight();
        if !self.preflight_ok {
            self.status_message = "Execute blocked: preflight checks failed";
            return WizardAction::Continue;
        }
        if self.dry_run {
            self.status_message =
                "Execute blocked: dry-run mode is active (disarm dry-run on Review first)";
            return WizardAction::Continue;
        }
        if !self.confirm_phrase_matches() {
            self.status_message =
                "Execute blocked: type exact phrase `ERASE-AND-INSTALL` to confirm";
            return WizardAction::Continue;
        }
        self.editing_confirm = false;
        self.step = WizardStep::Execute;
        self.focus_index = 0;
        self.execute_triggered = true;
        self.status_message = "Execution gate satisfied; running install plan";
        WizardAction::StartExecute
    }

    /// Process a single pure keyboard event and return the resulting action.
    pub fn handle_key(&mut self, key: WizardKey) -> WizardAction {
        self.recompute_preflight();
        self.enforce_execute_gate();
        self.clamp_focus();

        if key == WizardKey::Quit {
            return WizardAction::Quit;
        }

        // Active confirmation phrase editor on Step 5 captures text keys.
        if self.step == WizardStep::Review && self.editing_confirm {
            match key {
                WizardKey::Char(c) if c.is_ascii_graphic() || c == '-' => {
                    self.confirm_input.push_ascii(c);
                    self.enforce_execute_gate();
                    self.status_message = if self.confirm_phrase_matches() {
                        "Confirmation phrase matched"
                    } else {
                        "Type `ERASE-AND-INSTALL` to unlock Execute"
                    };
                    return WizardAction::Continue;
                }
                WizardKey::Backspace => {
                    self.confirm_input.pop();
                    self.enforce_execute_gate();
                    self.status_message = "Updated confirmation input";
                    return WizardAction::Continue;
                }
                WizardKey::Enter => {
                    self.editing_confirm = false;
                    self.status_message = if self.confirm_phrase_matches() {
                        "Confirmation phrase locked in (matched)"
                    } else {
                        "Phrase mismatch (expected `ERASE-AND-INSTALL`)"
                    };
                    return WizardAction::Continue;
                }
                WizardKey::Next | WizardKey::Prev | WizardKey::Up | WizardKey::Down => {
                    self.editing_confirm = false;
                }
                _ => return WizardAction::Continue,
            }
        }

        // Normalize vi-style navigation aliases once so handle_key stays non-recursive.
        let key = match key {
            WizardKey::Char('j') => WizardKey::Down,
            WizardKey::Char('k') => WizardKey::Up,
            WizardKey::Char('h') => WizardKey::Left,
            WizardKey::Char('l') => WizardKey::Right,
            WizardKey::Char('n') => WizardKey::Next,
            WizardKey::Char('p') => WizardKey::Prev,
            WizardKey::Char(' ') => WizardKey::Toggle,
            other => other,
        };

        match key {
            WizardKey::Quit => WizardAction::Quit,
            WizardKey::ConfirmExecute => {
                if self.step == WizardStep::Review {
                    self.try_execute()
                } else {
                    self.status_message =
                        "Execute is only available from Step 5 (Plan Review & Confirmation)";
                    WizardAction::Continue
                }
            }
            WizardKey::Next => {
                self.editing_confirm = false;
                match self.step {
                    WizardStep::Welcome
                    | WizardStep::Storage
                    | WizardStep::Encryption
                    | WizardStep::Bootloader => {
                        let next_idx = self.step.index().saturating_add(1);
                        self.step =
                            WizardStep::from_index(next_idx.min(WizardStep::Review.index()));
                        self.focus_index = 0;
                    }
                    WizardStep::Review => {
                        self.status_message =
                            "Review step: press Execute (item 3) once gate conditions pass";
                    }
                    WizardStep::Execute => {
                        self.enforce_execute_gate();
                    }
                }
                WizardAction::Continue
            }
            WizardKey::Prev => {
                self.editing_confirm = false;
                if self.step == WizardStep::Execute {
                    self.step = WizardStep::Review;
                    self.focus_index = 0;
                } else if self.step.index() > 0 {
                    self.step = WizardStep::from_index(self.step.index() - 1);
                    self.focus_index = 0;
                }
                WizardAction::Continue
            }
            WizardKey::Up => {
                self.focus_index = self.focus_index.saturating_sub(1);
                WizardAction::Continue
            }
            WizardKey::Down => {
                if self.step == WizardStep::Execute {
                    let max_idx = self.execution_log.len().saturating_sub(1);
                    if self.focus_index < max_idx {
                        self.focus_index += 1;
                    }
                } else {
                    let max_idx = self.step.item_count().saturating_sub(1);
                    if self.focus_index < max_idx {
                        self.focus_index += 1;
                    }
                }
                WizardAction::Continue
            }
            WizardKey::Left => {
                self.adjust_focused(false);
                self.recompute_preflight();
                self.enforce_execute_gate();
                WizardAction::Continue
            }
            WizardKey::Right => {
                self.adjust_focused(true);
                self.recompute_preflight();
                self.enforce_execute_gate();
                WizardAction::Continue
            }
            WizardKey::Toggle => {
                self.toggle_focused();
                self.recompute_preflight();
                self.enforce_execute_gate();
                WizardAction::Continue
            }
            WizardKey::Enter => {
                let action = self.activate_focused();
                self.recompute_preflight();
                self.enforce_execute_gate();
                action
            }
            WizardKey::Backspace => {
                if self.step == WizardStep::Review && self.focus_index == 1 {
                    self.confirm_input.pop();
                    self.enforce_execute_gate();
                }
                WizardAction::Continue
            }
            WizardKey::Char('q') => WizardAction::Quit,
            WizardKey::Char(_) => WizardAction::Continue,
        }
    }

    fn adjust_focused(&mut self, forward: bool) {
        match (self.step, self.focus_index) {
            (WizardStep::Storage, 0) => {
                self.topology = if forward {
                    self.topology.next()
                } else {
                    self.topology.prev()
                };
                self.status_message = "Updated rpool topology";
            }
            (WizardStep::Storage, 1) => {
                if forward {
                    if self.disk_count < MAX_DISKS {
                        self.disk_count += 1;
                    }
                } else if self.disk_count > 1 {
                    self.disk_count -= 1;
                }
                self.status_message = "Updated selected disk count";
            }
            (WizardStep::Encryption, 2) => {
                self.swap_backend = if forward {
                    self.swap_backend.next()
                } else {
                    self.swap_backend.prev()
                };
                self.status_message = "Updated Tier-1 swap backend";
            }
            _ => self.toggle_focused(),
        }
    }

    fn toggle_focused(&mut self) {
        match (self.step, self.focus_index) {
            (WizardStep::Storage, 0) => {
                self.topology = self.topology.next();
                self.status_message = "Updated rpool topology";
            }
            (WizardStep::Storage, 1) => {
                self.disk_count = if self.disk_count >= MAX_DISKS {
                    1
                } else {
                    self.disk_count + 1
                };
                self.status_message = "Updated selected disk count";
            }
            (WizardStep::Storage, 2) => {
                self.with_bpool = !self.with_bpool;
                self.status_message = if self.with_bpool {
                    "Boot-on-ZFS bpool enabled"
                } else {
                    "Boot-on-ZFS bpool disabled"
                };
            }
            (WizardStep::Storage, 3) => {
                self.include_agents = !self.include_agents;
                self.status_message = if self.include_agents {
                    "Separate agents pool enabled"
                } else {
                    "Separate agents pool disabled"
                };
            }
            (WizardStep::Storage, 4) => {
                self.allow_image_files = !self.allow_image_files;
                self.status_message = if self.allow_image_files {
                    "Image-file target opt-in enabled"
                } else {
                    "Image-file target opt-in disabled (safe default)"
                };
            }
            (WizardStep::Encryption, 0) => {
                self.key_mode = self.key_mode.toggle();
                self.status_message = match self.key_mode {
                    KeyMode::PassphrasePrompt => "Key mode: aes-256-gcm passphrase prompt",
                    KeyMode::RawKeyFile => "Key mode: aes-256-gcm raw keyfile (file:///)",
                };
            }
            (WizardStep::Encryption, 1) => {
                self.zswap_enabled = !self.zswap_enabled;
                self.status_message = if self.zswap_enabled {
                    "Tier-0 zswap enabled"
                } else {
                    "Tier-0 zswap disabled"
                };
            }
            (WizardStep::Encryption, 2) => {
                self.swap_backend = self.swap_backend.next();
                self.status_message = "Updated Tier-1 swap backend";
            }
            (WizardStep::Encryption, 3) => {
                self.allow_zvol_swap = !self.allow_zvol_swap;
                self.status_message = if self.allow_zvol_swap {
                    "WARNING: allow_zvol_swap enabled (deadlock risk during reclaim)"
                } else {
                    "allow_zvol_swap disabled (safe default)"
                };
            }
            (WizardStep::Bootloader, 0) => {
                self.enable_sprout = !self.enable_sprout;
                self.status_message = if self.enable_sprout {
                    "Sprout / PhiLia093 opt-in enabled"
                } else {
                    "Default bootloader retained (enable_sprout = false)"
                };
            }
            (WizardStep::Bootloader, 1) => {
                self.verify_zdb = !self.verify_zdb;
                self.status_message = if self.verify_zdb {
                    "Post-install zdb check enabled"
                } else {
                    "Post-install zdb check disabled"
                };
            }
            (WizardStep::Bootloader, 2) => {
                self.step = WizardStep::Review;
                self.focus_index = 0;
            }
            (WizardStep::Review, 0) => {
                self.dry_run = !self.dry_run;
                self.status_message = if self.dry_run {
                    "Dry-run mode re-enabled (Execute locked)"
                } else {
                    "Dry-run disarmed — confirmation phrase still required to Execute"
                };
            }
            (WizardStep::Review, 1) => {
                self.editing_confirm = true;
                self.status_message = "Typing confirmation phrase (expect `ERASE-AND-INSTALL`)";
            }
            (WizardStep::Review, 3) => {
                self.step = WizardStep::Bootloader;
                self.focus_index = 0;
            }
            _ => {}
        }
    }

    fn activate_focused(&mut self) -> WizardAction {
        match (self.step, self.focus_index) {
            (WizardStep::Welcome, _) => {
                self.step = WizardStep::Storage;
                self.focus_index = 0;
                WizardAction::Continue
            }
            (WizardStep::Review, 1) => {
                self.editing_confirm = true;
                self.status_message = "Typing confirmation phrase (expect `ERASE-AND-INSTALL`)";
                WizardAction::Continue
            }
            (WizardStep::Review, 2) => self.try_execute(),
            (WizardStep::Review, 3) => {
                self.step = WizardStep::Bootloader;
                self.focus_index = 0;
                WizardAction::Continue
            }
            (WizardStep::Execute, _) => WizardAction::Quit,
            _ => {
                self.toggle_focused();
                WizardAction::Continue
            }
        }
    }

    /// Append an execution or verification entry to Step 6 log.
    pub fn record_step_result(
        &mut self,
        phase: impl Into<String>,
        step: impl Into<String>,
        status: VerifyStatus,
        detail: impl Into<String>,
    ) {
        self.execution_log.push(ExecutionEntry {
            phase: phase.into(),
            step: step.into(),
            status,
            detail: detail.into(),
        });
    }

    /// Update the final `zdb` verification status displayed on Step 6.
    pub fn set_zdb_status(&mut self, status: VerifyStatus) {
        self.zdb_status = status;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_fail_closed() {
        let state = WizardState::default();
        assert_eq!(state.step, WizardStep::Welcome);
        assert!(!state.enable_sprout);
        assert!(!state.allow_zvol_swap);
        assert!(!state.allow_image_files);
        assert!(state.dry_run);
        assert!(!state.execute_triggered);
        assert!(state.preflight_ok);
        assert!(!state.confirm_phrase_matches());
        assert!(!state.can_execute());
        assert_eq!(state.zdb_status, VerifyStatus::Skipped);
    }

    #[test]
    fn execute_gate_rejects_partial_conditions() {
        let mut state = WizardState::default();
        // Navigate to Review.
        for _ in 0..4 {
            assert_eq!(state.handle_key(WizardKey::Next), WizardAction::Continue);
        }
        assert_eq!(state.step, WizardStep::Review);

        // 1. Default dry-run + empty phrase.
        assert_eq!(
            state.handle_key(WizardKey::ConfirmExecute),
            WizardAction::Continue
        );
        assert_eq!(state.step, WizardStep::Review);
        assert!(!state.execute_triggered);

        // 2. Disarm dry-run, wrong phrase.
        assert_eq!(state.handle_key(WizardKey::Toggle), WizardAction::Continue);
        assert!(!state.dry_run);
        state.confirm_input.set_str("WRONG");
        assert_eq!(
            state.handle_key(WizardKey::ConfirmExecute),
            WizardAction::Continue
        );
        assert_eq!(state.step, WizardStep::Review);
        assert!(!state.execute_triggered);

        // 3. Exact phrase, but dry-run still ON.
        state.dry_run = true;
        state.confirm_input.set_str(CONFIRM_PHRASE);
        assert_eq!(
            state.handle_key(WizardKey::ConfirmExecute),
            WizardAction::Continue
        );
        assert_eq!(state.step, WizardStep::Review);
        assert!(!state.execute_triggered);

        // 4. Exact phrase + !dry_run, but preflight fails (zvol swap without opt-in).
        state.dry_run = false;
        state.swap_backend = SwapBackend::Zvol;
        state.allow_zvol_swap = false;
        assert_eq!(
            state.handle_key(WizardKey::ConfirmExecute),
            WizardAction::Continue
        );
        assert_eq!(state.step, WizardStep::Review);
        assert!(!state.preflight_ok);
        assert!(!state.execute_triggered);

        // 5. All three satisfied: Execute succeeds.
        state.swap_backend = SwapBackend::Partition;
        assert_eq!(
            state.handle_key(WizardKey::ConfirmExecute),
            WizardAction::StartExecute
        );
        assert_eq!(state.step, WizardStep::Execute);
        assert!(state.execute_triggered);
        assert!(state.can_execute());
    }

    #[test]
    fn confirm_phrase_typing_accepts_dash_and_backspace_and_never_quits_on_q() {
        let mut state = WizardState {
            step: WizardStep::Review,
            focus_index: 1,
            ..Default::default()
        };
        state.handle_key(WizardKey::Enter);
        assert!(state.editing_confirm);
        // Typing 'q' while editing confirm must not quit.
        assert_eq!(
            state.handle_key(WizardKey::Char('q')),
            WizardAction::Continue
        );
        assert_eq!(state.confirm_input.as_str(), "q");
        state.handle_key(WizardKey::Backspace);
        assert_eq!(state.confirm_input.as_str(), "");
        for ch in CONFIRM_PHRASE.chars() {
            state.handle_key(WizardKey::Char(ch));
        }
        assert!(state.confirm_phrase_matches());
        state.handle_key(WizardKey::Enter);
        assert!(!state.editing_confirm);
    }

    #[test]
    fn mutating_confirm_phrase_clears_stale_execute_flag() {
        let mut state = WizardState {
            step: WizardStep::Review,
            focus_index: 1,
            dry_run: false,
            editing_confirm: true,
            execute_triggered: true,
            ..Default::default()
        };
        state.confirm_input.set_str(CONFIRM_PHRASE);
        state.recompute_preflight();
        assert!(state.can_execute());

        assert_eq!(
            state.handle_key(WizardKey::Backspace),
            WizardAction::Continue
        );
        assert!(!state.confirm_phrase_matches());
        assert!(!state.execute_triggered);
    }

    #[test]
    fn layout_geometry_handles_extreme_sizes() {
        for (w, h) in [
            (0, 0),
            (1, 1),
            (10, 2),
            (24, 10),
            (49, 15),
            (50, 16),
            (80, 24),
            (120, 40),
            (u16::MAX, u16::MAX),
        ] {
            let g = compute_layout_geometry(w, h);
            assert!(
                g.header_height
                    .saturating_add(g.body_height)
                    .saturating_add(g.footer_height)
                    <= h
            );
            assert_eq!(g.width, w);
            assert_eq!(g.height, h);
        }
        assert!(compute_layout_geometry(24, 10).compact_mode);
        assert!(!compute_layout_geometry(80, 24).compact_mode);
        assert!(!compute_layout_geometry(120, 40).compact_mode);
    }

    #[test]
    fn preflight_enforces_topology_and_image_and_zvol_guards() {
        let mut state = WizardState {
            topology: Topology::Single,
            disk_count: 2,
            ..Default::default()
        };
        // Single requires exactly 1 disk.
        state.recompute_preflight();
        assert!(!state.preflight_ok);
        state.disk_count = 1;
        state.recompute_preflight();
        assert!(state.preflight_ok);

        // Raidz3 requires >= 5 disks.
        state.topology = Topology::Raidz3;
        state.disk_count = 4;
        state.recompute_preflight();
        assert!(!state.preflight_ok);
        state.disk_count = 5;
        state.recompute_preflight();
        assert!(state.preflight_ok);

        // Image files require explicit opt-in.
        state.using_image_files = true;
        state.recompute_preflight();
        assert!(!state.preflight_ok);
        state.allow_image_files = true;
        state.recompute_preflight();
        assert!(state.preflight_ok);
    }

    #[test]
    fn raw_key_path_rejects_traversal_and_control_chars() {
        let mut state = WizardState {
            key_mode: KeyMode::RawKeyFile,
            raw_key_path: "/etc/zfs/../escape".into(),
            ..Default::default()
        };
        state.recompute_preflight();
        assert!(!state.preflight_ok);

        state.raw_key_path = "relative/key".into();
        state.recompute_preflight();
        assert!(!state.preflight_ok);

        state.raw_key_path = "/etc/zfs/keys/rpool.key\n".into();
        state.recompute_preflight();
        assert!(!state.preflight_ok);

        state.raw_key_path = "/etc/zfs/keys/rpool.key".into();
        state.recompute_preflight();
        assert!(state.preflight_ok);
        assert_eq!(state.keylocation(), "file:///etc/zfs/keys/rpool.key");

        assert!(!is_safe_abs_path(b"/"));
        assert!(!is_safe_abs_path(b"/.."));
        assert!(!is_safe_abs_path(b"/etc/.."));
        assert!(!is_safe_abs_path(b"/etc/foo\r"));
        assert!(!is_safe_abs_path(b"/etc/foo\0"));
        assert!(is_safe_abs_path(b"/etc/foo..bar/key"));
        assert!(is_safe_abs_path(b"/a"));
    }
}
