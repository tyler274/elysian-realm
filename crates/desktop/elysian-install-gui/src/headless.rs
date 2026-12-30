//! Headless LiveUSB OS installer state machine (`DAB-521`, `DAB-1213`) and
//! Skydive voice-dictation command dispatch hooks.
//!
//! Enforces:
//! - Strictly linear stage progression:
//!   `DiskLayout -> ZfsPool -> SecureBootKeys -> NetworkMirror -> Install -> Verify`.
//! - Faulty/malicious hardware rejection (`DAB-1213`): rejects `0xFFFF_FFFF` and
//!   `0xFFFF_FFFF_FFFF_FFFF` capacity poison reads, invalid sector sizes,
//!   protected existing ZPools (`agents`, `rpool`), unaligned extents, overflowed
//!   end offsets, and overlapping partitions.
//! - HTTPS-only package/image mirror URLs without embedded credentials.
//! - Skydive voice-dictation hooks are strictly assistive/read-only (plus
//!   `AbortToSafeHold`) and can NEVER bypass explicit confirmation, stale epochs,
//!   or a tripped kill switch.

/// 32-bit all-ones hardware poison value rejected for disk capacity/sector reads.
pub const CAPACITY_POISON_32: u64 = 0xFFFF_FFFF;

/// 64-bit all-ones hardware poison value rejected for disk capacity reads.
pub const CAPACITY_POISON_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Minimum supported target disk capacity (16 GiB).
pub const MIN_INSTALL_DISK_BYTES: u64 = 17_179_869_184;

/// Required partition alignment boundary (4 KiB, `ashift=12`).
pub const SECTOR_ALIGN_BYTES: u64 = 4096;

/// Maximum number of partitions permitted in a validated layout.
pub const MAX_PARTITIONS: usize = 8;

/// Maximum permitted mirror URL length in bytes.
pub const MAX_MIRROR_URL_LEN: usize = 256;

/// Maximum permitted voice-dictation utterance length in bytes.
pub const MAX_VOICE_CMD_LEN: usize = 128;

/// Ordered stages of the headless LiveUSB OS installer state machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LiveUsbStage {
    /// Stage 1: Probe target disk and validate non-overlapping aligned partitions.
    #[default]
    DiskLayout,
    /// Stage 2: Configure encrypted OpenZFS pool (`ashift` 12..=16, non-protected).
    ZfsPool,
    /// Stage 3: Verify Secure Boot (`PK`/`KEK`/`db`) enrollment and signed UKI requirement.
    SecureBootKeys,
    /// Stage 4: Validate HTTPS-only network mirror without embedded credentials.
    NetworkMirror,
    /// Stage 5: Execute installation once all prerequisites and explicit ack pass.
    Install,
    /// Stage 6: Verify installed artifact digests and Secure Boot chain.
    Verify,
}

impl LiveUsbStage {
    /// All 6 stages in strict execution order.
    pub const ALL: [Self; 6] = [
        Self::DiskLayout,
        Self::ZfsPool,
        Self::SecureBootKeys,
        Self::NetworkMirror,
        Self::Install,
        Self::Verify,
    ];

    /// 1-based stage index (`1..=6`).
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::DiskLayout => 1,
            Self::ZfsPool => 2,
            Self::SecureBootKeys => 3,
            Self::NetworkMirror => 4,
            Self::Install => 5,
            Self::Verify => 6,
        }
    }

    /// Stable stage identifier label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DiskLayout => "disk-layout",
            Self::ZfsPool => "zfs-pool",
            Self::SecureBootKeys => "secure-boot-keys",
            Self::NetworkMirror => "network-mirror",
            Self::Install => "install",
            Self::Verify => "verify",
        }
    }

    /// Next linear stage, or `None` at [`Self::Verify`].
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::DiskLayout => Some(Self::ZfsPool),
            Self::ZfsPool => Some(Self::SecureBootKeys),
            Self::SecureBootKeys => Some(Self::NetworkMirror),
            Self::NetworkMirror => Some(Self::Install),
            Self::Install => Some(Self::Verify),
            Self::Verify => None,
        }
    }

    /// Returns `true` iff transitioning from `self` to `to` advances strictly one step forward.
    #[must_use]
    pub const fn can_transition_to(self, to: Self) -> bool {
        to.number() == self.number() + 1
    }
}

/// Partition role in a validated LiveUSB installation layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionKind {
    /// EFI System Partition (FAT32).
    Esp,
    /// Optional separate `/boot` partition.
    Boot,
    /// Encrypted OpenZFS root pool partition.
    ZfsRoot,
    /// Optional encrypted swap partition.
    Swap,
}

/// One byte-range partition entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionSpec {
    /// Inclusive start offset in bytes (must be 4 KiB aligned).
    pub start_byte: u64,
    /// Partition length in bytes (must be non-zero and 4 KiB aligned).
    pub len_byte: u64,
    /// Partition role.
    pub kind: PartitionKind,
}

impl PartitionSpec {
    /// Checked exclusive end byte offset, or `None` on overflow.
    #[must_use]
    pub const fn end_byte(&self) -> Option<u64> {
        self.start_byte.checked_add(self.len_byte)
    }
}

/// Hardware probe snapshot for a candidate target disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceProbe {
    /// Reported total disk capacity in bytes.
    pub capacity_bytes: u64,
    /// Reported logical sector size in bytes.
    pub sector_size: u32,
    /// `true` if an existing OpenZFS label was detected.
    pub has_existing_zpool: bool,
    /// `true` if the device or policy forbids writes.
    pub read_only: bool,
}

/// OpenZFS pool configuration validated at [`LiveUsbStage::ZfsPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsPoolPlan<'a> {
    /// Target pool name (must not match protected `agents` or `rpool`).
    pub pool_name: &'a str,
    /// ZFS `ashift` value (`12..=16`).
    pub ashift: u8,
    /// Native encryption enabled (`true` required).
    pub encrypted: bool,
}

/// Secure Boot enrollment requirements validated at [`LiveUsbStage::SecureBootKeys`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecureBootConfig {
    /// Platform Key (`PK`) enrolled.
    pub pk_enrolled: bool,
    /// Key Exchange Key (`KEK`) enrolled.
    pub kek_enrolled: bool,
    /// Authorized Signature Database (`db`) enrolled.
    pub db_enrolled: bool,
    /// Require signed Unified Kernel Images (`UKI`) for boot.
    pub require_signed_uki: bool,
}

/// Fail-closed error returned by [`HeadlessInstaller`] and validation helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadlessError {
    /// Operation attempted out of linear stage order.
    InvalidStageTransition,
    /// Device reported `0xFFFF_FFFF` or `0xFFFF_FFFF_FFFF_FFFF` poison capacity (`DAB-1213`).
    PoisonedCapacity,
    /// Device capacity was zero or smaller than `MIN_INSTALL_DISK_BYTES`.
    CapacityTooSmall,
    /// Device sector size was poisoned, zero, non-power-of-two, or out of range.
    InvalidSectorSize,
    /// Target device holds an existing ZPool or is read-only protected.
    ProtectedTarget,
    /// Partition list was empty or exceeded `MAX_PARTITIONS`.
    InvalidPartitionCount,
    /// Partition offset/length was zero, unaligned, overflowed, or exceeded capacity.
    InvalidPartitionBounds,
    /// Two partitions overlapped in byte range.
    OverlappingPartitions,
    /// Layout lacked either an `Esp` or `ZfsRoot` partition.
    MissingRequiredPartition,
    /// ZFS pool plan targeted a protected pool, invalid `ashift`, or disabled encryption.
    InvalidZfsPoolPlan,
    /// Secure Boot keys or signed-UKI requirement incomplete.
    IncompleteSecureBoot,
    /// Network mirror URL was empty, oversized, non-HTTPS, contained control chars, or had userinfo.
    InvalidMirrorUrl,
    /// Install stage executed without prior prerequisites or explicit acknowledgement.
    MissingInstallAck,
    /// Post-install digest or Secure Boot chain verification failed.
    VerificationFailed,
    /// Operator issued a safe-hold abort via Skydive voice dictation.
    AbortedByOperator,
}

/// Validates a hardware [`DeviceProbe`] against poison reads and protection rules.
pub const fn validate_device_probe(probe: &DeviceProbe) -> Result<(), HeadlessError> {
    if probe.capacity_bytes == CAPACITY_POISON_32 || probe.capacity_bytes == CAPACITY_POISON_64 {
        return Err(HeadlessError::PoisonedCapacity);
    }
    if probe.capacity_bytes < MIN_INSTALL_DISK_BYTES {
        return Err(HeadlessError::CapacityTooSmall);
    }
    if probe.sector_size == 0
        || probe.sector_size == u32::MAX
        || !probe.sector_size.is_power_of_two()
        || probe.sector_size < 512
        || probe.sector_size > 65536
    {
        return Err(HeadlessError::InvalidSectorSize);
    }
    if probe.has_existing_zpool || probe.read_only {
        return Err(HeadlessError::ProtectedTarget);
    }
    Ok(())
}

/// Returns `true` iff two half-open byte ranges `[a_start, a_end)` and `[b_start, b_end)` overlap.
#[must_use]
pub const fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let (Some(a_end), Some(b_end)) = (a_start.checked_add(a_len), b_start.checked_add(b_len))
    else {
        // Treat overflowed bounds as overlapping (fail closed).
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Validates partition bounds, alignment, non-overlap, and mandatory roles.
pub const fn validate_partition_layout(
    probe: &DeviceProbe,
    partitions: &[PartitionSpec],
) -> Result<(), HeadlessError> {
    if let Err(e) = validate_device_probe(probe) {
        return Err(e);
    }
    if partitions.is_empty() || partitions.len() > MAX_PARTITIONS {
        return Err(HeadlessError::InvalidPartitionCount);
    }

    // Pass 1: validate bounds, alignment, overflow, and required partition roles for all entries
    // before checking pairwise overlap (so invalid/overflowed entries always report InvalidPartitionBounds).
    let mut has_esp = false;
    let mut has_zfs_root = false;
    let mut i = 0usize;
    while i < partitions.len() {
        let p = partitions[i];
        if p.len_byte == 0
            || !p.start_byte.is_multiple_of(SECTOR_ALIGN_BYTES)
            || !p.len_byte.is_multiple_of(SECTOR_ALIGN_BYTES)
        {
            return Err(HeadlessError::InvalidPartitionBounds);
        }
        let Some(end) = p.end_byte() else {
            return Err(HeadlessError::InvalidPartitionBounds);
        };
        if end > probe.capacity_bytes {
            return Err(HeadlessError::InvalidPartitionBounds);
        }
        match p.kind {
            PartitionKind::Esp => has_esp = true,
            PartitionKind::ZfsRoot => has_zfs_root = true,
            PartitionKind::Boot | PartitionKind::Swap => {}
        }
        i += 1;
    }

    // Pass 2: check pairwise non-overlap across all validated extents.
    let mut i = 0usize;
    while i < partitions.len() {
        let p = partitions[i];
        let mut j = i + 1;
        while j < partitions.len() {
            let q = partitions[j];
            if ranges_overlap(p.start_byte, p.len_byte, q.start_byte, q.len_byte) {
                return Err(HeadlessError::OverlappingPartitions);
            }
            j += 1;
        }
        i += 1;
    }

    if !has_esp || !has_zfs_root {
        return Err(HeadlessError::MissingRequiredPartition);
    }
    Ok(())
}

/// Validates an OpenZFS pool plan (non-protected pool name, `ashift` `12..=16`, encrypted).
pub fn validate_zfs_pool_plan(plan: &ZfsPoolPlan<'_>) -> Result<(), HeadlessError> {
    if plan.pool_name.is_empty()
        || plan.pool_name == "agents"
        || plan.pool_name == "rpool"
        || plan.ashift < 12
        || plan.ashift > 16
        || !plan.encrypted
    {
        return Err(HeadlessError::InvalidZfsPoolPlan);
    }
    if !plan
        .pool_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(HeadlessError::InvalidZfsPoolPlan);
    }
    Ok(())
}

/// Validates Secure Boot enrollment and signed-UKI enforcement.
pub const fn validate_secure_boot_config(cfg: &SecureBootConfig) -> Result<(), HeadlessError> {
    if cfg.pk_enrolled && cfg.kek_enrolled && cfg.db_enrolled && cfg.require_signed_uki {
        Ok(())
    } else {
        Err(HeadlessError::IncompleteSecureBoot)
    }
}

/// Validates an HTTPS-only mirror URL with no control characters, whitespace, or embedded userinfo.
pub fn validate_mirror_url(url: &str) -> Result<(), HeadlessError> {
    if url.is_empty() || url.len() > MAX_MIRROR_URL_LEN {
        return Err(HeadlessError::InvalidMirrorUrl);
    }
    if !url.starts_with("https://") {
        return Err(HeadlessError::InvalidMirrorUrl);
    }
    for &b in url.as_bytes() {
        if b < 0x21 || b == 0x7f {
            return Err(HeadlessError::InvalidMirrorUrl);
        }
    }
    let rest = &url["https://".len()..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(HeadlessError::InvalidMirrorUrl);
    }
    Ok(())
}

/// Strictly non-destructive assistive commands dispatched from Skydive voice dictation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceCommand {
    /// Read current installer stage and completion flags.
    Status,
    /// Describe the active stage and required safety checks.
    DescribeStage,
    /// Toggle offline TTS narration cue.
    ToggleNarration,
    /// Provide a non-mutating hint for the next step (never advances state).
    NextStepHint,
    /// Place the installer in a safe-hold state without performing writes.
    AbortToSafeHold,
}

/// Reason a Skydive voice-dictation utterance was rejected fail-closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceRejectReason {
    /// Voice-dictation hook is disabled.
    HookDisabled,
    /// Utterance epoch did not match the current active session epoch.
    StaleEpoch,
    /// Global kill switch is tripped.
    KillSwitchTripped,
    /// Spoken command attempted a destructive/privileged confirmation bypass.
    DestructiveVoiceCommandBlocked,
    /// Utterance was empty, oversized, contained control chars, or was unrecognized.
    MalformedUtterance,
}

/// Result of attempting to dispatch a Skydive voice-dictation command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceDispatchOutcome {
    /// Safe assistive command accepted.
    Executed(VoiceCommand),
    /// Utterance rejected fail-closed.
    Rejected(VoiceRejectReason),
}

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let max_start = haystack.len() - needle.len();
    let mut start = 0usize;
    while start <= max_start {
        let mut matched = true;
        let mut j = 0usize;
        while j < needle.len() {
            if haystack[start + j] != needle[j] {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        start += 1;
    }
    false
}

/// Parses and gates a Skydive voice-dictation utterance (zero allocation).
///
/// Destructive, mutating, or privilege-escalation utterances are always rejected
/// so voice dictation can never bypass explicit disk or HITL confirmations.
pub const fn parse_voice_dictation(utterance: &str) -> Result<VoiceCommand, VoiceRejectReason> {
    let raw = utterance.as_bytes();
    if raw.is_empty() || raw.len() > MAX_VOICE_CMD_LEN {
        return Err(VoiceRejectReason::MalformedUtterance);
    }

    let mut start = 0usize;
    let mut end = raw.len();
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b < 0x20 || b == 0x7f {
            return Err(VoiceRejectReason::MalformedUtterance);
        }
        i += 1;
    }
    while start < end && raw[start] == b' ' {
        start += 1;
    }
    while end > start && raw[end - 1] == b' ' {
        end -= 1;
    }
    if start == end {
        return Err(VoiceRejectReason::MalformedUtterance);
    }

    let mut buf = [0u8; MAX_VOICE_CMD_LEN];
    let norm_len = end - start;
    let mut k = 0usize;
    while k < norm_len {
        let b = raw[start + k];
        buf[k] = b.to_ascii_lowercase();
        k += 1;
    }
    let norm = buf.split_at(norm_len).0;

    // Fail closed on any destructive or confirmation-bypass phrase.
    let forbidden: [&[u8]; 9] = [
        b"format",
        b"destroy",
        b"wipe",
        b"confirm",
        b"bypass",
        b"override",
        b"sudo",
        b"root",
        b"install now",
    ];
    let mut fi = 0usize;
    while fi < forbidden.len() {
        if bytes_contains(norm, forbidden[fi]) {
            return Err(VoiceRejectReason::DestructiveVoiceCommandBlocked);
        }
        fi += 1;
    }

    if bytes_eq(norm, b"status") || bytes_eq(norm, b"where am i") {
        Ok(VoiceCommand::Status)
    } else if bytes_eq(norm, b"describe") || bytes_eq(norm, b"repeat") || bytes_eq(norm, b"help") {
        Ok(VoiceCommand::DescribeStage)
    } else if bytes_eq(norm, b"narrate") || bytes_eq(norm, b"mute") || bytes_eq(norm, b"unmute") {
        Ok(VoiceCommand::ToggleNarration)
    } else if bytes_eq(norm, b"next") || bytes_eq(norm, b"next step") {
        Ok(VoiceCommand::NextStepHint)
    } else if bytes_eq(norm, b"abort") || bytes_eq(norm, b"cancel") || bytes_eq(norm, b"stop") {
        Ok(VoiceCommand::AbortToSafeHold)
    } else {
        Err(VoiceRejectReason::MalformedUtterance)
    }
}

/// Complete headless LiveUSB OS installer state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadlessInstaller {
    /// Current strict linear stage.
    pub stage: LiveUsbStage,
    /// Stage 1 validated.
    pub disk_validated: bool,
    /// Stage 2 validated.
    pub zfs_configured: bool,
    /// Stage 3 validated.
    pub secure_boot_configured: bool,
    /// Stage 4 validated.
    pub mirror_configured: bool,
    /// Stage 5 executed.
    pub install_executed: bool,
    /// Stage 6 verified.
    pub verified: bool,
    /// Skydive voice-dictation hook enabled flag.
    pub voice_hook_enabled: bool,
    /// Narration toggle controlled by safe voice commands.
    pub narration_active: bool,
    /// Count of accepted safe voice commands.
    pub voice_dispatched_count: u32,
    /// Count of rejected voice commands.
    pub voice_rejected_count: u32,
    /// Last fail-closed error, if any.
    pub last_error: Option<HeadlessError>,
}

impl Default for HeadlessInstaller {
    fn default() -> Self {
        Self::new()
    }
}

impl HeadlessInstaller {
    /// Creates a fresh headless installer starting at [`LiveUsbStage::DiskLayout`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            stage: LiveUsbStage::DiskLayout,
            disk_validated: false,
            zfs_configured: false,
            secure_boot_configured: false,
            mirror_configured: false,
            install_executed: false,
            verified: false,
            voice_hook_enabled: false,
            narration_active: false,
            voice_dispatched_count: 0,
            voice_rejected_count: 0,
            last_error: None,
        }
    }

    /// Stage 1: Validate target hardware probe and partition geometry, advancing to `ZfsPool`.
    pub const fn apply_disk_layout(
        &mut self,
        probe: &DeviceProbe,
        partitions: &[PartitionSpec],
    ) -> Result<LiveUsbStage, HeadlessError> {
        if !matches!(self.stage, LiveUsbStage::DiskLayout) {
            self.last_error = Some(HeadlessError::InvalidStageTransition);
            return Err(HeadlessError::InvalidStageTransition);
        }
        if let Err(e) = validate_partition_layout(probe, partitions) {
            self.last_error = Some(e);
            return Err(e);
        }
        self.disk_validated = true;
        self.stage = LiveUsbStage::ZfsPool;
        self.last_error = None;
        Ok(self.stage)
    }

    /// Stage 2: Validate encrypted non-protected OpenZFS pool plan, advancing to `SecureBootKeys`.
    pub fn apply_zfs_pool(
        &mut self,
        plan: &ZfsPoolPlan<'_>,
    ) -> Result<LiveUsbStage, HeadlessError> {
        if !matches!(self.stage, LiveUsbStage::ZfsPool) || !self.disk_validated {
            self.last_error = Some(HeadlessError::InvalidStageTransition);
            return Err(HeadlessError::InvalidStageTransition);
        }
        if let Err(e) = validate_zfs_pool_plan(plan) {
            self.last_error = Some(e);
            return Err(e);
        }
        self.zfs_configured = true;
        self.stage = LiveUsbStage::SecureBootKeys;
        self.last_error = None;
        Ok(self.stage)
    }

    /// Stage 3: Validate Secure Boot enrollment and signed-UKI policy, advancing to `NetworkMirror`.
    pub const fn apply_secure_boot(
        &mut self,
        cfg: &SecureBootConfig,
    ) -> Result<LiveUsbStage, HeadlessError> {
        if !matches!(self.stage, LiveUsbStage::SecureBootKeys) || !self.zfs_configured {
            self.last_error = Some(HeadlessError::InvalidStageTransition);
            return Err(HeadlessError::InvalidStageTransition);
        }
        if let Err(e) = validate_secure_boot_config(cfg) {
            self.last_error = Some(e);
            return Err(e);
        }
        self.secure_boot_configured = true;
        self.stage = LiveUsbStage::NetworkMirror;
        self.last_error = None;
        Ok(self.stage)
    }

    /// Stage 4: Validate HTTPS-only mirror URL, advancing to `Install`.
    pub fn apply_network_mirror(&mut self, url: &str) -> Result<LiveUsbStage, HeadlessError> {
        if !matches!(self.stage, LiveUsbStage::NetworkMirror) || !self.secure_boot_configured {
            self.last_error = Some(HeadlessError::InvalidStageTransition);
            return Err(HeadlessError::InvalidStageTransition);
        }
        if let Err(e) = validate_mirror_url(url) {
            self.last_error = Some(e);
            return Err(e);
        }
        self.mirror_configured = true;
        self.stage = LiveUsbStage::Install;
        self.last_error = None;
        Ok(self.stage)
    }

    /// Stage 5: Execute install step once all 4 prior gates and explicit acknowledgement pass.
    pub const fn run_install(&mut self, explicit_ack: bool) -> Result<LiveUsbStage, HeadlessError> {
        if !matches!(self.stage, LiveUsbStage::Install) {
            self.last_error = Some(HeadlessError::InvalidStageTransition);
            return Err(HeadlessError::InvalidStageTransition);
        }
        if !explicit_ack
            || !self.disk_validated
            || !self.zfs_configured
            || !self.secure_boot_configured
            || !self.mirror_configured
        {
            self.last_error = Some(HeadlessError::MissingInstallAck);
            return Err(HeadlessError::MissingInstallAck);
        }
        self.install_executed = true;
        self.stage = LiveUsbStage::Verify;
        self.last_error = None;
        Ok(self.stage)
    }

    /// Stage 6: Verify installed artifact digests and Secure Boot chain.
    pub const fn run_verify(
        &mut self,
        artifact_hash_ok: bool,
        secure_boot_chain_ok: bool,
    ) -> Result<LiveUsbStage, HeadlessError> {
        if !matches!(self.stage, LiveUsbStage::Verify) || !self.install_executed {
            self.last_error = Some(HeadlessError::InvalidStageTransition);
            return Err(HeadlessError::InvalidStageTransition);
        }
        if !artifact_hash_ok || !secure_boot_chain_ok {
            self.last_error = Some(HeadlessError::VerificationFailed);
            return Err(HeadlessError::VerificationFailed);
        }
        self.verified = true;
        self.last_error = None;
        Ok(self.stage)
    }

    /// Dispatches a Skydive voice-dictation command with epoch and kill-switch gating.
    ///
    /// Never advances `self.stage` and never bypasses explicit confirmations.
    pub fn dispatch_voice_command(
        &mut self,
        utterance: &str,
        cmd_epoch: u64,
        expected_epoch: u64,
        kill_switch_tripped: bool,
    ) -> VoiceDispatchOutcome {
        if !self.voice_hook_enabled {
            self.voice_rejected_count = self.voice_rejected_count.saturating_add(1);
            return VoiceDispatchOutcome::Rejected(VoiceRejectReason::HookDisabled);
        }
        if kill_switch_tripped {
            self.voice_rejected_count = self.voice_rejected_count.saturating_add(1);
            return VoiceDispatchOutcome::Rejected(VoiceRejectReason::KillSwitchTripped);
        }
        if cmd_epoch != expected_epoch {
            self.voice_rejected_count = self.voice_rejected_count.saturating_add(1);
            return VoiceDispatchOutcome::Rejected(VoiceRejectReason::StaleEpoch);
        }
        match parse_voice_dictation(utterance) {
            Ok(cmd) => {
                self.voice_dispatched_count = self.voice_dispatched_count.saturating_add(1);
                match cmd {
                    VoiceCommand::ToggleNarration => {
                        self.narration_active = !self.narration_active;
                    }
                    VoiceCommand::AbortToSafeHold => {
                        self.last_error = Some(HeadlessError::AbortedByOperator);
                    }
                    VoiceCommand::Status
                    | VoiceCommand::DescribeStage
                    | VoiceCommand::NextStepHint => {}
                }
                VoiceDispatchOutcome::Executed(cmd)
            }
            Err(reason) => {
                self.voice_rejected_count = self.voice_rejected_count.saturating_add(1);
                VoiceDispatchOutcome::Rejected(reason)
            }
        }
    }
}
