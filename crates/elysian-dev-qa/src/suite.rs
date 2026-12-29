//! Declarative user/dev QA probe suite specifications.

/// Supported QA JSON schema version.
pub const SCHEMA_VERSION: u32 = 1;
/// Number of canonical QA probe suites.
pub const SUITE_COUNT: usize = 6;
/// Maximum basis-point QA score (`100.00%`).
pub const MAX_SCORE_BP: u32 = 10_000;

/// Declarative QA probe domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProbeSuite {
    /// Interactive shell and uutils ergonomics/parity.
    ShellUutilsUx,
    /// `git`, `cargo`, and `nix` edit-build-test loop.
    DevLoop,
    /// Warm SSH `ControlMaster`/`ControlPersist` mux latency and reliability.
    SshMuxLatency,
    /// `/proc`, `statfs`, `df`, and `nproc` fidelity.
    ProcStatfsFidelity,
    /// System service health, zero zombies, and stdout integrity.
    ServiceHealth,
    /// Clean reboot durability, ESP preservation, and rollback entry checks.
    BootRebootDurability,
}

/// Ordered canonical list of all [`ProbeSuite`] variants.
pub const ALL_SUITES: [ProbeSuite; SUITE_COUNT] = [
    ProbeSuite::ShellUutilsUx,
    ProbeSuite::DevLoop,
    ProbeSuite::SshMuxLatency,
    ProbeSuite::ProcStatfsFidelity,
    ProbeSuite::ServiceHealth,
    ProbeSuite::BootRebootDurability,
];

impl ProbeSuite {
    /// Returns the canonical wire name used in JSON reports and baselines.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ShellUutilsUx => "shell_uutils_ux",
            Self::DevLoop => "dev_loop",
            Self::SshMuxLatency => "ssh_mux_latency",
            Self::ProcStatfsFidelity => "proc_statfs_fidelity",
            Self::ServiceHealth => "service_health",
            Self::BootRebootDurability => "boot_reboot_durability",
        }
    }

    /// Parses a canonical wire name into a [`ProbeSuite`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "shell_uutils_ux" => Some(Self::ShellUutilsUx),
            "dev_loop" => Some(Self::DevLoop),
            "ssh_mux_latency" => Some(Self::SshMuxLatency),
            "proc_statfs_fidelity" => Some(Self::ProcStatfsFidelity),
            "service_health" => Some(Self::ServiceHealth),
            "boot_reboot_durability" => Some(Self::BootRebootDurability),
            _ => None,
        }
    }

    /// Returns a compact zero-based bit index for duplicate/coverage tracking.
    #[must_use]
    pub const fn bit_index(self) -> u32 {
        match self {
            Self::ShellUutilsUx => 0,
            Self::DevLoop => 1,
            Self::SshMuxLatency => 2,
            Self::ProcStatfsFidelity => 3,
            Self::ServiceHealth => 4,
            Self::BootRebootDurability => 5,
        }
    }
}

/// Target virtualization tier for a QA probe run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProbeTarget {
    /// L1 sub-host VM (pure Elysia kernel booted via PhiLia093).
    L1,
    /// L2 nested guest VM hosted inside L1.
    L2,
}

impl ProbeTarget {
    /// Returns the canonical wire name used in JSON reports and baselines.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "l1",
            Self::L2 => "l2",
        }
    }

    /// Parses a canonical wire name into a [`ProbeTarget`].
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "l1" => Some(Self::L1),
            "l2" => Some(Self::L2),
            _ => None,
        }
    }

    /// Returns a compact zero-based index for coverage tracking.
    #[must_use]
    pub const fn bit_index(self) -> u32 {
        match self {
            Self::L1 => 0,
            Self::L2 => 1,
        }
    }
}

/// Declarative specification for one QA probe suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeSpec {
    /// Suite identifier.
    pub suite: ProbeSuite,
    /// Virtualization tier (`l1` or `l2`).
    pub target: ProbeTarget,
    /// Fixed probe selector passed to the Mode 2 runner (`--suite <name>`).
    pub suite_arg: &'static str,
    /// Maximum allowed wall-clock runtime in seconds.
    pub timeout_secs: u64,
    /// Whether this suite must confirm reboot durability (`boot_id` transition + ESP preservation).
    pub requires_reboot_durability: bool,
    /// Whether this suite requires positive reported filesystem free space.
    pub requires_positive_free_space: bool,
}

/// Builds the canonical 6-suite declarative specification for `target`.
#[must_use]
pub const fn default_probe_specs(target: ProbeTarget) -> [ProbeSpec; SUITE_COUNT] {
    [
        ProbeSpec {
            suite: ProbeSuite::ShellUutilsUx,
            target,
            suite_arg: ProbeSuite::ShellUutilsUx.as_str(),
            timeout_secs: 30,
            requires_reboot_durability: false,
            requires_positive_free_space: false,
        },
        ProbeSpec {
            suite: ProbeSuite::DevLoop,
            target,
            suite_arg: ProbeSuite::DevLoop.as_str(),
            timeout_secs: 180,
            requires_reboot_durability: false,
            requires_positive_free_space: true,
        },
        ProbeSpec {
            suite: ProbeSuite::SshMuxLatency,
            target,
            suite_arg: ProbeSuite::SshMuxLatency.as_str(),
            timeout_secs: 45,
            requires_reboot_durability: false,
            requires_positive_free_space: false,
        },
        ProbeSpec {
            suite: ProbeSuite::ProcStatfsFidelity,
            target,
            suite_arg: ProbeSuite::ProcStatfsFidelity.as_str(),
            timeout_secs: 30,
            requires_reboot_durability: false,
            requires_positive_free_space: true,
        },
        ProbeSpec {
            suite: ProbeSuite::ServiceHealth,
            target,
            suite_arg: ProbeSuite::ServiceHealth.as_str(),
            timeout_secs: 30,
            requires_reboot_durability: false,
            requires_positive_free_space: false,
        },
        ProbeSpec {
            suite: ProbeSuite::BootRebootDurability,
            target,
            suite_arg: ProbeSuite::BootRebootDurability.as_str(),
            timeout_secs: 180,
            requires_reboot_durability: true,
            requires_positive_free_space: true,
        },
    ]
}
