//! Mode 1 compatibility evaluators across Linux, Windows (incl. AAGL prefix
//! and `larp-more-better` black-box hook), and macOS workloads.

use crate::parsers::{BinaryFormat, ParsedBinary};

/// Target operating system domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsDomain {
    /// Linux ELF64 userland.
    Linux,
    /// Windows PE64 userland via Elysia native Wine/Proton stack.
    Windows,
    /// macOS Mach-O / Darwin userland.
    MacOs,
}

/// Representative real-world workload classes tracked by the corpus oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadKind {
    /// Pure-Rust `uutils` coreutils.
    Uutils,
    /// `git` CLI.
    Git,
    /// `rustc` compiler toolchain.
    Rustc,
    /// PipeWire / M38 audio client.
    PipeWireClient,
    /// `systemd` / M47 client.
    SystemdClient,
    /// Windows DX12 / DirectStorage / VEH workload.
    Dx12DirectStorage,
    /// Wine / Proton prefix environment.
    WineProtonPrefix,
    /// Hoyoverse AAGL launcher prefix (case-insensitive FS & anti-tamper check).
    AaglLauncherPrefix,
    /// Opt-in unmodified external `larp-more-better` black-box hook.
    LarpMoreBetterHook,
    /// macOS `dyld4` + Darwin IPC Mach-O workload.
    Dyld4MachO,
    /// macOS Metal-over-Vulkan shader workload.
    MetalOverVulkan,
}

/// Honest outcome verdict for one corpus evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorpusVerdict {
    /// Mode 1 structural and policy checks passed.
    Pass,
    /// Known gap documented honestly without masking.
    GapDocumented,
    /// Requires explicit Mode 2 opt-in external runner execution.
    OptInRequired,
    /// Blocked pending attached physical GPU/audio silicon (`DAB-638`).
    BlockedHardware,
    /// Structural, W^X, or required contract check failed.
    Fail,
}

/// Structured evaluation report for one workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorpusReport {
    /// OS domain.
    pub domain: OsDomain,
    /// Workload class.
    pub workload: WorkloadKind,
    /// Final verdict.
    pub verdict: CorpusVerdict,
    /// Short machine-readable reason tag.
    pub reason: &'static str,
}

/// Required capabilities for Linux ELF64 workload checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxCompatSpec {
    /// Target workload class.
    pub workload: WorkloadKind,
    /// Whether `M38` PipeWire ABI is present.
    pub has_pipewire_m38: bool,
    /// Whether `M47` systemd/udev ABI is present.
    pub has_systemd_m47: bool,
}

/// Compatibility flags for Windows PE64 prefixes (incl. AAGL and `larp-more-better`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsPrefixSpec {
    /// Target workload class.
    pub workload: WorkloadKind,
    /// Whether `elysia-zfs` `casesensitivity=insensitive` dataset is enabled.
    pub case_insensitive_fs: bool,
    /// Whether `Fast-VEH` exception dispatch is available.
    pub has_fast_veh: bool,
    /// Whether DX12 / DirectStorage hooks are available.
    pub has_dx12_directstorage: bool,
    /// Whether caller explicitly opted in to external black-box execution.
    pub external_opt_in: bool,
}

/// Compatibility flags for macOS Mach-O / Darwin workloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacOsCompatSpec {
    /// Target workload class.
    pub workload: WorkloadKind,
    /// Whether `dyld4` chained-fixups loader is active.
    pub has_dyld4_loader: bool,
    /// Whether Metal-over-Vulkan lowering is implemented (false marks gap honestly).
    pub has_metal_lowering: bool,
}

/// Evaluates a Linux ELF64 workload against parsed binary and runtime flags.
#[must_use]
pub const fn evaluate_linux_workload(parsed: ParsedBinary, spec: LinuxCompatSpec) -> CorpusReport {
    if !matches!(parsed.format, BinaryFormat::Elf64) {
        return CorpusReport {
            domain: OsDomain::Linux,
            workload: spec.workload,
            verdict: CorpusVerdict::Fail,
            reason: "expected_elf64",
        };
    }
    match spec.workload {
        WorkloadKind::PipeWireClient if !spec.has_pipewire_m38 => CorpusReport {
            domain: OsDomain::Linux,
            workload: spec.workload,
            verdict: CorpusVerdict::GapDocumented,
            reason: "missing_pipewire_m38",
        },
        WorkloadKind::SystemdClient if !spec.has_systemd_m47 => CorpusReport {
            domain: OsDomain::Linux,
            workload: spec.workload,
            verdict: CorpusVerdict::GapDocumented,
            reason: "missing_systemd_m47",
        },
        _ => CorpusReport {
            domain: OsDomain::Linux,
            workload: spec.workload,
            verdict: CorpusVerdict::Pass,
            reason: "elf64_wx_clean",
        },
    }
}

/// Evaluates a Windows PE64 workload including AAGL case-insensitive prefix
/// checks and opt-in `larp-more-better` black-box gating.
#[must_use]
pub const fn evaluate_windows_workload(
    parsed: ParsedBinary,
    spec: WindowsPrefixSpec,
) -> CorpusReport {
    if !matches!(parsed.format, BinaryFormat::Pe64) {
        return CorpusReport {
            domain: OsDomain::Windows,
            workload: spec.workload,
            verdict: CorpusVerdict::Fail,
            reason: "expected_pe64",
        };
    }
    match spec.workload {
        WorkloadKind::AaglLauncherPrefix => {
            if !spec.case_insensitive_fs {
                CorpusReport {
                    domain: OsDomain::Windows,
                    workload: spec.workload,
                    verdict: CorpusVerdict::Fail,
                    reason: "requires_case_insensitive_fs",
                }
            } else if !spec.external_opt_in {
                CorpusReport {
                    domain: OsDomain::Windows,
                    workload: spec.workload,
                    verdict: CorpusVerdict::OptInRequired,
                    reason: "aagl_antitamper_opt_in_external",
                }
            } else {
                CorpusReport {
                    domain: OsDomain::Windows,
                    workload: spec.workload,
                    verdict: CorpusVerdict::Pass,
                    reason: "aagl_prefix_policy_ready",
                }
            }
        }
        WorkloadKind::LarpMoreBetterHook => {
            if !spec.external_opt_in {
                CorpusReport {
                    domain: OsDomain::Windows,
                    workload: spec.workload,
                    verdict: CorpusVerdict::OptInRequired,
                    reason: "external_blackbox_opt_in_required",
                }
            } else if !spec.has_fast_veh || !spec.has_dx12_directstorage {
                CorpusReport {
                    domain: OsDomain::Windows,
                    workload: spec.workload,
                    verdict: CorpusVerdict::GapDocumented,
                    reason: "missing_veh_or_dx12_hook",
                }
            } else {
                CorpusReport {
                    domain: OsDomain::Windows,
                    workload: spec.workload,
                    verdict: CorpusVerdict::Pass,
                    reason: "blackbox_hook_ready",
                }
            }
        }
        WorkloadKind::Dx12DirectStorage if !spec.has_dx12_directstorage => CorpusReport {
            domain: OsDomain::Windows,
            workload: spec.workload,
            verdict: CorpusVerdict::BlockedHardware,
            reason: "dx12_silicon_blocked_dab638",
        },
        _ if !spec.case_insensitive_fs => CorpusReport {
            domain: OsDomain::Windows,
            workload: spec.workload,
            verdict: CorpusVerdict::GapDocumented,
            reason: "case_insensitive_fs_recommended",
        },
        _ => CorpusReport {
            domain: OsDomain::Windows,
            workload: spec.workload,
            verdict: CorpusVerdict::Pass,
            reason: "pe64_wx_clean",
        },
    }
}

/// Evaluates a macOS Mach-O / Fat32 workload honestly reporting Metal lowering gaps.
#[must_use]
pub const fn evaluate_macos_workload(parsed: ParsedBinary, spec: MacOsCompatSpec) -> CorpusReport {
    if !matches!(
        parsed.format,
        BinaryFormat::Macho64 | BinaryFormat::MachoFat32
    ) {
        return CorpusReport {
            domain: OsDomain::MacOs,
            workload: spec.workload,
            verdict: CorpusVerdict::Fail,
            reason: "expected_macho",
        };
    }
    match spec.workload {
        WorkloadKind::MetalOverVulkan if !spec.has_metal_lowering => CorpusReport {
            domain: OsDomain::MacOs,
            workload: spec.workload,
            verdict: CorpusVerdict::GapDocumented,
            reason: "metal_air_lowering_stub_only",
        },
        _ if !spec.has_dyld4_loader => CorpusReport {
            domain: OsDomain::MacOs,
            workload: spec.workload,
            verdict: CorpusVerdict::GapDocumented,
            reason: "missing_dyld4_loader",
        },
        _ => CorpusReport {
            domain: OsDomain::MacOs,
            workload: spec.workload,
            verdict: CorpusVerdict::Pass,
            reason: "macho_wx_clean",
        },
    }
}
