//! Unified pure-safe runner wrapping core `elysian-realm` oracle, harness,
//! and milestone-audit library crates (`DAB-3494`, Milestone `M63.2`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elysian_assurance_gate::{CyreneWorkstationProfile, evaluate_cyrene_stage2};
use elysian_cutover_gate::{BaselineCounts, check_baseline_non_regression};
use elysian_dev_qa::{
    AtomicQaLatch, ProbeSuite, ProbeTarget, QaSample, SCHEMA_VERSION, SUITE_COUNT,
    compare_against_baseline, default_probe_specs, parse_baseline_json,
};
use elysian_milestone_audits::{
    m38::{M38_ABI_FAULT_BIT, check_abi_fault_gate},
    m49, m50, m51,
};
use elysian_nested_virt_oracle::{
    GuestOsKind, GuestProfile, HypervisorBackend, MMIO_POISON_32, NestedCaps, PhysRange,
    check_l1_l2_dma_isolation, check_nested_mmio_read_u32, validate_guest_profile,
};
use elysian_nfs_rdma_harness::{SQUASH_NOBODY_ID, SquashMode, squash_credentials};
use elysian_simpipe_oracle::{
    parse_trace_json, user_initial_state, validate_binary_path_policy, validate_workload_mount,
    verify_rv64_trace,
};

pub mod swap_gate;

/// Category of a registered check entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckKind {
    /// Standalone oracle or transport/policy harness.
    Oracle,
    /// Milestone security/conformance audit crate.
    Audit,
}

impl CheckKind {
    /// Returns the canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oracle => "oracle",
            Self::Audit => "audit",
        }
    }
}

/// Static descriptor for one registered oracle or milestone audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckDescriptor {
    /// CLI name passed to `run <name>` or `audit <name>`.
    pub name: &'static str,
    /// Category (`oracle` or `audit`).
    pub kind: CheckKind,
    /// Owning workspace crate name.
    pub crate_name: &'static str,
    /// Concise summary of what the self-check verifies.
    pub summary: &'static str,
}

/// Deterministic result emitted for a single check run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckResult {
    /// CLI name.
    pub name: &'static str,
    /// Category (`oracle` or `audit`).
    pub kind: CheckKind,
    /// Owning workspace crate name.
    pub crate_name: &'static str,
    /// `true` iff every self-check assertion passed.
    pub passed: bool,
    /// Number of assertions evaluated.
    pub checks: usize,
    /// Concise human-readable status detail.
    pub detail: String,
}

/// Ordered registry of all built-in oracle and milestone-audit checks.
pub const REGISTRY: &[CheckDescriptor] = &[
    CheckDescriptor {
        name: "dev-qa",
        kind: CheckKind::Oracle,
        crate_name: "elysian-dev-qa",
        summary: "6-suite spec, strict flat-JSON baseline, scorer, and absorbing latch",
    },
    CheckDescriptor {
        name: "nfs-rdma",
        kind: CheckKind::Oracle,
        crate_name: "elysian-nfs-rdma-harness",
        summary: "NFSv4.2 root-squash and all-squash credential confinement",
    },
    CheckDescriptor {
        name: "nested-virt",
        kind: CheckKind::Oracle,
        crate_name: "elysian-nested-virt-oracle",
        summary: "Nested guest profile, L1/L2 DMA isolation, and MMIO poison checks",
    },
    CheckDescriptor {
        name: "cutover-gate",
        kind: CheckKind::Oracle,
        crate_name: "elysian-cutover-gate",
        summary: "Pre-cutover baseline non-regression gate assertions",
    },
    CheckDescriptor {
        name: "assurance-gate",
        kind: CheckKind::Oracle,
        crate_name: "elysian-assurance-gate",
        summary: "Cyrene Stage-2 readiness evaluator checks",
    },
    CheckDescriptor {
        name: "simpipe-oracle",
        kind: CheckKind::Oracle,
        crate_name: "elysian-simpipe-oracle",
        summary: "External binary path allowlist and read-only workload mount checks",
    },
    CheckDescriptor {
        name: "swap-deadlock-gate",
        kind: CheckKind::Oracle,
        crate_name: "elysian-oracle",
        summary: "DAB-3517 zero-reentry swap-on-ZFS deadlock and checksum gate",
    },
    CheckDescriptor {
        name: "m38",
        kind: CheckKind::Audit,
        crate_name: "elysian-milestone-audits",
        summary: "M38 ABI fault-gate latch checks",
    },
    CheckDescriptor {
        name: "m49",
        kind: CheckKind::Audit,
        crate_name: "elysian-milestone-audits",
        summary: "M49 deterministic security and clean-room license audit",
    },
    CheckDescriptor {
        name: "m50",
        kind: CheckKind::Audit,
        crate_name: "elysian-milestone-audits",
        summary: "M50 cross-ISA/UEFI deterministic audit",
    },
    CheckDescriptor {
        name: "m51",
        kind: CheckKind::Audit,
        crate_name: "elysian-milestone-audits",
        summary: "M51 RISC-V64 and simpipe confinement deterministic audit",
    },
];

fn make_result(
    desc: &CheckDescriptor,
    passed: bool,
    checks: usize,
    detail: impl Into<String>,
) -> CheckResult {
    CheckResult {
        name: desc.name,
        kind: desc.kind,
        crate_name: desc.crate_name,
        passed,
        checks,
        detail: detail.into(),
    }
}

fn find_desc(name: &str, expected: Option<CheckKind>) -> Result<&'static CheckDescriptor, String> {
    let desc = REGISTRY
        .iter()
        .find(|d| d.name == name)
        .ok_or_else(|| format!("unknown check name: {name}"))?;
    if let Some(kind) = expected
        && desc.kind != kind
    {
        return Err(format!(
            "{name} is a {} (use '{} {}')",
            desc.kind.as_str(),
            if desc.kind == CheckKind::Oracle {
                "run"
            } else {
                "audit"
            },
            desc.name
        ));
    }
    Ok(desc)
}

fn run_dev_qa(desc: &CheckDescriptor) -> CheckResult {
    let specs = default_probe_specs(ProbeTarget::L1);
    let specs_ok = specs.len() == SUITE_COUNT;
    let baseline_json = br#"{"schema_version":1,"entries":[{"suite":"ssh_mux_latency","target":"l1","min_passed_checks":20,"max_failed_checks":0,"max_p95_latency_us":100000,"max_idle_cpu_permille":250,"max_idle_syscalls_per_sec":500,"max_zombies":0,"max_dropped_stdout":0,"min_free_mib":4096,"require_reboot_durability":false}]}"#;
    let parsed = parse_baseline_json(baseline_json);
    let score_ok = match parsed {
        Ok(b) => match b.find(ProbeSuite::SshMuxLatency, ProbeTarget::L1) {
            Some(entry) => {
                let sample = QaSample {
                    schema_version: SCHEMA_VERSION,
                    suite: ProbeSuite::SshMuxLatency,
                    target: ProbeTarget::L1,
                    passed_checks: 20,
                    failed_checks: 0,
                    p95_latency_us: 40_000,
                    idle_cpu_permille: 120,
                    idle_syscalls_per_sec: 180,
                    zombies: 0,
                    dropped_stdout: 0,
                    free_mib: 16_384,
                    reboot_durability_ok: true,
                };
                matches!(compare_against_baseline(&sample, &entry), Ok(s) if s.passed)
            }
            None => false,
        },
        Err(_) => false,
    };
    let latch = AtomicQaLatch::new();
    let latch_ok = latch.try_advance().is_some_and(|s| s.epoch == 1)
        && latch.latch_fault().faulted
        && latch.try_advance().is_none();
    let passed = specs_ok && score_ok && latch_ok;
    make_result(
        desc,
        passed,
        3,
        format!("specs={specs_ok} score={score_ok} latch={latch_ok}"),
    )
}

fn run_nfs_rdma(desc: &CheckDescriptor) -> CheckResult {
    let root_sq =
        squash_credentials(0, 0, SquashMode::RootSquash) == (SQUASH_NOBODY_ID, SQUASH_NOBODY_ID);
    let all_sq = squash_credentials(1000, 1000, SquashMode::AllSquash)
        == (SQUASH_NOBODY_ID, SQUASH_NOBODY_ID);
    let user_kept = squash_credentials(1000, 1000, SquashMode::RootSquash) == (1000, 1000);
    let passed = root_sq && all_sq && user_kept;
    make_result(
        desc,
        passed,
        3,
        format!("root_squash={root_sq} all_squash={all_sq} user_kept={user_kept}"),
    )
}

fn run_nested_virt(desc: &CheckDescriptor) -> CheckResult {
    let caps = NestedCaps {
        backend: HypervisorBackend::AmdSvm,
        nested_paging: true,
        iommu_passthrough: true,
        virtual_irq_accel: true,
        tso_mode: false,
        cet_shadow_stack_virt: false,
        confidential_vm: false,
        max_depth: 2,
    };
    let profile = GuestProfile {
        os: GuestOsKind::Elysia,
        backend: HypervisorBackend::AmdSvm,
        vcpus: 4,
        ram_mib: 4096,
        require_nested_paging: true,
        require_confidential_vm: false,
        require_cet_shadow_stack: false,
        secure_boot_enforcing: true,
        tpm2_attached: true,
        target_depth: 2,
    };
    let profile_ok = validate_guest_profile(profile, caps, 16, 32_768).is_ok();
    let l0 = PhysRange {
        start: 0x1000_0000,
        end: 0x2000_0000,
    };
    let l1 = PhysRange {
        start: 0x4000_0000,
        end: 0x6000_0000,
    };
    let l2 = PhysRange {
        start: 0x7000_0000,
        end: 0x7400_0000,
    };
    let dma_ok = check_l1_l2_dma_isolation(l0, l1, l2, l2).is_ok()
        && check_l1_l2_dma_isolation(l0, l1, l2, l0).is_err();
    let mmio_ok = check_nested_mmio_read_u32(0x1234).is_ok()
        && check_nested_mmio_read_u32(MMIO_POISON_32).is_err();
    let passed = profile_ok && dma_ok && mmio_ok;
    make_result(
        desc,
        passed,
        3,
        format!("profile={profile_ok} dma={dma_ok} mmio_poison={mmio_ok}"),
    )
}

fn run_cutover_gate(desc: &CheckDescriptor) -> CheckResult {
    let base = BaselineCounts {
        passed_real_hw_passthrough: 2,
        passed_emulated_stub: 4,
        remaining_bare_metal_only: 3,
    };
    let better = BaselineCounts {
        passed_real_hw_passthrough: 3,
        passed_emulated_stub: 4,
        remaining_bare_metal_only: 2,
    };
    let worse = BaselineCounts {
        passed_real_hw_passthrough: 1,
        passed_emulated_stub: 4,
        remaining_bare_metal_only: 4,
    };
    let ok = check_baseline_non_regression(base, better).is_ok()
        && check_baseline_non_regression(base, worse).is_err();
    make_result(desc, ok, 2, format!("non_regression={ok}"))
}

fn run_assurance_gate(desc: &CheckDescriptor) -> CheckResult {
    let profile = CyreneWorkstationProfile {
        cpu_zen5_ready: true,
        dual_gpu_rtx4090_igpu_ready: true,
        nvme_zfs_root_ready: true,
        nic_rtl8126_or_wifi7_ready: true,
        secure_boot_enforcing: true,
        tpm2_measured_boot: true,
        iommu_isolation_active: true,
        serial_headless_console: true,
        ssh_signed_admin_ready: true,
        mmio_bar_poison_checked: true,
        mem_gib: 64,
        root_pool_gib: 1000,
        pci_vendor_id_read: 0x10DE,
        bar0_read_u32: 0x1234_5678,
    };
    let ok = evaluate_cyrene_stage2(&profile, None).is_ok();
    make_result(desc, ok, 1, format!("cyrene_stage2={ok}"))
}

fn run_simpipe_oracle(desc: &CheckDescriptor) -> CheckResult {
    let bin_bad = validate_binary_path_policy("/bin/sh", false, true, true).is_err();
    let mount_bad = validate_workload_mount("/etc/nixos/flake.nix", false, true, true).is_err();
    let mount_rw_bad =
        validate_workload_mount("/agents/elysian/cache-ro/w", false, true, false).is_err();
    let valid_trace = br#"{"schema_version":1,"preset":"teaching-5stage","arch":"riscv64gc","steps":[{"seq":0,"pc":4096,"insn_word":0,"kind":"addi","rd":1,"rs1":0,"rs2":0,"imm":42,"next_pc":4100,"rd_value":42,"sp":32768,"ecall_raised":false},{"seq":1,"pc":4100,"insn_word":115,"kind":"ecall","rd":0,"rs1":0,"rs2":0,"imm":0,"next_pc":4100,"rd_value":0,"sp":32768,"ecall_raised":true}]}"#;
    let bad_trace = br#"{"schema_version":1,"preset":"teaching-5stage","arch":"riscv64gc","steps":[{"seq":0,"pc":4096,"insn_word":0,"kind":"addi","rd":0,"rs1":0,"rs2":0,"imm":7,"next_pc":4100,"rd_value":7,"sp":32768,"ecall_raised":false}]}"#;
    let trace_ok = match (parse_trace_json(valid_trace), user_initial_state(4096)) {
        (Ok(rec), Ok(init)) => matches!(verify_rv64_trace(&rec, init), Ok(r) if r.passed),
        _ => false,
    };
    let trace_reject_ok = match (parse_trace_json(bad_trace), user_initial_state(4096)) {
        (Ok(rec), Ok(init)) => matches!(verify_rv64_trace(&rec, init), Ok(r) if !r.passed),
        _ => false,
    };
    let passed = bin_bad && mount_bad && mount_rw_bad && trace_ok && trace_reject_ok;
    make_result(
        desc,
        passed,
        5,
        format!(
            "bin_reject={bin_bad} denied_reject={mount_bad} rw_reject={mount_rw_bad} trace_ok={trace_ok} trace_reject={trace_reject_ok}"
        ),
    )
}

fn run_m38(desc: &CheckDescriptor) -> CheckResult {
    let ok = check_abi_fault_gate(0).is_ok() && check_abi_fault_gate(M38_ABI_FAULT_BIT).is_err();
    make_result(desc, ok, 2, format!("fault_gate={ok}"))
}

fn run_m49(desc: &CheckDescriptor) -> CheckResult {
    let findings = m49::run_deterministic_audit();
    let passed = m49::has_no_high_findings(&findings);
    make_result(desc, passed, 1, format!("findings={}", findings.len()))
}

fn run_m50(desc: &CheckDescriptor) -> CheckResult {
    let findings = m50::run_m50_audit();
    let passed = m50::has_no_high_findings(&findings);
    make_result(desc, passed, 1, format!("findings={}", findings.len()))
}

fn run_m51(desc: &CheckDescriptor) -> CheckResult {
    let findings = m51::run_m51_audit();
    let passed = m51::has_no_high_findings(&findings)
        && m51::pa_is_page_aligned(0x8020_0000)
        && !m51::pa_is_page_aligned(0x8020_0001)
        && !m51::align_reloc_in_bounds(0, -1, 0, 16);
    make_result(desc, passed, 4, format!("findings={}", findings.len()))
}

fn run_swap_deadlock_gate(desc: &CheckDescriptor) -> CheckResult {
    let valid = r#"SWAP_STRESS_JSON={"alloc_count":0,"txg_wait_count":0,"arc_alloc_count":0,"zil_commit_count":0,"non_swappable_refusals":5,"ebusy_snapshot":true,"ebusy_destroy":true,"checksum_mismatches":0,"swapoff_ok":true,"max_latency_us":100}"#;
    let ok = match swap_gate::parse_swap_stress_json(valid) {
        Ok(rep) => {
            let mut bad_alloc = rep;
            bad_alloc.alloc_count = 1;
            let mut bad_pin = rep;
            bad_pin.ebusy_destroy = false;
            swap_gate::evaluate_swap_deadlock_gate(&rep) == Ok(9)
                && swap_gate::evaluate_swap_deadlock_gate(&bad_alloc).is_err()
                && swap_gate::evaluate_swap_deadlock_gate(&bad_pin).is_err()
        }
        Err(_) => false,
    };
    make_result(desc, ok, 3, format!("swap_deadlock_gate_self_test={ok}"))
}

fn dispatch(desc: &CheckDescriptor) -> CheckResult {
    match desc.name {
        "dev-qa" => run_dev_qa(desc),
        "nfs-rdma" => run_nfs_rdma(desc),
        "nested-virt" => run_nested_virt(desc),
        "cutover-gate" => run_cutover_gate(desc),
        "assurance-gate" => run_assurance_gate(desc),
        "simpipe-oracle" => run_simpipe_oracle(desc),
        "swap-deadlock-gate" => run_swap_deadlock_gate(desc),
        "m38" => run_m38(desc),
        "m49" => run_m49(desc),
        "m50" => run_m50(desc),
        "m51" => run_m51(desc),
        _ => make_result(desc, false, 0, "unwired descriptor"),
    }
}

/// Runs a single named oracle or audit.
pub fn run_named(name: &str, expected: Option<CheckKind>) -> Result<CheckResult, String> {
    let desc = find_desc(name, expected)?;
    Ok(dispatch(desc))
}

/// Runs every registered oracle and milestone audit in deterministic order.
#[must_use]
pub fn run_all() -> Vec<CheckResult> {
    REGISTRY.iter().map(dispatch).collect()
}

/// Escapes minimal JSON string characters cleanly without external dependencies.
#[must_use]
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

/// Formats a slice of [`CheckResult`] values as strict JSON.
#[must_use]
pub fn results_to_json(results: &[CheckResult]) -> String {
    let passed_count = results.iter().filter(|r| r.passed).count();
    let failed_count = results.len() - passed_count;
    let mut out = format!(
        "{{\"schema_version\":1,\"total\":{},\"passed\":{},\"failed\":{},\"results\":[",
        results.len(),
        passed_count,
        failed_count
    );
    for (idx, r) in results.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"name\":\"{}\",\"kind\":\"{}\",\"crate\":\"{}\",\"passed\":{},\"checks\":{},\"detail\":\"{}\"}}",
            json_escape(r.name),
            r.kind.as_str(),
            json_escape(r.crate_name),
            r.passed,
            r.checks,
            json_escape(&r.detail)
        ));
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_registered_oracles_and_audits_pass() {
        let results = run_all();
        assert_eq!(results.len(), REGISTRY.len());
        for res in &results {
            assert!(
                res.passed,
                "check {} ({}) failed: {}",
                res.name, res.crate_name, res.detail
            );
            assert!(res.checks > 0);
        }
        let json = results_to_json(&results);
        assert!(json.contains("\"failed\":0"));
    }

    #[test]
    fn kind_mismatch_and_unknown_name_fail_closed() {
        assert!(run_named("dev-qa", Some(CheckKind::Audit)).is_err());
        assert!(run_named("m51", Some(CheckKind::Oracle)).is_err());
        assert!(run_named("does-not-exist", None).is_err());
    }
}
