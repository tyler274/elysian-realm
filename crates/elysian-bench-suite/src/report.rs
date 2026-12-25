//! Deterministic canonical JSON report emitter for `elyos-bench-suite/v1`.

use core::fmt::Write as _;

use crate::allocator::{AllocAccounting, AllocatorKind, AllocatorVerdict, evaluate_allocator};
use crate::linker::{
    LinkerKind, LinkerRatchetBaseline, LinkerSample, LinkerVerdict, evaluate_linker_pair,
};
use crate::workload::{
    EvidenceSource, MAX_DEFAULT_REGRESSION_BPS, WorkloadComparison, WorkloadDomain,
    WorkloadVerdict, evaluate_workload,
};
use crate::{BENCH_SCHEMA_ID, BenchSuiteError};

/// Aggregated deterministic benchmark suite report (`elyos-bench-suite/v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchSuiteReport {
    /// Schema identifier (`"elyos-bench-suite/v1"`).
    pub schema: &'static str,
    /// Provenance tag covering every row in this report.
    pub evidence: EvidenceSource,
    /// Cross-workload ElyOS vs Linux 7.4 verdicts.
    pub workloads: Vec<WorkloadVerdict>,
    /// Allocator leak-balance and overhead verdicts.
    pub allocators: Vec<AllocatorVerdict>,
    /// Linker wall-clock and RSS regression-ratchet verdicts.
    pub linkers: Vec<LinkerVerdict>,
}

impl BenchSuiteReport {
    /// Returns `true` iff every section passed and at least one workload ran.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        !self.workloads.is_empty()
            && self.workloads.iter().all(|w| w.passed)
            && self.allocators.iter().all(|a| a.passed)
            && self.linkers.iter().all(|l| l.ratchet_passed)
    }

    /// Serializes this report to deterministic canonical JSON with zero external
    /// serialization dependencies.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(2048);
        s.push_str("{\n");
        s.push_str("  \"schema\": ");
        push_json_str(&mut s, self.schema);
        s.push_str(",\n");
        s.push_str("  \"evidence\": ");
        push_json_str(&mut s, self.evidence.as_str());
        s.push_str(",\n");
        let _ = writeln!(s, "  \"all_passed\": {},", self.all_passed());

        s.push_str("  \"workloads\": [\n");
        for (i, w) in self.workloads.iter().enumerate() {
            let comma = if i + 1 < self.workloads.len() {
                ","
            } else {
                ""
            };
            s.push_str("    {\n");
            s.push_str("      \"name\": ");
            push_json_str(&mut s, w.name);
            s.push_str(",\n");
            s.push_str("      \"domain\": ");
            push_json_str(&mut s, w.domain.as_str());
            s.push_str(",\n");
            s.push_str("      \"evidence\": ");
            push_json_str(&mut s, w.evidence.as_str());
            s.push_str(",\n");
            let _ = writeln!(s, "      \"p50_delta_bps\": {},", w.p50_delta_bps);
            let _ = writeln!(s, "      \"p99_delta_bps\": {},", w.p99_delta_bps);
            let _ = writeln!(
                s,
                "      \"throughput_ratio_bps\": {},",
                w.throughput_ratio_bps
            );
            let _ = writeln!(s, "      \"passed\": {}", w.passed);
            let _ = writeln!(s, "    }}{comma}");
        }
        s.push_str("  ],\n");

        s.push_str("  \"allocators\": [\n");
        for (i, a) in self.allocators.iter().enumerate() {
            let comma = if i + 1 < self.allocators.len() {
                ","
            } else {
                ""
            };
            s.push_str("    {\n");
            s.push_str("      \"workload_name\": ");
            push_json_str(&mut s, a.workload_name);
            s.push_str(",\n");
            s.push_str("      \"allocator\": ");
            push_json_str(&mut s, a.allocator.as_str());
            s.push_str(",\n");
            let _ = writeln!(s, "      \"zero_leak\": {},", a.zero_leak);
            let _ = writeln!(
                s,
                "      \"metadata_overhead_bps\": {},",
                a.metadata_overhead_bps
            );
            let _ = writeln!(s, "      \"passed\": {}", a.passed);
            let _ = writeln!(s, "    }}{comma}");
        }
        s.push_str("  ],\n");

        s.push_str("  \"linkers\": [\n");
        for (i, l) in self.linkers.iter().enumerate() {
            let comma = if i + 1 < self.linkers.len() { "," } else { "" };
            s.push_str("    {\n");
            s.push_str("      \"workload_name\": ");
            push_json_str(&mut s, l.workload_name);
            s.push_str(",\n");
            s.push_str("      \"competitor\": ");
            push_json_str(&mut s, l.competitor.as_str());
            s.push_str(",\n");
            let _ = writeln!(s, "      \"vs_competitor_bps\": {},", l.vs_competitor_bps);
            let _ = writeln!(s, "      \"vs_baseline_bps\": {},", l.vs_baseline_bps);
            let _ = writeln!(s, "      \"ratchet_passed\": {}", l.ratchet_passed);
            let _ = writeln!(s, "    }}{comma}");
        }
        s.push_str("  ]\n");
        s.push('}');
        s
    }
}

fn push_json_str(out: &mut String, input: &str) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Runs a deterministic offline synthetic benchmark suite clearly tagged
/// [`EvidenceSource::SyntheticOffline`] (never bare-metal measurements).
pub fn run_offline_synthetic_suite() -> Result<BenchSuiteReport, BenchSuiteError> {
    let workload_samples = [
        WorkloadComparison {
            name: "syscall_getpid",
            domain: WorkloadDomain::KernelSyscall,
            elyos_p50_ns: 42,
            linux_p50_ns: 45,
            elyos_p99_ns: 98,
            linux_p99_ns: 100,
            elyos_throughput_ops: 22_000_000,
            linux_throughput_ops: 21_000_000,
            evidence: EvidenceSource::SyntheticOffline,
        },
        WorkloadComparison {
            name: "zfs_4k_randread",
            domain: WorkloadDomain::StorageZfs,
            elyos_p50_ns: 81_000,
            linux_p50_ns: 84_000,
            elyos_p99_ns: 152_000,
            linux_p99_ns: 155_000,
            elyos_throughput_ops: 410_000,
            linux_throughput_ops: 398_000,
            evidence: EvidenceSource::SyntheticOffline,
        },
        WorkloadComparison {
            name: "io_uring_echo",
            domain: WorkloadDomain::NetworkIoUring,
            elyos_p50_ns: 3_100,
            linux_p50_ns: 3_200,
            elyos_p99_ns: 6_400,
            linux_p99_ns: 6_500,
            elyos_throughput_ops: 950_000,
            linux_throughput_ops: 920_000,
            evidence: EvidenceSource::SyntheticOffline,
        },
    ];
    let mut workloads = Vec::with_capacity(workload_samples.len());
    for s in &workload_samples {
        workloads.push(evaluate_workload(s, MAX_DEFAULT_REGRESSION_BPS)?);
    }

    let alloc_samples = [
        AllocAccounting {
            workload_name: "small_obj_churn",
            allocator: AllocatorKind::ElyMalloc,
            alloc_count: 100_000,
            free_count: 100_000,
            bytes_allocated: 16_000_000,
            bytes_freed: 16_000_000,
            peak_rss_bytes: 24_000_000,
            metadata_bytes: 480_000,
        },
        AllocAccounting {
            workload_name: "small_obj_churn",
            allocator: AllocatorKind::Mimalloc,
            alloc_count: 100_000,
            free_count: 100_000,
            bytes_allocated: 16_000_000,
            bytes_freed: 16_000_000,
            peak_rss_bytes: 24_500_000,
            metadata_bytes: 600_000,
        },
    ];
    let mut allocators = Vec::with_capacity(alloc_samples.len());
    for a in &alloc_samples {
        allocators.push(evaluate_allocator(a, MAX_DEFAULT_REGRESSION_BPS)?);
    }

    let ratchet = LinkerRatchetBaseline {
        workload_name: "kernel_vmlinux",
        baseline_elyld_wall_ms: 1140,
        baseline_peak_rss_mib: 640,
        max_regression_bps: MAX_DEFAULT_REGRESSION_BPS,
    };
    let elyld = LinkerSample {
        workload_name: "kernel_vmlinux",
        linker: LinkerKind::ElyLd,
        wall_ms: 1120,
        peak_rss_mib: 632,
        output_bytes: 38_000_000,
    };
    let lld = LinkerSample {
        workload_name: "kernel_vmlinux",
        linker: LinkerKind::Lld,
        wall_ms: 177,
        peak_rss_mib: 512,
        output_bytes: 38_000_000,
    };
    let mold = LinkerSample {
        workload_name: "kernel_vmlinux",
        linker: LinkerKind::Mold,
        wall_ms: 145,
        peak_rss_mib: 590,
        output_bytes: 38_000_000,
    };
    let linkers = vec![
        evaluate_linker_pair(&elyld, &lld, &ratchet)?,
        evaluate_linker_pair(&elyld, &mold, &ratchet)?,
    ];

    Ok(BenchSuiteReport {
        schema: BENCH_SCHEMA_ID,
        evidence: EvidenceSource::SyntheticOffline,
        workloads,
        allocators,
        linkers,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn offline_suite_passes_and_emits_deterministic_schema_json() {
        let report = run_offline_synthetic_suite().unwrap();
        assert!(report.all_passed());
        assert_eq!(report.schema, BENCH_SCHEMA_ID);
        assert_eq!(report.evidence, EvidenceSource::SyntheticOffline);

        let j1 = report.to_json();
        let j2 = report.to_json();
        assert_eq!(j1, j2);
        assert!(j1.contains("\"schema\": \"elyos-bench-suite/v1\""));
        assert!(j1.contains("\"evidence\": \"synthetic_offline\""));
        assert!(j1.contains("\"all_passed\": true"));
        assert!(j1.contains("\"elymalloc\""));
        assert!(j1.contains("\"lld\""));
        assert!(j1.contains("\"mold\""));
    }

    #[test]
    fn json_escapes_control_and_quote_chars() {
        let mut out = String::new();
        push_json_str(&mut out, "a\"b\\c\nd\te\x01");
        assert_eq!(out, "\"a\\\"b\\\\c\\nd\\te\\u0001\"");
    }
}
