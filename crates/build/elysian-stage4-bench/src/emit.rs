//! Deterministic zero-allocation JSON and Markdown table emitters.

use core::fmt::{self, Write};

use crate::compare::{MitigationProfile, delta_bps};
use crate::pmu::{compute_pmu_metrics, ibs_tag_rate_ppm};
use crate::schema::{BenchReport, EvidenceKind, PaperId};

/// Writes a single byte as valid ASCII JSON string content, escaping quotes,
/// backslashes, ASCII control bytes `< 0x20`, and non-ASCII bytes `>= 0x80`
/// using `\u00xx` with zero `core::fmt::rt` machinery.
pub fn escape_json_byte(b: u8, out: &mut impl Write) -> fmt::Result {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    match b {
        b'"' => out.write_str("\\\""),
        b'\\' => out.write_str("\\\\"),
        b'\n' => out.write_str("\\n"),
        b'\r' => out.write_str("\\r"),
        b'\t' => out.write_str("\\t"),
        0x00..=0x1f | 0x80..=0xff => {
            out.write_str("\\u00")?;
            out.write_char(HEX[(b >> 4) as usize] as char)?;
            out.write_char(HEX[(b & 0x0f) as usize] as char)
        }
        _ => out.write_char(b as char),
    }
}

fn write_json_str(s: &str, out: &mut impl Write) -> fmt::Result {
    out.write_char('"')?;
    for ch in s.chars() {
        if ch.is_ascii() {
            escape_json_byte(ch as u8, out)?;
        } else {
            out.write_char(ch)?;
        }
    }
    out.write_char('"')
}

fn write_opt_u64(v: Option<u64>, out: &mut impl Write) -> fmt::Result {
    match v {
        Some(n) => write!(out, "{n}"),
        None => out.write_str("null"),
    }
}

fn write_opt_i64(v: Option<i64>, out: &mut impl Write) -> fmt::Result {
    match v {
        Some(n) => write!(out, "{n}"),
        None => out.write_str("null"),
    }
}

/// Emits a deterministic JSON document (`elysian-stage4-bench/v1`) to `out`.
///
/// # Errors
///
/// Returns [`fmt::Error`] if the underlying writer fails.
pub fn write_json(report: &BenchReport, out: &mut impl Write) -> fmt::Result {
    let linux_pmu = compute_pmu_metrics(&report.pmu_linux);
    let elysia_pmu = compute_pmu_metrics(&report.pmu_elysia);
    let ibs_ppm = ibs_tag_rate_ppm(&report.ibs_sample);

    out.write_str("{\n  \"schema_version\": ")?;
    write_json_str(report.schema_version, out)?;
    write!(out, ",\n  \"seed\": {}", report.seed)?;
    out.write_str(",\n  \"evidence_kind\": ")?;
    write_json_str(report.evidence_kind.as_str(), out)?;
    write!(
        out,
        ",\n  \"hardware_blocked\": {}",
        report.hardware_blocked
    )?;
    out.write_str(",\n  \"tracking_ref\": ")?;
    write_json_str(report.tracking_ref, out)?;
    write!(out, ",\n  \"all_budgets_ok\": {}", report.all_budgets_ok())?;

    out.write_str(",\n  \"papers\": [")?;
    for (idx, p) in PaperId::ALL.iter().enumerate() {
        if idx > 0 {
            out.write_str(", ")?;
        }
        write_json_str(p.as_str(), out)?;
    }
    out.write_char(']')?;

    out.write_str(",\n  \"pmu\": {\n    \"linux_ipc_milli\": ")?;
    write_opt_u64(linux_pmu.map(|m| m.ipc_milli), out)?;
    out.write_str(",\n    \"elysia_ipc_milli\": ")?;
    write_opt_u64(elysia_pmu.map(|m| m.ipc_milli), out)?;
    out.write_str(",\n    \"linux_l1d_miss_ppm\": ")?;
    write_opt_u64(linux_pmu.map(|m| m.l1d_miss_ppm), out)?;
    out.write_str(",\n    \"elysia_l1d_miss_ppm\": ")?;
    write_opt_u64(elysia_pmu.map(|m| m.l1d_miss_ppm), out)?;
    out.write_str(",\n    \"linux_llc_miss_ppm\": ")?;
    write_opt_u64(linux_pmu.map(|m| m.llc_miss_ppm), out)?;
    out.write_str(",\n    \"elysia_llc_miss_ppm\": ")?;
    write_opt_u64(elysia_pmu.map(|m| m.llc_miss_ppm), out)?;
    out.write_str(",\n    \"ibs_tag_rate_ppm\": ")?;
    write_opt_u64(ibs_ppm, out)?;
    write!(
        out,
        ",\n    \"ibs_max_latency_cycles\": {}\n  }}",
        report.ibs_sample.max_latency_cycles
    )?;

    out.write_str(",\n  \"allocators\": [")?;
    for (idx, row) in report.allocators.iter().enumerate() {
        if idx > 0 {
            out.write_char(',')?;
        }
        out.write_str("\n    {\"competitor\": ")?;
        write_json_str(row.competitor.as_str(), out)?;
        out.write_str(", \"paper\": ")?;
        write_json_str(row.paper.as_str(), out)?;
        write!(
            out,
            ", \"ops_per_sec\": {}, \"p99_alloc_ns\": {}, \"rss_kib\": {}, \"evidence\": ",
            row.ops_per_sec, row.p99_alloc_ns, row.rss_kib
        )?;
        write_json_str(row.evidence.as_str(), out)?;
        out.write_char('}')?;
    }
    out.write_str("\n  ]")?;

    out.write_str(",\n  \"linkers\": [")?;
    for (idx, row) in report.linkers.iter().enumerate() {
        if idx > 0 {
            out.write_char(',')?;
        }
        out.write_str("\n    {\"competitor\": ")?;
        write_json_str(row.competitor.as_str(), out)?;
        out.write_str(", \"paper\": ")?;
        write_json_str(row.paper.as_str(), out)?;
        write!(
            out,
            ", \"link_time_ms\": {}, \"peak_rss_mib\": {}, \"output_bytes\": {}, \"evidence\": ",
            row.link_time_ms, row.peak_rss_mib, row.output_bytes
        )?;
        write_json_str(row.evidence.as_str(), out)?;
        out.write_char('}')?;
    }
    out.write_str("\n  ]")?;

    out.write_str(",\n  \"storage\": [")?;
    for (idx, row) in report.storage.iter().enumerate() {
        if idx > 0 {
            out.write_char(',')?;
        }
        out.write_str("\n    {\"profile\": ")?;
        write_json_str(row.profile.as_str(), out)?;
        out.write_str(", \"paper\": ")?;
        write_json_str(row.paper.as_str(), out)?;
        write!(
            out,
            ", \"linux_iops\": {}, \"elysia_iops\": {}, \"delta_bps\": ",
            row.linux_iops, row.elysia_iops
        )?;
        write_opt_i64(delta_bps(row.linux_iops, row.elysia_iops), out)?;
        write!(
            out,
            ", \"linux_p99_us\": {}, \"elysia_p99_us\": {}, \"evidence\": ",
            row.linux_p99_us, row.elysia_p99_us
        )?;
        write_json_str(row.evidence.as_str(), out)?;
        out.write_char('}')?;
    }
    out.write_str("\n  ]")?;

    out.write_str(",\n  \"mitigation_profiles\": [")?;
    for (idx, prof) in MitigationProfile::ALL.iter().enumerate() {
        if idx > 0 {
            out.write_str(", ")?;
        }
        write_json_str(prof.as_str(), out)?;
    }
    out.write_str("],\n  \"rt_latency\": {\n")?;
    write!(
        out,
        "    \"linux\": {{\"samples\": {}, \"p50_ns\": {}, \"p99_ns\": {}, \"p999_ns\": {}, \"p9999_ns\": {}, \"max_wcet_ns\": {}, \"deadline_ns\": {}, \"deadline_misses\": {}, \"determinism_pass\": {}}},\n    \"elysia\": {{\"samples\": {}, \"p50_ns\": {}, \"p99_ns\": {}, \"p999_ns\": {}, \"p9999_ns\": {}, \"max_wcet_ns\": {}, \"deadline_ns\": {}, \"deadline_misses\": {}, \"determinism_pass\": {}}}\n  }}",
        report.rt_linux.total_samples,
        report.rt_linux.p50_ns,
        report.rt_linux.p99_ns,
        report.rt_linux.p999_ns,
        report.rt_linux.p9999_ns,
        report.rt_linux.max_ns,
        report.rt_linux.deadline_ns,
        report.rt_linux.deadline_misses,
        report.rt_linux.determinism_pass,
        report.rt_elysia.total_samples,
        report.rt_elysia.p50_ns,
        report.rt_elysia.p99_ns,
        report.rt_elysia.p999_ns,
        report.rt_elysia.p9999_ns,
        report.rt_elysia.max_ns,
        report.rt_elysia.deadline_ns,
        report.rt_elysia.deadline_misses,
        report.rt_elysia.determinism_pass,
    )?;

    out.write_str(",\n  \"mitigations\": [")?;
    for (idx, row) in report.mitigations.iter().enumerate() {
        if idx > 0 {
            out.write_char(',')?;
        }
        out.write_str("\n    {\"id\": ")?;
        write_json_str(row.id.as_str(), out)?;
        out.write_str(", \"paper\": ")?;
        write_json_str(row.paper.as_str(), out)?;
        write!(
            out,
            ", \"off_ns\": {}, \"on_ns\": {}, \"budget_bps\": {}, \"overhead_bps\": ",
            row.off_ns, row.on_ns, row.budget_bps
        )?;
        write_opt_u64(row.overhead_bps, out)?;
        write!(out, ", \"within_budget\": {}}}", row.within_budget())?;
    }
    out.write_str("\n  ]\n}\n")
}

/// Emits deterministic Markdown tables suitable for the Book and Papers P1-P8.
///
/// # Errors
///
/// Returns [`fmt::Error`] if the underlying writer fails.
pub fn write_markdown_tables(report: &BenchReport, out: &mut impl Write) -> fmt::Result {
    writeln!(out, "# Stage 4 Differential Benchmark Report\n")?;
    if !matches!(report.evidence_kind, EvidenceKind::MeasuredLive) {
        writeln!(
            out,
            "> NOTICE: Evidence classification is `{}` (hardware-blocked: `{}`, tracking: `{}`). Do NOT cite these values as bare-metal measurements.\n",
            report.evidence_kind.as_str(),
            report.hardware_blocked,
            report.tracking_ref
        )?;
    }
    writeln!(out, "## Zen 5 PMU and IBS Telemetry\n")?;
    writeln!(out, "| Metric | Linux 7.4 | Elysia |")?;
    writeln!(out, "| --- | ---: | ---: |")?;
    let l_pmu = compute_pmu_metrics(&report.pmu_linux);
    let e_pmu = compute_pmu_metrics(&report.pmu_elysia);
    writeln!(
        out,
        "| IPC (milli) | {} | {} |",
        l_pmu.map_or(0, |m| m.ipc_milli),
        e_pmu.map_or(0, |m| m.ipc_milli)
    )?;
    writeln!(
        out,
        "| L1D miss (ppm) | {} | {} |",
        l_pmu.map_or(0, |m| m.l1d_miss_ppm),
        e_pmu.map_or(0, |m| m.l1d_miss_ppm)
    )?;
    writeln!(
        out,
        "| LLC miss (ppm) | {} | {} |",
        l_pmu.map_or(0, |m| m.llc_miss_ppm),
        e_pmu.map_or(0, |m| m.llc_miss_ppm)
    )?;
    writeln!(
        out,
        "| IBS tag rate (ppm) | n/a | {} |",
        ibs_tag_rate_ppm(&report.ibs_sample).unwrap_or(0)
    )?;

    writeln!(out, "\n## Allocators (ElyMalloc vs mimalloc vs glibc)\n")?;
    writeln!(
        out,
        "| Allocator | Paper | Ops/s | p99 (ns) | RSS (KiB) | Evidence |"
    )?;
    writeln!(out, "| --- | :---: | ---: | ---: | ---: | --- |")?;
    for row in &report.allocators {
        writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | `{}` |",
            row.competitor.as_str(),
            row.paper.as_str(),
            row.ops_per_sec,
            row.p99_alloc_ns,
            row.rss_kib,
            row.evidence.as_str()
        )?;
    }

    writeln!(out, "\n## Linkers (ElyLD vs mold vs lld)\n")?;
    writeln!(
        out,
        "| Linker | Paper | Time (ms) | Peak RSS (MiB) | Output (B) | Evidence |"
    )?;
    writeln!(out, "| --- | :---: | ---: | ---: | ---: | --- |")?;
    for row in &report.linkers {
        writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | `{}` |",
            row.competitor.as_str(),
            row.paper.as_str(),
            row.link_time_ms,
            row.peak_rss_mib,
            row.output_bytes,
            row.evidence.as_str()
        )?;
    }

    writeln!(out, "\n## NVMe ZFS Storage\n")?;
    writeln!(
        out,
        "| Profile | Paper | Linux IOPS | Elysia IOPS | Delta (bps) | Evidence |"
    )?;
    writeln!(out, "| --- | :---: | ---: | ---: | ---: | --- |")?;
    for row in &report.storage {
        let delta = delta_bps(row.linux_iops, row.elysia_iops).unwrap_or(0);
        writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | `{}` |",
            row.profile.as_str(),
            row.paper.as_str(),
            row.linux_iops,
            row.elysia_iops,
            delta,
            row.evidence.as_str()
        )?;
    }

    writeln!(out, "\n## Hard-RT Latency Histograms (ns)\n")?;
    writeln!(
        out,
        "| Target | Samples | p50 | p99 | p99.9 | p99.99 | Max WCET | Deadline | Misses | Pass |"
    )?;
    writeln!(
        out,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |"
    )?;
    for (label, s) in [
        ("linux-7.4-baseline", &report.rt_linux),
        ("elysia-kernel", &report.rt_elysia),
    ] {
        writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            label,
            s.total_samples,
            s.p50_ns,
            s.p99_ns,
            s.p999_ns,
            s.p9999_ns,
            s.max_ns,
            s.deadline_ns,
            s.deadline_misses,
            s.determinism_pass
        )?;
    }

    writeln!(out, "\n## Mitigation ON vs OFF Overhead Matrix\n")?;
    writeln!(
        out,
        "Profiles: `strict`, `balanced`, `performance`, `rt-deterministic`.\n"
    )?;
    writeln!(
        out,
        "| Mitigation | Paper | OFF (ns) | ON (ns) | Overhead (bps) | Budget (bps) | OK |"
    )?;
    writeln!(out, "| --- | :---: | ---: | ---: | ---: | ---: | :---: |")?;
    for row in &report.mitigations {
        let ov = row.overhead_bps.unwrap_or(u64::MAX);
        writeln!(
            out,
            "| `{}` | {} | {} | {} | {} | {} | {} |",
            row.id.as_str(),
            row.paper.as_str(),
            row.off_ns,
            row.on_ns,
            ov,
            row.budget_bps,
            row.within_budget()
        )?;
    }

    writeln!(out, "\n## Companion Papers Coverage (P1-P8)\n")?;
    writeln!(out, "| Paper | Topic |")?;
    writeln!(out, "| :---: | --- |")?;
    for p in PaperId::ALL {
        writeln!(out, "| {} | {} |", p.as_str(), p.topic())?;
    }
    Ok(())
}
