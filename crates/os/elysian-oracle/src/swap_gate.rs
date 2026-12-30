//! Strict zero-dependency parser and evaluator for `DAB-3517` `SWAP_STRESS_JSON` reports.

/// Prefix emitted on stdout/serial by Elysia's `usertest/src/swap_stress.rs` workload.
pub const SWAP_STRESS_PREFIX: &str = "SWAP_STRESS_JSON=";

/// Parsed telemetry emitted by the `128 MiB`-`256 MiB` swap deadlock stress harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapStressReport {
    /// Heap allocations observed on the swap-bypass hot path (must be `0`).
    pub alloc_count: u64,
    /// TXG waits observed on the swap-bypass hot path (must be `0`).
    pub txg_wait_count: u64,
    /// ARC allocations observed on the swap-bypass hot path (must be `0`).
    pub arc_alloc_count: u64,
    /// ZIL commits observed on the swap-bypass hot path (must be `0`).
    pub zil_commit_count: u64,
    /// Protected/mlocked pages refused from swap-out (must be `> 0`).
    pub non_swappable_refusals: u64,
    /// Whether `zfs snapshot` against a pinned swap dataset returned `-EBUSY`.
    pub ebusy_snapshot: bool,
    /// Whether `zfs destroy` against a pinned swap dataset returned `-EBUSY`.
    pub ebusy_destroy: bool,
    /// Data checksum mismatches across all swapped pages (must be `0`).
    pub checksum_mismatches: u64,
    /// Whether `swapoff` succeeded cleanly after draining active pages.
    pub swapoff_ok: bool,
    /// Worst-case observed swap fault/writeback latency in microseconds.
    pub max_latency_us: u64,
}

fn parse_u64_field(raw: &str, name: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {name}: {raw}"))
}

fn parse_bool_field(raw: &str, name: &str) -> Result<bool, String> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("invalid bool for {name}: {raw}")),
    }
}

/// Parses a flat `SWAP_STRESS_JSON` object (with or without the `SWAP_STRESS_JSON=` prefix).
pub fn parse_swap_stress_json(input: &str) -> Result<SwapStressReport, String> {
    let trimmed = input.trim();
    let json = trimmed.strip_prefix(SWAP_STRESS_PREFIX).unwrap_or(trimmed);
    let inner = json
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| String::from("expected flat JSON object"))?;

    let mut alloc_count = None;
    let mut txg_wait_count = None;
    let mut arc_alloc_count = None;
    let mut zil_commit_count = None;
    let mut non_swappable_refusals = None;
    let mut ebusy_snapshot = None;
    let mut ebusy_destroy = None;
    let mut checksum_mismatches = None;
    let mut swapoff_ok = None;
    let mut max_latency_us = None;

    for pair in inner.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = pair
            .split_once(':')
            .ok_or_else(|| format!("malformed JSON entry: {pair}"))?;
        let key = raw_key
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(|| format!("expected quoted JSON key: {raw_key}"))?;
        let val = raw_val.trim();
        match key {
            "alloc_count" => alloc_count = Some(parse_u64_field(val, key)?),
            "txg_wait_count" => txg_wait_count = Some(parse_u64_field(val, key)?),
            "arc_alloc_count" => arc_alloc_count = Some(parse_u64_field(val, key)?),
            "zil_commit_count" => zil_commit_count = Some(parse_u64_field(val, key)?),
            "non_swappable_refusals" => non_swappable_refusals = Some(parse_u64_field(val, key)?),
            "ebusy_snapshot" => ebusy_snapshot = Some(parse_bool_field(val, key)?),
            "ebusy_destroy" => ebusy_destroy = Some(parse_bool_field(val, key)?),
            "checksum_mismatches" => checksum_mismatches = Some(parse_u64_field(val, key)?),
            "swapoff_ok" => swapoff_ok = Some(parse_bool_field(val, key)?),
            "max_latency_us" => max_latency_us = Some(parse_u64_field(val, key)?),
            other => return Err(format!("unknown SWAP_STRESS_JSON field: {other}")),
        }
    }

    Ok(SwapStressReport {
        alloc_count: alloc_count.ok_or("missing alloc_count")?,
        txg_wait_count: txg_wait_count.ok_or("missing txg_wait_count")?,
        arc_alloc_count: arc_alloc_count.ok_or("missing arc_alloc_count")?,
        zil_commit_count: zil_commit_count.ok_or("missing zil_commit_count")?,
        non_swappable_refusals: non_swappable_refusals.ok_or("missing non_swappable_refusals")?,
        ebusy_snapshot: ebusy_snapshot.ok_or("missing ebusy_snapshot")?,
        ebusy_destroy: ebusy_destroy.ok_or("missing ebusy_destroy")?,
        checksum_mismatches: checksum_mismatches.ok_or("missing checksum_mismatches")?,
        swapoff_ok: swapoff_ok.ok_or("missing swapoff_ok")?,
        max_latency_us: max_latency_us.unwrap_or(0),
    })
}

/// Validates all 9 `DAB-3517` swap deadlock-freedom and correctness invariants.
pub fn evaluate_swap_deadlock_gate(report: &SwapStressReport) -> Result<usize, String> {
    let mut checks = 0usize;
    let mut check = |cond: bool, msg: &str| -> Result<(), String> {
        checks += 1;
        if cond { Ok(()) } else { Err(String::from(msg)) }
    };
    check(report.alloc_count == 0, "alloc_count must be 0")?;
    check(report.txg_wait_count == 0, "txg_wait_count must be 0")?;
    check(report.arc_alloc_count == 0, "arc_alloc_count must be 0")?;
    check(report.zil_commit_count == 0, "zil_commit_count must be 0")?;
    check(
        report.non_swappable_refusals > 0,
        "non_swappable_refusals must be > 0",
    )?;
    check(report.ebusy_snapshot, "ebusy_snapshot must be true")?;
    check(report.ebusy_destroy, "ebusy_destroy must be true")?;
    check(
        report.checksum_mismatches == 0,
        "checksum_mismatches must be 0",
    )?;
    check(report.swapoff_ok, "swapoff_ok must be true")?;
    Ok(checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"SWAP_STRESS_JSON={"alloc_count":0,"txg_wait_count":0,"arc_alloc_count":0,"zil_commit_count":0,"non_swappable_refusals":5,"ebusy_snapshot":true,"ebusy_destroy":true,"checksum_mismatches":0,"swapoff_ok":true,"max_latency_us":420}"#;

    #[test]
    fn valid_swap_stress_report_passes_all_invariants() {
        let rep = parse_swap_stress_json(VALID).expect("valid report");
        assert_eq!(evaluate_swap_deadlock_gate(&rep), Ok(9));
        assert_eq!(rep.max_latency_us, 420);
    }

    #[test]
    fn rejects_reentry_corruption_and_malformed_json() {
        let mut bad = parse_swap_stress_json(VALID).unwrap();
        bad.alloc_count = 1;
        assert!(evaluate_swap_deadlock_gate(&bad).is_err());

        bad = parse_swap_stress_json(VALID).unwrap();
        bad.ebusy_destroy = false;
        assert!(evaluate_swap_deadlock_gate(&bad).is_err());

        bad = parse_swap_stress_json(VALID).unwrap();
        bad.checksum_mismatches = 1;
        assert!(evaluate_swap_deadlock_gate(&bad).is_err());

        assert!(parse_swap_stress_json(r#"{"alloc_count":0}"#).is_err());
        assert!(parse_swap_stress_json(r#"{"unknown":1}"#).is_err());
    }
}
