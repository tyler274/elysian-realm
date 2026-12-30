//! Standalone JSON runner executed identically on L0 and L1.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elysian_nested_overhead_bench::bench::{
    run_alloc_touch_4k_bench, run_compute_fnv4k_bench, run_instant_now_bench, run_stat_bench,
};
use elysian_nested_overhead_bench::stats::LatencySummary;

fn fmt_summary(s: LatencySummary) -> String {
    format!(
        "{{\"count\": {}, \"min_ns\": {}, \"p50_ns\": {}, \"p95_ns\": {}, \"p99_ns\": {}, \"max_ns\": {}}}",
        s.count, s.min_ns, s.p50_ns, s.p95_ns, s.p99_ns, s.max_ns,
    )
}

fn main() {
    let tier = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "unknown".to_string());
    let warmup = 128usize;

    let clock = run_instant_now_bench(10_000, warmup);
    let stat = run_stat_bench(".", 10_000, warmup);
    let alloc4k = run_alloc_touch_4k_bench(2_000, 32);
    let fnv4k = run_compute_fnv4k_bench(10_000, warmup);

    println!(
        "{{\n  \"tier\": \"{}\",\n  \"instant_now_10k\": {},\n  \"stat_cwd_10k\": {},\n  \"alloc_touch_4k_2k\": {},\n  \"compute_fnv4k_10k\": {}\n}}",
        tier.replace(['"', '\\', '\n', '\r'], ""),
        fmt_summary(clock),
        fmt_summary(stat),
        fmt_summary(alloc4k),
        fmt_summary(fnv4k),
    );
}
