//! Zen 5 JSON benchmark runner for `elysian-fpga-eda-bench`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elysian_fpga_eda_bench::broker_bench::{
    run_accel_desc_fallback_bench, run_broker_lease_cycle_bench,
};
use elysian_fpga_eda_bench::eda_bench::{detect_external_tool, run_aig_strash_bench};
use elysian_fpga_eda_bench::stats::{DEFAULT_PR_BUDGET_NS, is_within_budget_ns, speedup_bps};

fn status_str(present: bool) -> &'static str {
    if present { "available" } else { "env_blocked" }
}

fn main() {
    let broker_iters = 10_000usize;
    let warmup = 64usize;

    let broker = run_broker_lease_cycle_bench(broker_iters, warmup);
    let (desc_frame, cpu_fallback) = run_accel_desc_fallback_bench(broker_iters, warmup);
    let (aig_strash, aig_raw_ops, aig_nodes) = run_aig_strash_bench(5_000, warmup);

    let yosys_present = detect_external_tool("yosys");
    let abc_present = detect_external_tool("abc");

    let broker_within_budget = is_within_budget_ns(broker.p99_ns, DEFAULT_PR_BUDGET_NS);
    let desc_vs_cpu_bps = speedup_bps(cpu_fallback.p50_ns, desc_frame.p50_ns);

    println!(
        "{{\n  \"broker_lease_cycle_10k\": {{\"p50_ns\": {}, \"p95_ns\": {}, \"p99_ns\": {}, \"max_ns\": {}, \"within_sub_ms_p99\": {}}},\n  \"accel_desc_frame_10k\": {{\"p50_ns\": {}, \"p95_ns\": {}, \"p99_ns\": {}, \"max_ns\": {}}},\n  \"cpu_fallback_fnv256_10k\": {{\"p50_ns\": {}, \"p95_ns\": {}, \"p99_ns\": {}, \"max_ns\": {}}},\n  \"cpu_vs_desc_frame_bps\": {},\n  \"aig_strash_5k\": {{\"p50_ns\": {}, \"p95_ns\": {}, \"p99_ns\": {}, \"max_ns\": {}, \"raw_ops\": {}, \"strashed_nodes\": {}}},\n  \"yosys_status\": \"{}\",\n  \"abc_status\": \"{}\",\n  \"physical_fpga_status\": \"hardware_blocked\"\n}}",
        broker.p50_ns,
        broker.p95_ns,
        broker.p99_ns,
        broker.max_ns,
        broker_within_budget,
        desc_frame.p50_ns,
        desc_frame.p95_ns,
        desc_frame.p99_ns,
        desc_frame.max_ns,
        cpu_fallback.p50_ns,
        cpu_fallback.p95_ns,
        cpu_fallback.p99_ns,
        cpu_fallback.max_ns,
        desc_vs_cpu_bps,
        aig_strash.p50_ns,
        aig_strash.p95_ns,
        aig_strash.p99_ns,
        aig_strash.max_ns,
        aig_raw_ops,
        aig_nodes,
        status_str(yosys_present),
        status_str(abc_present),
    );
}
