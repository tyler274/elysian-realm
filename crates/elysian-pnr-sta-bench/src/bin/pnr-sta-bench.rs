//! Zen 5 JSON benchmark runner for `elysian-pnr-sta-bench`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use elysian_pnr_sta_bench::pnr_bench::{
    run_dfx_isolation_bench, run_place_legality_bench, run_route_drc_bench,
};
use elysian_pnr_sta_bench::sim_sta_bench::{
    detect_external_tool, run_lec_miter_bench, run_sim_4state_bench, run_sta_mcmm_bench,
};
use elysian_pnr_sta_bench::stats::{DEFAULT_STAGE_BUDGET_NS, is_within_budget_ns};

fn status_str(present: bool) -> &'static str {
    if present { "available" } else { "env_blocked" }
}

fn fmt_summary(s: elysian_pnr_sta_bench::stats::LatencySummary) -> String {
    format!(
        "{{\"p50_ns\": {}, \"p95_ns\": {}, \"p99_ns\": {}, \"max_ns\": {}, \"within_budget_p99\": {}}}",
        s.p50_ns,
        s.p95_ns,
        s.p99_ns,
        s.max_ns,
        is_within_budget_ns(s.p99_ns, DEFAULT_STAGE_BUDGET_NS),
    )
}

fn main() {
    let iters = 5_000usize;
    let warmup = 64usize;

    let sim = run_sim_4state_bench(iters, warmup);
    let lec = run_lec_miter_bench(iters, warmup);
    let place = run_place_legality_bench(iters, warmup);
    let route = run_route_drc_bench(iters, warmup);
    let sta = run_sta_mcmm_bench(iters, warmup);
    let dfx = run_dfx_isolation_bench(iters, warmup);

    println!(
        "{{\n  \"sim_4state_64x16_5k\": {},\n  \"lec_miter_6in_5k\": {},\n  \"place_legality_64c_5k\": {},\n  \"route_drc_192p_5k\": {},\n  \"sta_mcmm_2x64_5k\": {},\n  \"dfx_isolation_64w_5k\": {},\n  \"verilator_status\": \"{}\",\n  \"iverilog_status\": \"{}\",\n  \"ghdl_status\": \"{}\",\n  \"sby_status\": \"{}\",\n  \"eqy_status\": \"{}\",\n  \"nextpnr_xilinx_status\": \"{}\",\n  \"opensta_status\": \"{}\",\n  \"gpu_vulkan_coop_matrix_status\": \"env_blocked\",\n  \"gpu_vulkan_ray_query_status\": \"env_blocked\"\n}}",
        fmt_summary(sim),
        fmt_summary(lec),
        fmt_summary(place),
        fmt_summary(route),
        fmt_summary(sta),
        fmt_summary(dfx),
        status_str(detect_external_tool("verilator")),
        status_str(detect_external_tool("iverilog")),
        status_str(detect_external_tool("ghdl")),
        status_str(detect_external_tool("sby")),
        status_str(detect_external_tool("eqy")),
        status_str(detect_external_tool("nextpnr-xilinx")),
        status_str(detect_external_tool("sta")),
    );
}
