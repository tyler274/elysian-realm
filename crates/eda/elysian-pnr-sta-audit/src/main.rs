//! Offline CLI for `elysian-pnr-sta-audit`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process::ExitCode;

use elysian_pnr_sta_audit::{
    AtomicPnrAuditLedger, DfxFrameRegion, DfxWriteRequest, PlacementCell, PlacementSpec,
    RouteSegment, validate_bmc_and_miter, validate_constraint_or_trace, validate_dfx_frame_write,
    validate_no_pip_short, validate_placement_cell, validate_placement_score,
    validate_route_segment, validate_sdf_delay_ps,
};

fn run_self_test() -> Result<(), String> {
    let ledger = AtomicPnrAuditLedger::new();

    let spec = PlacementSpec {
        die_width: 100,
        die_height: 100,
        max_clock_region_cells: 16,
    };
    let cell = PlacementCell {
        x: 10,
        y: 10,
        width: 4,
        height: 4,
        required_site_type: 1,
        actual_site_type: 1,
        is_fixed: true,
        fixed_x: 10,
        fixed_y: 10,
        clock_region_used: 4,
    };
    let place_ok = validate_placement_cell(&spec, &cell).is_ok()
        && validate_placement_score(10.0).is_ok()
        && validate_placement_score(f64::NAN).is_err();
    ledger.record(place_ok);
    if !place_ok {
        return Err("placement audit self-test failed".to_string());
    }

    let seg = RouteSegment {
        net_id: 1,
        pip_id: 50,
        src_node: 1,
        dst_node: 2,
        bvh_node_idx: 0,
        bvh_node_count: 8,
        is_clock_net: false,
        uses_clock_track: false,
        drc_clean: true,
    };
    let route_ok =
        validate_route_segment(&seg).is_ok() && validate_no_pip_short(1, 50, 2, 50).is_err();
    ledger.record(route_ok);
    if !route_ok {
        return Err("routing audit self-test failed".to_string());
    }

    let rp = DfxFrameRegion {
        rp_id: 1,
        base_frame: 200,
        frame_count: 64,
        static_lock_engaged: true,
    };
    let dfx_deny = validate_dfx_frame_write(
        &rp,
        &DfxWriteRequest {
            caller_rp_id: 1,
            target_frame: 199,
            write_len: 4,
            has_matching_pploc: false,
            touches_static_frame: true,
        },
    )
    .is_err();
    ledger.record(!dfx_deny);
    if !dfx_deny {
        return Err("DFX audit self-test failed".to_string());
    }

    let fmt_ok = validate_constraint_or_trace("create_clock -period 5 [get_ports clk]\n", true)
        .is_ok()
        && validate_constraint_or_trace("exec id\n", true).is_err()
        && validate_sdf_delay_ps(12.5).is_ok();
    ledger.record(fmt_ok);
    if !fmt_ok {
        return Err("format DoS audit self-test failed".to_string());
    }

    let solver_ok = validate_bmc_and_miter("eq_check", 64, 128, 16, 4, 4, 2, 2).is_ok()
        && validate_bmc_and_miter("bad", 64, 128, 16, 4, 3, 2, 2).is_err();
    ledger.record(solver_ok);
    if !solver_ok {
        return Err("solver audit self-test failed".to_string());
    }

    let snap = ledger.snapshot();
    println!(
        "self-test OK: total={} allowed={} denied={}",
        snap.total, snap.allowed, snap.denied
    );
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("self-test") => run_self_test(),
        Some("scan-sdc") if args.len() == 3 => {
            let text = fs::read_to_string(&args[2]).map_err(|e| format!("read error: {e}"))?;
            validate_constraint_or_trace(&text, true).map_err(|e| format!("{e:?}"))?;
            println!("scan-sdc OK");
            Ok(())
        }
        _ => Err("usage: elysian-pnr-sta-audit self-test | scan-sdc <path>".to_string()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
