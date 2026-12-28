//! CLI entrypoint for `elysian-vmm-parity` audit and Zen 5 release benchmarks (`M46.6`).

#![forbid(unsafe_code)]

use std::env;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use elysian_vmm::backend::{VmmConfig, render_manifest};
use elysian_vmm::{ElysianVmm, RpcCommand};
use elysian_vmm_parity::VmmParitySubsystem;
use elysian_vmm_parity::audit::{AuditStatus, evaluate_m46_audit};
use elysian_vmm_parity::gfx::GfxCapset;
use elysian_vmm_parity::xhci::TrbDesc;

fn bench_op<F: FnMut(u64)>(name: &str, iters: u64, mut f: F) {
    let start = Instant::now();
    for i in 0..iters {
        f(i);
    }
    let elapsed_ns = start.elapsed().as_nanos() as u64;
    let ns_per_op = elapsed_ns as f64 / iters as f64;
    let ops_per_sec = if elapsed_ns == 0 {
        0.0
    } else {
        (iters as f64) * 1_000_000_000.0 / elapsed_ns as f64
    };
    println!(
        "{{\"bench\":\"{name}\",\"iters\":{iters},\"total_ns\":{elapsed_ns},\"ns_per_op\":{ns_per_op:.2},\"ops_per_sec\":{ops_per_sec:.0}}}"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let run_audit = args.is_empty() || args.iter().any(|a| a == "--audit");
    let run_bench = args.iter().any(|a| a == "--bench");

    for a in &args {
        if a != "--audit" && a != "--bench" {
            eprintln!("usage: elysian-vmm-parity [--audit] [--bench]");
            return ExitCode::from(2);
        }
    }

    let cfg = VmmConfig::default();
    let mut vmm = match ElysianVmm::new(cfg.clone(), 42, 4, None) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("elysian-vmm-parity: init failed ({err:?})");
            return ExitCode::from(1);
        }
    };
    let mut parity = VmmParitySubsystem::default();

    if run_audit {
        let report = evaluate_m46_audit(&vmm, &parity);
        for p in &report.points {
            let status = match p.status {
                AuditStatus::Pass => "PASS",
                AuditStatus::DeferredHardware => "DEFERRED_HARDWARE",
                AuditStatus::Fail => "FAIL",
            };
            println!("[{status}] {} {} ({})", p.id, p.title, p.note);
        }
        if !report.passed_model_checks() {
            return ExitCode::from(1);
        }
    }

    if run_bench {
        let iters = 200_000u64;
        bench_op("vmm_manifest_render", 50_000, |_| {
            let out = render_manifest(black_box(&cfg)).unwrap();
            black_box(out.len());
        });
        bench_op("vmm_rpc_status_dispatch", 100_000, |_| {
            let r = vmm.dispatch_rpc_command(black_box(RpcCommand::Status));
            black_box(r.ok);
        });
        let _ = parity
            .gfx
            .create_resource(1, GfxCapset::Virgl2d as u32, 1920, 1080, 4);
        bench_op("gfx_submit_command", iters, |_| {
            let r = parity.gfx.submit_command(black_box(1), black_box(256));
            black_box(r.is_ok());
        });
        let _ = parity.xhci.enable_slot(1);
        let mut expected_cycle = true;
        let mut step = 0usize;
        bench_op("xhci_submit_trb", iters, |_| {
            let trb = TrbDesc {
                dma_addr: 0x1000,
                len: 512,
                cycle: expected_cycle,
            };
            let r = parity.xhci.submit_trb(1, black_box(trb), 16 * 1024 * 1024);
            black_box(r.is_ok());
            step += 1;
            if step == elysian_vmm_parity::MAX_TRB_RING_LEN {
                step = 0;
                expected_cycle = !expected_cycle;
            }
        });
        bench_op("pflash_smm_write_gate", iters, |_| {
            let r = parity
                .pflash
                .write(black_box(0), black_box(4096), black_box(true));
            black_box(r.is_ok());
        });
        parity.lock_pflash();
        bench_op("pflash_locked_tamper_deny", iters, |_| {
            let r = parity
                .pflash
                .write(black_box(0), black_box(4096), black_box(true));
            black_box(r.is_err());
        });
    }

    ExitCode::SUCCESS
}
