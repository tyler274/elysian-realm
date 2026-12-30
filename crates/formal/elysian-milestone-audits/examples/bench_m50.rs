//! Zen 5 `--release` differential microbenchmark driver for Milestone `M50`
//! (`DAB-3420`, `M50.7`).

use std::hint::black_box;
use std::time::Instant;

use elysian_aarch64_model::exception::ExceptionLevel;
use elysian_aarch64_model::mmu::{
    Granule, MemAccess, Stage1Pte, TranslationConfig, translate_stage1,
};
use elysian_antt_bridge::{parse_show_output, validate_isolated_cache_dir};
use elysian_rattle_target::{aarch64_elysia_target, validate_target_spec, x86_64_elysia_target};
use elysian_uefi_model::tpm::sha256;
use elysian_x86_model_oracle::validate_confined_path;

fn read_vm_hwm_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|n| n.parse().ok())
        })
        .unwrap_or(0)
}

fn bench_ns<F: FnMut()>(iters: u64, mut f: F) -> (f64, f64) {
    let t_cold = Instant::now();
    f();
    let cold_ns = t_cold.elapsed().as_nanos() as f64;
    let t_warm = Instant::now();
    for _ in 0..iters {
        f();
    }
    let warm_ns = (t_warm.elapsed().as_nanos() as f64) / (iters as f64);
    (cold_ns, warm_ns)
}

fn main() {
    let iters: u64 = 100_000;
    let x86_tgt = x86_64_elysia_target();
    let aa64_tgt = aarch64_elysia_target();
    let sample_show = "theorem ok\naxioms: propext, Quot.sound\n";
    let payload = [0x5Au8; 64];
    let cfg = TranslationConfig {
        granule: Granule::G4K,
        t0sz: 16,
        t1sz: 16,
        pa_bits: 48,
        wxn: true,
        pan: false,
        asid: 1,
        vmid: 1,
        ttbr0_el1: 0x0010_0000,
        ttbr1_el1: 0x0020_0000,
        vttbr_el2: 0x0030_0000,
    };
    let pte = Stage1Pte {
        valid: true,
        output_addr: 0x0010_0000,
        user: false,
        writable: false,
        uxn: true,
        pxn: false,
        af: true,
        attr_idx: 0,
    };

    let (c1, w1) = bench_ns(iters, || {
        let _ = black_box(validate_isolated_cache_dir(
            "/agents/elysian/host/cache/antt",
        ));
    });
    let (c2, w2) = bench_ns(iters, || {
        let _ = black_box(parse_show_output(sample_show));
    });
    let (c3, w3) = bench_ns(iters, || {
        let _ = black_box(validate_target_spec(&x86_tgt));
    });
    let (c4, w4) = bench_ns(iters, || {
        let _ = black_box(validate_target_spec(&aa64_tgt));
    });
    let (c5, w5) = bench_ns(iters, || {
        let _ = black_box(validate_confined_path(
            "/agents/elysian/host/tmp/kernel.bin",
        ));
    });
    let (c6, w6) = bench_ns(iters, || {
        let _ = black_box(translate_stage1(
            &cfg,
            0x1000,
            ExceptionLevel::El1,
            MemAccess::Execute,
            &pte,
        ));
    });
    let (c7, w7) = bench_ns(iters, || {
        let _ = black_box(sha256(&payload));
    });

    println!("iters={iters}");
    println!("antt_validate_cache_dir: cold_ns={c1:.2} warm_ns={w1:.2}");
    println!("antt_parse_show_output: cold_ns={c2:.2} warm_ns={w2:.2}");
    println!("rattle_validate_x86_target: cold_ns={c3:.2} warm_ns={w3:.2}");
    println!("rattle_validate_aa64_target: cold_ns={c4:.2} warm_ns={w4:.2}");
    println!("x86_model_validate_path: cold_ns={c5:.2} warm_ns={w5:.2}");
    println!("aarch64_translate_stage1: cold_ns={c6:.2} warm_ns={w6:.2}");
    println!("uefi_model_sha256_64b: cold_ns={c7:.2} warm_ns={w7:.2}");
    println!("vm_hwm_kib={}", read_vm_hwm_kib());
}
