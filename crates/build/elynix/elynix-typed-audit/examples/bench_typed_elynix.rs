//! Real Zen 5 `--release` evaluation benchmark across all four `elynix` frontends.

use std::collections::BTreeMap;
use std::time::Instant;

use elynix_compat::{Sha256, encode_hex};
use elynix_dep::{analyze_source, lower_checked_to_drvs};
use elynix_drv::{DrvOutput, to_aterm};
use elynix_eval::eval_to_json;
use elynix_hs::{
    SCHEMA_ID, default_fixtures, emit_typed_module_json, json_escape, parse_typed_module_json,
    probe_ghc,
};
use elynix_rs_dsl::{Drv, Elysia, MitOrApache2, X86_64, ZeroIfd};
use elynix_typed_ir::{
    LicenseTag, PolicyConstraint, TargetTriple, TypedDrv, TypedModule, lower_module,
};

fn read_vm_hwm_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    encode_hex(&h.finalize())
}

fn bench_frontend<F: Fn() -> String>(label: &str, iters: usize, f: F) {
    let t_cold = Instant::now();
    let sample = f();
    let cold_us = t_cold.elapsed().as_nanos() as f64 / 1_000.0;
    let digest = sha256_hex(&sample);

    let t_warm = Instant::now();
    for _ in 0..iters {
        let out = f();
        std::hint::black_box(out);
    }
    let warm_us = t_warm.elapsed().as_nanos() as f64 / (iters as f64 * 1_000.0);
    let rss_kib = read_vm_hwm_kib().unwrap_or(0);
    println!(
        "{label}: cold_us={cold_us:.2} warm_us={warm_us:.2} aterm_bytes={} vm_hwm_kib={rss_kib} sha256={}",
        sample.len(),
        &digest[..16]
    );
}

fn main() {
    let fix = &default_fixtures()[0];
    let iters = 2000usize;
    let nix_src = format!(
        "{{ schema = \"{SCHEMA_ID}\"; name = \"{}\"; derivations = [ {{ name = \"{}\"; builder = \"{}\"; target = \"x86_64-elysia\"; license = \"MIT OR Apache-2.0\"; args = [ \"-c\" \"echo hello\" ]; outputs = [ {{ name = \"out\"; path = \"{}\"; hash_algo = \"\"; hash = \"\"; }} ]; inputs = []; env = {{ \"Z_FLAG\" = \"last\"; \"A_FLAG\" = \"first\"; }}; caps = 0; pci = []; }} ]; }}",
        json_escape(fix.id),
        json_escape(fix.name),
        json_escape(fix.builder),
        json_escape(fix.out_path),
    );
    let dep_src = format!(
        "module Oracle where\ndrv = {{\n  name = \"{}\",\n  builder = \"{}\",\n  target = \"x86_64-elysia\",\n  license = \"MIT OR Apache-2.0\",\n  out = \"{}\",\n  args = [\"-c\", \"echo hello\"],\n  env = {{ Z_FLAG = \"last\", A_FLAG = \"first\" }}\n}}\n",
        json_escape(fix.name),
        json_escape(fix.builder),
        json_escape(fix.out_path),
    );

    println!("fixture={} iters={iters}", fix.id);
    println!("mode2_ghc={:?}", probe_ghc(None));

    bench_frontend("elynix-lang/eval", iters, || {
        let json = eval_to_json(&nix_src).expect("nix eval");
        let module = parse_typed_module_json(&json).expect("parse nix json");
        let lowered = lower_module(&module).expect("lower nix");
        to_aterm(lowered.get(fix.name).expect("drv"))
    });

    bench_frontend("elynix-rs-dsl", iters, || {
        let mut drv = Drv::<X86_64, Elysia, MitOrApache2, ZeroIfd>::new(fix.name, fix.builder)
            .output("out", fix.out_path);
        for &arg in fix.args {
            drv = drv.arg(arg);
        }
        for &(k, v) in fix.env {
            drv = drv.env(k, v);
        }
        to_aterm(&drv.lower_zero_ifd().expect("rs-dsl lower"))
    });

    bench_frontend("elynix-dep", iters, || {
        let checked = analyze_source(&dep_src).expect("dep analyze");
        let lowered =
            lower_checked_to_drvs(&checked, PolicyConstraint::default()).expect("dep lower");
        to_aterm(lowered.get(fix.name).expect("drv"))
    });

    bench_frontend("elynix-hs(json)", iters, || {
        let mut env = BTreeMap::new();
        for &(k, v) in fix.env {
            env.insert(k.to_owned(), v.to_owned());
        }
        let module = TypedModule {
            name: fix.id.to_owned(),
            derivations: vec![TypedDrv {
                name: fix.name.to_owned(),
                builder: fix.builder.to_owned(),
                target: TargetTriple::X86_64Elysia,
                license: LicenseTag::MitOrApache2,
                args: fix.args.iter().map(|s| (*s).to_owned()).collect(),
                outputs: vec![DrvOutput {
                    name: "out".to_owned(),
                    path: fix.out_path.to_owned(),
                    hash_algo: String::new(),
                    hash: String::new(),
                }],
                inputs: Vec::new(),
                env,
                requested_caps: 0,
                pci_devices: Vec::new(),
            }],
            policy: PolicyConstraint::default(),
        };
        let wire = emit_typed_module_json(&module).expect("emit hs json");
        let parsed = parse_typed_module_json(&wire).expect("parse hs json");
        let lowered = lower_module(&parsed).expect("lower hs module");
        to_aterm(lowered.get(fix.name).expect("drv"))
    });
}
