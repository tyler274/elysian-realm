//! Deterministic Zen 5 microbenchmark harness for `elynix-store`.
//! Run with: `cargo +1.100.1 test --release -p elynix-store --test perf_bench -- --ignored --nocapture`

use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::Instant;

use elynix_compat::{Sha256, source_store_path};
use elynix_store::{StoreDb, ValidPathInfo, decode_snapshot, encode_snapshot};

fn median_us(samples: &mut [u128]) -> u128 {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn bench(name: &str, mut f: impl FnMut()) {
    f();
    let mut samples = [0u128; 5];
    for s in &mut samples {
        let t0 = Instant::now();
        f();
        *s = t0.elapsed().as_micros();
    }
    println!(
        "{name}: median={} us (samples={samples:?})",
        median_us(&mut samples)
    );
}

fn build_entries(count: usize) -> Vec<ValidPathInfo> {
    let mut paths: Vec<String> = Vec::with_capacity(count);
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let h = Sha256::digest(format!("elynix-store-bench-{i}").as_bytes());
        let p = source_store_path("/nix/store", &format!("pkg-{i:04}-1.0"), &h)
            .expect("source_store_path")
            .to_full_path();
        let mut refs = BTreeSet::new();
        if i >= 1 {
            refs.insert(paths[i - 1].clone());
        }
        if i >= 4 {
            refs.insert(paths[i - 4].clone());
        }
        paths.push(p.clone());
        entries.push(ValidPathInfo {
            path: p,
            deriver: None,
            nar_hash: h,
            nar_size: (i as u64 + 1) * 4096,
            registration_time: 1_700_000_000 + i as u64,
            references: refs,
            ultimate: true,
            sigs: vec![format!("cache.elysia.org:sig-{i}")],
            ca: None,
        });
    }
    entries
}

#[test]
#[ignore = "Zen 5 performance benchmark; run explicitly in --release"]
fn bench_elynix_store_db() {
    let entries = build_entries(500);
    let mut db = StoreDb::default();
    for e in &entries {
        db.register_valid_path(e.clone()).expect("register");
    }
    let snapshot = encode_snapshot(&db);
    let lookup_keys: Vec<String> = entries.iter().map(|e| e.path.clone()).collect();
    println!("workload: entries=500 snapshot_bytes={}", snapshot.len());

    bench("store_db_register_500_x10", || {
        for _ in 0..10 {
            let mut local = StoreDb::default();
            for e in &entries {
                local.register_valid_path(e.clone()).expect("register");
            }
            black_box(local.len());
        }
    });

    bench("store_db_lookup_500_x200", || {
        let mut hits = 0usize;
        for _ in 0..200 {
            for k in &lookup_keys {
                if db.query_path_info(black_box(k.as_str())).is_some() {
                    hits += 1;
                }
            }
        }
        black_box(hits);
    });

    bench("store_db_encode_snapshot_500_x50", || {
        for _ in 0..50 {
            let bytes = encode_snapshot(black_box(&db));
            black_box(bytes.len());
        }
    });

    bench("store_db_decode_snapshot_500_x20", || {
        for _ in 0..20 {
            let decoded = decode_snapshot(black_box(&snapshot)).expect("decode");
            black_box(decoded.len());
        }
    });
}
