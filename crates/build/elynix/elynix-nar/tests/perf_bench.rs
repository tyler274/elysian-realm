//! Deterministic Zen 5 microbenchmark harness for `elynix-nar` and `elynix-compat`.
//! Run with: `cargo +1.100.1 test --release -p elynix-nar --test perf_bench -- --ignored --nocapture`

use std::hint::black_box;
use std::time::Instant;

use elynix_compat::{Sha256, StorePath, source_store_path};
use elynix_nar::{DirEntry, NarNode, decode_nar, encode_nar, hash_nar_node};

fn median_us(samples: &mut [u128]) -> u128 {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn bench(name: &str, mut f: impl FnMut()) {
    // One warmup run to populate caches and branch predictors.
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

fn build_synthetic_tree(dirs: usize, files_per_dir: usize, file_size: usize) -> NarNode {
    let mut root_entries = Vec::with_capacity(dirs);
    for d in 0..dirs {
        let mut children = Vec::with_capacity(files_per_dir);
        for f in 0..files_per_dir {
            let mut contents = Vec::with_capacity(file_size);
            for i in 0..file_size {
                contents.push(((d * 31 + f * 17 + i) & 0xff) as u8);
            }
            children.push(DirEntry {
                name: format!("file-{f:03}.bin").into_bytes(),
                node: NarNode::Regular {
                    executable: (f % 4) == 0,
                    contents,
                },
            });
        }
        root_entries.push(DirEntry {
            name: format!("dir-{d:03}").into_bytes(),
            node: NarNode::Directory { entries: children },
        });
    }
    NarNode::Directory {
        entries: root_entries,
    }
}

#[test]
#[ignore = "Zen 5 performance benchmark; run explicitly in --release"]
fn bench_elynix_nar_and_compat() {
    // 20 dirs x 25 files x 2 KiB = 500 files, ~1 MiB payload.
    let tree = build_synthetic_tree(20, 25, 2048);
    let encoded = encode_nar(&tree).expect("encode_nar must succeed");
    let expected_stats = hash_nar_node(&tree).expect("hash_nar_node must succeed");
    assert_eq!(expected_stats.byte_len as usize, encoded.len());

    let big_buf: Vec<u8> = (0..(4 * 1024 * 1024))
        .map(|i| ((i * 131 + 7) & 0xff) as u8)
        .collect();
    let sample_hash = Sha256::digest(b"elynix-perf-sample");
    let sample_path = source_store_path("/nix/store", "elysia-toolchain-1.0.0", &sample_hash)
        .expect("source_store_path must succeed")
        .to_full_path();

    println!(
        "workload: tree_files=500 encoded_bytes={} sample_path={sample_path}",
        encoded.len()
    );

    bench("nar_encode_500f_1m_x20", || {
        for _ in 0..20 {
            let out = encode_nar(black_box(&tree)).expect("encode");
            black_box(out.len());
        }
    });

    bench("nar_hash_500f_1m_x20", || {
        for _ in 0..20 {
            let stats = hash_nar_node(black_box(&tree)).expect("hash");
            black_box(stats.sha256);
        }
    });

    bench("nar_decode_500f_1m_x20", || {
        for _ in 0..20 {
            let node = decode_nar(black_box(&encoded)).expect("decode");
            black_box(node);
        }
    });

    bench("sha256_4m_x10", || {
        for _ in 0..10 {
            let d = Sha256::digest(black_box(&big_buf));
            black_box(d);
        }
    });

    bench("store_path_parse_x50k", || {
        for _ in 0..50_000 {
            let sp = StorePath::parse(black_box(&sample_path)).expect("parse");
            black_box(sp.hash_part().len());
        }
    });

    bench("store_path_derive_source_x20k", || {
        for _ in 0..20_000 {
            let sp = source_store_path(
                black_box("/nix/store"),
                black_box("elysia-toolchain-1.0.0"),
                black_box(&sample_hash),
            )
            .expect("source_store_path");
            black_box(sp.hash_part().len());
        }
    });
}
