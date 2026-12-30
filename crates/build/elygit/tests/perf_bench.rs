// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reproducible `--release` micro/workflow benchmarks for `elygit` and `elygit-core`.
//!
//! Run with:
//! `cargo test --locked --release -p elygit --test perf_bench -- --ignored --nocapture`

use elygit::repo::{
    OwnedIndexEntry, OwnedTreeEntry, Repository, decode_tree, encode_tree, format_commit_unsigned,
    hash_object,
};
use elygit::zlib::{adler32, zlib_compress_stored, zlib_decompress};
use elygit_core::fsck::{EntryMode, validate_repo_path};
use elygit_core::object::{HashAlgo, ObjectId, ObjectKind};
use elygit_core::pack_index::{
    MAX_DELTA_DEPTH, MAX_DELTA_EXPANDED_BYTES, PackEntryKind, validate_pack_delta_chains,
};
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("elygit-perf-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "Zen 5 performance benchmark; run explicitly with --release -- --ignored --nocapture"]
fn bench_elygit_hot_paths() {
    // 1. Adler-32 over 4 MiB payload (10x).
    let payload_4m: Vec<u8> = (0..(4 * 1024 * 1024))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let t = Instant::now();
    let mut acc = 0u32;
    for _ in 0..10 {
        acc ^= adler32(black_box(&payload_4m));
    }
    let adler_us = t.elapsed().as_micros();
    println!("adler32_4m_x10_us={adler_us} acc={acc:#x}");

    // 2. Stored zlib roundtrip over 1 MiB payload (10x).
    let payload_1m = &payload_4m[..1024 * 1024];
    let t = Instant::now();
    let mut zlen = 0usize;
    for _ in 0..10 {
        let z = zlib_compress_stored(black_box(payload_1m));
        zlen = z.len();
        let out = zlib_decompress(black_box(&z)).expect("decompress stored");
        assert_eq!(out.len(), payload_1m.len());
    }
    let zstored_us = t.elapsed().as_micros();
    println!("zlib_stored_rt_1m_x10_us={zstored_us} zlen={zlen}");

    // 3. Dynamic/fixed Huffman zlib decompress (real git-compressed 128 KiB source blob, 20x).
    let tmp = TempDir::new("huff");
    let mut source_128k = String::with_capacity(128 * 1024);
    for i in 0..2048 {
        source_128k.push_str(&format!(
            "fn helper_{i}(x: u64) -> u64 {{ x.wrapping_mul(6364136223846793005).wrapping_add({i}) }}\n"
        ));
    }
    let src_bytes = source_128k.as_bytes();
    let git_ok = Command::new("git")
        .arg("init")
        .arg("-q")
        .arg(&tmp.0)
        .status()
        .is_ok_and(|s| s.success());
    if git_ok {
        let src_path = tmp.0.join("sample.rs");
        fs::write(&src_path, src_bytes).expect("write sample");
        let oid_out = Command::new("git")
            .arg("-C")
            .arg(&tmp.0)
            .args(["hash-object", "-w", "sample.rs"])
            .output()
            .expect("git hash-object");
        assert!(oid_out.status.success());
        let hex = String::from_utf8(oid_out.stdout)
            .expect("utf8")
            .trim()
            .to_owned();
        let loose_path = tmp.0.join(".git/objects").join(&hex[..2]).join(&hex[2..]);
        let compressed = fs::read(loose_path).expect("read loose git object");
        let t = Instant::now();
        let mut out_len = 0usize;
        for _ in 0..20 {
            let dec = zlib_decompress(black_box(&compressed)).expect("decompress git object");
            out_len = dec.len();
        }
        let huff_us = t.elapsed().as_micros();
        println!(
            "zlib_huff_decomp_git_x20_us={huff_us} comp_len={} out_len={out_len}",
            compressed.len()
        );
    }

    // 4. Pack delta-chain validator (4,096 entries, depth-16 chains, 200x).
    let mut entries = Vec::with_capacity(4096);
    for i in 0..4096 {
        if i % 16 == 0 {
            entries.push(PackEntryKind::Full { size: 4096 });
        } else {
            entries.push(PackEntryKind::Delta {
                base_index: i - 1,
                delta_size: 128,
                result_size: 4096 + (i % 16) as u64 * 16,
            });
        }
    }
    let t = Instant::now();
    for _ in 0..200 {
        validate_pack_delta_chains(
            black_box(&entries),
            MAX_DELTA_DEPTH,
            MAX_DELTA_EXPANDED_BYTES,
        )
        .expect("valid pack");
    }
    let pack_us = t.elapsed().as_micros();
    println!("pack_delta_validate_4096_x200_us={pack_us}");

    // 5. fsck path validation (500 realistic ASCII repo paths, 100x).
    let paths: Vec<Vec<u8>> = (0..500)
        .map(|i| format!("crates/mod_{:02}/src/file_{i:04}.rs", i % 50).into_bytes())
        .collect();
    let t = Instant::now();
    for _ in 0..100 {
        for p in &paths {
            validate_repo_path(black_box(p)).expect("valid path");
        }
    }
    let fsck_us = t.elapsed().as_micros();
    println!("fsck_validate_500paths_x100_us={fsck_us}");

    // 6. ObjectId::to_hex_string (100,000x).
    let oid = ObjectId::Sha1([0xab; 20]);
    let t = Instant::now();
    let mut hex_bytes = 0usize;
    for _ in 0..100_000 {
        hex_bytes += black_box(oid).to_hex_string().len();
    }
    let hex_us = t.elapsed().as_micros();
    println!("oid_to_hex_x100k_us={hex_us} hex_bytes={hex_bytes}");

    // 7. encode_tree + decode_tree (500 entries, 100x).
    let tree_entries: Vec<OwnedTreeEntry> = (0..500)
        .map(|i| OwnedTreeEntry {
            mode: if i % 10 == 0 {
                EntryMode::Tree
            } else {
                EntryMode::Blob
            },
            name: format!("entry_{i:04}.rs").into_bytes(),
            oid: ObjectId::Sha1([(i & 0xff) as u8; 20]),
        })
        .collect();
    let t = Instant::now();
    let mut tree_len = 0usize;
    for _ in 0..100 {
        let enc = encode_tree(black_box(tree_entries.clone())).expect("encode tree");
        tree_len = enc.len();
        let dec = decode_tree(HashAlgo::Sha1, black_box(&enc)).expect("decode tree");
        assert_eq!(dec.len(), 500);
    }
    let tree_us = t.elapsed().as_micros();
    println!("tree_enc_dec_500_x100_us={tree_us} tree_len={tree_len}");

    // 8. hash_object (500 x 16 KiB blobs).
    let blob_16k = &payload_4m[..16 * 1024];
    let t = Instant::now();
    let mut hash_len = 0usize;
    for _ in 0..500 {
        let (h_oid, frame) = hash_object(HashAlgo::Sha1, ObjectKind::Blob, black_box(blob_16k));
        hash_len += frame.len() + usize::from(h_oid.is_zero());
    }
    let hash_us = t.elapsed().as_micros();
    println!("hash_object_16k_x500_us={hash_us} hash_len={hash_len}");

    // 9. Full Repository workflow: write 500 x 16 KiB blobs + write_index + read_index + write_tree_from_index (50 dirs) + commit.
    let repo_dir = TempDir::new("repo");
    let repo = Repository::init(&repo_dir.0, HashAlgo::Sha1, false, "main").expect("init");
    let mut idx_entries = Vec::with_capacity(500);
    let t_write = Instant::now();
    for (i, p) in paths.iter().enumerate() {
        let mut blob = blob_16k.to_vec();
        blob[0] = (i & 0xff) as u8;
        blob[1] = ((i >> 8) & 0xff) as u8;
        let b_oid = repo
            .write_object(ObjectKind::Blob, &blob)
            .expect("write blob");
        idx_entries.push(OwnedIndexEntry {
            path: p.clone(),
            mode: EntryMode::Blob,
            stage: 0,
            oid: b_oid,
            size: blob.len() as u32,
        });
    }
    let repo_write_us = t_write.elapsed().as_micros();

    let t_read = Instant::now();
    for e in &idx_entries {
        let (kind, data) = repo.read_object(e.oid).expect("read blob");
        assert_eq!(kind, ObjectKind::Blob);
        assert_eq!(data.len(), blob_16k.len());
    }
    let repo_read_us = t_read.elapsed().as_micros();

    let t_idx = Instant::now();
    for _ in 0..20 {
        repo.write_index(idx_entries.clone()).expect("write index");
        let loaded = repo.read_index().expect("read index");
        assert_eq!(loaded.len(), 500);
    }
    let repo_idx_us = t_idx.elapsed().as_micros();

    let t_wt = Instant::now();
    let root_tree = repo.write_tree_from_index().expect("write tree");
    let repo_wt_us = t_wt.elapsed().as_micros();

    let t_fmt = Instant::now();
    let mut cbytes = 0usize;
    for _ in 0..50_000 {
        let c = format_commit_unsigned(
            root_tree,
            &[oid],
            "Bench <b@example.org> 1700000000 +0000",
            "Bench <b@example.org> 1700000000 +0000",
            "bench commit",
        );
        cbytes += c.len();
    }
    let fmt_commit_us = t_fmt.elapsed().as_micros();
    println!(
        "repo_write_500x16k_us={repo_write_us} repo_read_500x16k_us={repo_read_us} repo_index_rt_x20_us={repo_idx_us} repo_write_tree_500_50dirs_us={repo_wt_us} fmt_commit_x50k_us={fmt_commit_us} cbytes={cbytes}"
    );
}
