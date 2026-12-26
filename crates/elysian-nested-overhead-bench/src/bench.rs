//! Identical pure-safe micro-benchmarks executed on both L0 (host) and L1
//! (nested-SVM sub-host VM) to measure real virtualization overhead.

use core::hint::black_box;
use std::time::Instant;

use crate::stats::{LatencySummary, summarize_samples_ns};

/// Fixed buffer size (`4 KiB` single page) used by page-touch and digest runs.
pub const PAGE_BYTES: usize = 4096;

/// Measures back-to-back `Instant::now()` clocksource read latency.
#[must_use]
pub fn run_instant_now_bench(iters: usize, warmup: usize) -> LatencySummary {
    for _ in 0..warmup {
        let _ = black_box(Instant::now());
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let t1 = black_box(Instant::now());
        samples.push(t1.saturating_duration_since(t0).as_nanos() as u64);
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Measures `std::fs::metadata` syscall + VFS stat latency on `path`.
#[must_use]
pub fn run_stat_bench(path: &str, iters: usize, warmup: usize) -> LatencySummary {
    for _ in 0..warmup {
        let ok = std::fs::metadata(black_box(path)).is_ok();
        let _ = black_box(ok);
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let len = std::fs::metadata(black_box(path))
            .map(|m| m.len())
            .unwrap_or(0);
        samples.push(t0.elapsed().as_nanos() as u64);
        let _ = black_box(len);
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Measures allocating, touching, hashing, and freeing a 4 KiB heap page.
#[must_use]
pub fn run_alloc_touch_4k_bench(iters: usize, warmup: usize) -> LatencySummary {
    let run_once = || {
        let mut buf = vec![0u8; PAGE_BYTES];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(5);
        }
        black_box(buf[0] ^ buf[PAGE_BYTES - 1])
    };
    for _ in 0..warmup {
        let _ = run_once();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let _ = run_once();
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

/// Deterministic pure-CPU FNV-1a digest over a 4 KiB buffer.
#[must_use]
pub fn fnv1a_4k(buf: &[u8; PAGE_BYTES]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in buf {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Measures pure-CPU FNV-1a throughput over a 4 KiB buffer (baseline with zero
/// intentional VM exits).
#[must_use]
pub fn run_compute_fnv4k_bench(iters: usize, warmup: usize) -> LatencySummary {
    let mut buf = [0u8; PAGE_BYTES];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29).wrapping_add(11);
    }
    for _ in 0..warmup {
        let _ = black_box(fnv1a_4k(black_box(&buf)));
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let _ = black_box(fnv1a_4k(black_box(&buf)));
        samples.push(t0.elapsed().as_nanos() as u64);
    }
    summarize_samples_ns(&samples).expect("iters > 0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmarks_execute_and_stay_deterministic() {
        assert_eq!(run_instant_now_bench(8, 2).count, 8);
        #[cfg(not(miri))]
        assert_eq!(run_stat_bench(".", 8, 2).count, 8);
        assert_eq!(run_alloc_touch_4k_bench(8, 2).count, 8);
        assert_eq!(run_compute_fnv4k_bench(8, 2).count, 8);
    }
}
