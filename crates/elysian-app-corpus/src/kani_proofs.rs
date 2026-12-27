// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-assumption Kani harnesses for `elysian-app-corpus`.

use crate::latch::{MAX_CORPUS_EPOCH, pack_corpus_latch, unpack_corpus_latch};
use crate::manifest::{
    MAX_CORPUS_APPS, MAX_DISK_MIB, MAX_RSS_MIB, MAX_TIMEOUT_SECS, SandboxLimits,
    validate_manifest_count, validate_sandbox_limits,
};
use crate::scorecard::{
    CorpusRunStatus, FULL_PASS_BPS, UxPerfScorecard, check_scorecard_non_regression,
    resolve_corpus_status, validate_scorecard,
};

#[kani::proof]
fn kani_corpus_latch_roundtrip() {
    let faulted: bool = kani::any();
    let epoch: u64 = kani::any();
    let clamped = if epoch > MAX_CORPUS_EPOCH {
        MAX_CORPUS_EPOCH
    } else {
        epoch
    };
    let word = pack_corpus_latch(faulted, epoch);
    let (f2, e2) = unpack_corpus_latch(word);
    assert_eq!(f2, faulted);
    assert_eq!(e2, clamped);
}

#[kani::proof]
fn kani_sandbox_limits_fail_closed() {
    let limits = SandboxLimits {
        max_rss_mib: kani::any(),
        max_timeout_secs: kani::any(),
        max_disk_mib: kani::any(),
        network_enabled: kani::any(),
        read_only_cache: kani::any(),
    };
    if validate_sandbox_limits(limits).is_ok() {
        assert!(!limits.network_enabled);
        assert!(limits.read_only_cache);
        assert!(limits.max_rss_mib > 0 && limits.max_rss_mib <= MAX_RSS_MIB);
        assert!(limits.max_timeout_secs > 0 && limits.max_timeout_secs <= MAX_TIMEOUT_SECS);
        assert!(limits.max_disk_mib > 0 && limits.max_disk_mib <= MAX_DISK_MIB);
    }
    let count: usize = kani::any();
    if validate_manifest_count(count).is_ok() {
        assert!(count > 0 && count <= MAX_CORPUS_APPS);
    }
}

#[kani::proof]
fn kani_scorecard_non_regression() {
    let base = UxPerfScorecard {
        launch_latency_us: kani::any(),
        frametime_p99_us: kani::any(),
        frametime_p99_9_us: kani::any(),
        audio_xruns: kani::any(),
        peak_rss_mib: kani::any(),
        io_throughput_mib_s: kani::any(),
        wayland_pass_bps: kani::any(),
    };
    let cand = UxPerfScorecard {
        launch_latency_us: kani::any(),
        frametime_p99_us: kani::any(),
        frametime_p99_9_us: kani::any(),
        audio_xruns: kani::any(),
        peak_rss_mib: kani::any(),
        io_throughput_mib_s: kani::any(),
        wayland_pass_bps: kani::any(),
    };
    if check_scorecard_non_regression(base, cand).is_ok() {
        assert!(validate_scorecard(base).is_ok());
        assert!(validate_scorecard(cand).is_ok());
        assert!(cand.frametime_p99_9_us >= cand.frametime_p99_us);
        assert!(cand.wayland_pass_bps <= FULL_PASS_BPS);
        assert!(cand.launch_latency_us <= base.launch_latency_us);
        assert!(cand.audio_xruns <= base.audio_xruns);
        assert!(cand.io_throughput_mib_s >= base.io_throughput_mib_s);
    }
    let status = resolve_corpus_status(kani::any(), kani::any(), kani::any(), kani::any());
    assert!(matches!(
        status,
        CorpusRunStatus::Executed
            | CorpusRunStatus::ExternalCacheAbsent
            | CorpusRunStatus::PendingLiveCutover
            | CorpusRunStatus::HardwareBlocked
    ));
}
