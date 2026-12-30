// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for `elysian-app-corpus`.

use elysian_app_corpus::CorpusError;
use elysian_app_corpus::latch::{AtomicCorpusLatch, pack_corpus_latch, unpack_corpus_latch};
use elysian_app_corpus::manifest::{
    APP_CORPUS_SCHEMA_VERSION, CORPUS_CACHE_PREFIX, CorpusEntrySpec, LicenseClass, MAX_CORPUS_APPS,
    MAX_DISK_MIB, MAX_RSS_MIB, MAX_TIMEOUT_SECS, OsAbi, SandboxLimits, is_confined_corpus_path,
    is_valid_app_id, is_valid_sha256_hex, validate_corpus_entry, validate_manifest_count,
};
use elysian_app_corpus::scorecard::{
    CorpusRunStatus, FULL_PASS_BPS, UxPerfScorecard, aggregate_scorecards,
    check_scorecard_non_regression, resolve_corpus_status, validate_scorecard,
};

const VALID_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn valid_limits() -> SandboxLimits {
    SandboxLimits {
        max_rss_mib: 4096,
        max_timeout_secs: 300,
        max_disk_mib: 8192,
        network_enabled: false,
        read_only_cache: true,
    }
}

fn valid_entry<'a>() -> CorpusEntrySpec<'a> {
    CorpusEntrySpec {
        schema_version: APP_CORPUS_SCHEMA_VERSION,
        app_id: "sample-app-1",
        os_abi: OsAbi::WinPe64,
        license: LicenseClass::ExternalBlackBox,
        sha256_hex: VALID_SHA,
        cache_path: "/agents/elysian/host/cache/app-corpus/win-pe64/sample.bin",
        is_symlink: false,
        limits: valid_limits(),
    }
}

#[test]
fn manifest_validation_and_sandbox_confinement() {
    assert_eq!(OsAbi::LinuxElf.as_str(), "linux-elf");
    assert_eq!(OsAbi::WinPe64.as_str(), "win-pe64");
    assert_eq!(OsAbi::MacosMacho.as_str(), "macos-macho");
    assert!(validate_corpus_entry(valid_entry()).is_ok());

    let mut bad = valid_entry();
    bad.schema_version = 2;
    assert_eq!(
        validate_corpus_entry(bad),
        Err(CorpusError::UnsupportedSchemaVersion)
    );

    let mut bad = valid_entry();
    bad.app_id = "-bad";
    assert_eq!(validate_corpus_entry(bad), Err(CorpusError::InvalidAppId));
    assert!(!is_valid_app_id("a..b"));
    assert!(!is_valid_app_id("UPPER"));

    let mut bad = valid_entry();
    bad.sha256_hex = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
    assert_eq!(validate_corpus_entry(bad), Err(CorpusError::InvalidSha256));
    assert!(!is_valid_sha256_hex("deadbeef"));

    let mut bad = valid_entry();
    bad.license = LicenseClass::ForbiddenInTree;
    assert_eq!(
        validate_corpus_entry(bad),
        Err(CorpusError::LicenseRejected)
    );

    let mut bad = valid_entry();
    bad.is_symlink = true;
    assert_eq!(
        validate_corpus_entry(bad),
        Err(CorpusError::SymlinkForbidden)
    );

    assert!(!is_confined_corpus_path(CORPUS_CACHE_PREFIX));
    assert!(!is_confined_corpus_path(
        "/agents/elysian/host/cache/app-corpus-evil/a"
    ));
    assert!(!is_confined_corpus_path(
        "/agents/elysian/host/cache/app-corpus//a"
    ));
    assert!(!is_confined_corpus_path(
        "/agents/elysian/host/cache/app-corpus/./a"
    ));
    assert!(!is_confined_corpus_path(
        "/agents/elysian/host/cache/app-corpus/a/."
    ));
    assert!(!is_confined_corpus_path(
        "/agents/elysian/host/cache/app-corpus/../rpool/a"
    ));
    assert!(!is_confined_corpus_path(
        "/agents/elysian/host/cache/app-corpus/a\x7fb"
    ));

    let mut bad = valid_entry();
    bad.limits.network_enabled = true;
    assert_eq!(
        validate_corpus_entry(bad),
        Err(CorpusError::SandboxPolicyViolation)
    );

    let mut bad = valid_entry();
    bad.limits.read_only_cache = false;
    assert_eq!(
        validate_corpus_entry(bad),
        Err(CorpusError::SandboxPolicyViolation)
    );

    let mut bad = valid_entry();
    bad.limits.max_rss_mib = MAX_RSS_MIB + 1;
    assert_eq!(
        validate_corpus_entry(bad),
        Err(CorpusError::InvalidResourceCap)
    );
    let mut bad = valid_entry();
    bad.limits.max_timeout_secs = MAX_TIMEOUT_SECS + 1;
    assert_eq!(
        validate_corpus_entry(bad),
        Err(CorpusError::InvalidResourceCap)
    );
    let mut bad = valid_entry();
    bad.limits.max_disk_mib = MAX_DISK_MIB + 1;
    assert_eq!(
        validate_corpus_entry(bad),
        Err(CorpusError::InvalidResourceCap)
    );
    assert!(validate_manifest_count(1).is_ok());
    assert!(validate_manifest_count(MAX_CORPUS_APPS).is_ok());
    assert!(validate_manifest_count(0).is_err());
    assert!(validate_manifest_count(MAX_CORPUS_APPS + 1).is_err());
}

#[test]
fn scorecard_aggregation_status_and_latch() {
    let base = UxPerfScorecard {
        launch_latency_us: 250_000,
        frametime_p99_us: 8_300,
        frametime_p99_9_us: 12_000,
        audio_xruns: 0,
        peak_rss_mib: 1024,
        io_throughput_mib_s: 500,
        wayland_pass_bps: FULL_PASS_BPS,
    };
    let better = UxPerfScorecard {
        launch_latency_us: 200_000,
        frametime_p99_us: 8_000,
        frametime_p99_9_us: 11_000,
        audio_xruns: 0,
        peak_rss_mib: 900,
        io_throughput_mib_s: 600,
        wayland_pass_bps: FULL_PASS_BPS,
    };
    assert!(validate_scorecard(base).is_ok());
    assert!(check_scorecard_non_regression(base, better).is_ok());

    let mut reg = better;
    reg.audio_xruns = 1;
    assert_eq!(
        check_scorecard_non_regression(base, reg),
        Err(CorpusError::ScorecardRegression)
    );

    let mut bad_card = base;
    bad_card.frametime_p99_9_us = 100;
    assert_eq!(
        validate_scorecard(bad_card),
        Err(CorpusError::InvalidScorecard)
    );

    let summary = aggregate_scorecards(&[base, better]).unwrap();
    assert_eq!(summary.run_count, 2);
    assert_eq!(summary.max_launch_us, 250_000);
    assert_eq!(summary.max_p99_9_us, 12_000);
    assert_eq!(summary.total_xruns, 0);
    assert_eq!(summary.min_wayland_bps, FULL_PASS_BPS);

    assert_eq!(
        resolve_corpus_status(false, true, true, true),
        CorpusRunStatus::ExternalCacheAbsent
    );
    assert_eq!(
        resolve_corpus_status(true, true, true, false),
        CorpusRunStatus::HardwareBlocked
    );
    assert_eq!(
        resolve_corpus_status(true, false, false, false),
        CorpusRunStatus::PendingLiveCutover
    );
    assert_eq!(
        resolve_corpus_status(true, true, false, false),
        CorpusRunStatus::Executed
    );

    let (f, e) = unpack_corpus_latch(pack_corpus_latch(true, 19));
    assert!(f && e == 19);
    let latch = AtomicCorpusLatch::new();
    assert_eq!(latch.bump_epoch(), 1);
    latch.latch_fault();
    latch.bump_epoch();
    assert!(latch.snapshot().0);
}
