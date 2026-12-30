//! Zero-`kani::assume` bounded model-checking proofs for `elysian-hsrforge-oracle`.

use crate::catalog::is_schema_version_compatible;
use crate::cue::{
    MAX_CROSSFADE_MS, MAX_SAMPLE_RATE_HZ, MAX_TRACK_DURATION_MS, MIN_SAMPLE_RATE_HZ,
    cue_timing_valid_raw,
};
use crate::fictionary::dag_edge_valid_raw;
use crate::pipeline::{
    MAX_PIPELINE_WALL_SECS, PipelineStage, forge_profile_policy_valid, stage_transition_valid,
};

#[kani::proof]
fn kani_schema_version_bounds_fail_closed() {
    let db_ver: u32 = kani::any();
    let min_ver: u32 = kani::any();
    let max_ver: u32 = kani::any();

    if is_schema_version_compatible(db_ver, min_ver, max_ver) {
        assert!(min_ver <= max_ver);
        assert!(db_ver >= min_ver && db_ver <= max_ver);
    }
}

#[kani::proof]
fn kani_cue_timing_and_crossfade_invariants() {
    let start_ms: u64 = kani::any();
    let end_ms: u64 = kani::any();
    let track_ms: u64 = kani::any();
    let loop_enabled: bool = kani::any();
    let loop_start_ms: u64 = kani::any();
    let loop_end_ms: u64 = kani::any();
    let crossfade_ms: u64 = kani::any();
    let sample_rate_hz: u32 = kani::any();

    if cue_timing_valid_raw(
        start_ms,
        end_ms,
        track_ms,
        loop_enabled,
        loop_start_ms,
        loop_end_ms,
        crossfade_ms,
        sample_rate_hz,
    ) {
        assert!(track_ms > 0 && track_ms <= MAX_TRACK_DURATION_MS);
        assert!(sample_rate_hz >= MIN_SAMPLE_RATE_HZ && sample_rate_hz <= MAX_SAMPLE_RATE_HZ);
        assert!(start_ms < end_ms && end_ms <= track_ms);
        assert!(crossfade_ms <= MAX_CROSSFADE_MS);
        assert!(crossfade_ms < end_ms - start_ms);
        if loop_enabled {
            assert!(loop_start_ms >= start_ms);
            assert!(loop_start_ms < loop_end_ms);
            assert!(loop_end_ms <= end_ms);
            assert!(crossfade_ms <= (loop_end_ms - loop_start_ms) / 2);
        }
    }
}

#[kani::proof]
fn kani_dag_edge_rejects_zero_self_dangling_and_overflow() {
    let src: u32 = kani::any();
    let dst: u32 = kani::any();
    let src_exists: bool = kani::any();
    let dst_exists: bool = kani::any();
    let edges: u32 = kani::any();
    let max_edges: u32 = kani::any();

    if dag_edge_valid_raw(src, dst, src_exists, dst_exists, edges, max_edges) {
        assert!(src != 0 && dst != 0);
        assert!(src != dst);
        assert!(src_exists && dst_exists);
        assert!(edges < max_edges);
    }
}

#[kani::proof]
fn kani_forge_profile_policy_fail_closed() {
    let reproducible: bool = kani::any();
    let no_network: bool = kani::any();
    let max_wall_secs: u64 = kani::any();
    let expected_artifacts: u32 = kani::any();

    if forge_profile_policy_valid(reproducible, no_network, max_wall_secs, expected_artifacts) {
        assert!(reproducible);
        assert!(no_network);
        assert!(max_wall_secs > 0 && max_wall_secs <= MAX_PIPELINE_WALL_SECS);
        assert!(expected_artifacts > 0);
    }
}

#[kani::proof]
fn kani_pipeline_latch_monotonic_and_absorbing() {
    let from: u8 = kani::any();
    let to: u8 = kani::any();

    if stage_transition_valid(from, to) {
        assert!(from < PipelineStage::Passed as u8);
        assert!(to == PipelineStage::Failed as u8 || to == from + 1);
        assert!(to > from);
    }
    assert!(!stage_transition_valid(PipelineStage::Passed as u8, to));
    assert!(!stage_transition_valid(PipelineStage::Failed as u8, to));
}
