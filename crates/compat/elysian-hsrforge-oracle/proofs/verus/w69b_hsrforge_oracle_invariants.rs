//! Verus unbounded formal invariants for Wave 69 Track 69B (`DAB-1034`, `[M14.2]`):
//! - SeaORM/SQLite catalog schema version compatibility bounds.
//! - Music cue timing, loop window, and crossfade collision rejection.
//! - Fictionary cross-reference DAG edge invariants (no zero/self/dangling/overflow).
//! - Self-hosted Forge CI build profile policy (reproducible, offline, bounded timeout).
//! - Monotonic 6-stage `PipelineLatch` with absorbing `Passed` and `Failed` states.
//!
//! Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const MIN_SAMPLE_RATE_HZ: u32 = 8_000;
pub const MAX_SAMPLE_RATE_HZ: u32 = 384_000;
pub const MAX_CROSSFADE_MS: u64 = 30_000;
pub const MAX_TRACK_DURATION_MS: u64 = 86_400_000;
pub const MAX_PIPELINE_WALL_SECS: u64 = 7_200;
pub const STAGE_PASSED: u8 = 6;
pub const STAGE_FAILED: u8 = 7;

pub open spec fn spec_schema_version_compatible(
    db_version: u32,
    min_supported: u32,
    max_supported: u32,
) -> bool {
    min_supported <= max_supported && db_version >= min_supported && db_version <= max_supported
}

pub proof fn lemma_schema_version_bounds(db_version: u32, min_supported: u32, max_supported: u32)
    ensures
        spec_schema_version_compatible(db_version, min_supported, max_supported)
            ==> (min_supported <= db_version && db_version <= max_supported),
        (min_supported > max_supported)
            ==> !spec_schema_version_compatible(db_version, min_supported, max_supported),
{
}

pub open spec fn spec_cue_timing_valid(
    start_ms: u64,
    end_ms: u64,
    track_duration_ms: u64,
    loop_enabled: bool,
    loop_start_ms: u64,
    loop_end_ms: u64,
    crossfade_ms: u64,
    sample_rate_hz: u32,
) -> bool {
    track_duration_ms > 0
        && track_duration_ms <= MAX_TRACK_DURATION_MS
        && sample_rate_hz >= MIN_SAMPLE_RATE_HZ
        && sample_rate_hz <= MAX_SAMPLE_RATE_HZ
        && end_ms > start_ms
        && end_ms <= track_duration_ms
        && crossfade_ms <= MAX_CROSSFADE_MS
        && crossfade_ms < (end_ms - start_ms)
        && (!loop_enabled
            || (loop_start_ms >= start_ms
                && loop_end_ms > loop_start_ms
                && loop_end_ms <= end_ms
                && crossfade_ms <= (loop_end_ms - loop_start_ms) / 2))
}

pub proof fn lemma_cue_timing_prevents_loop_crossfade_collision(
    start_ms: u64,
    end_ms: u64,
    track_duration_ms: u64,
    loop_start_ms: u64,
    loop_end_ms: u64,
    crossfade_ms: u64,
    sample_rate_hz: u32,
)
    ensures
        spec_cue_timing_valid(
            start_ms,
            end_ms,
            track_duration_ms,
            true,
            loop_start_ms,
            loop_end_ms,
            crossfade_ms,
            sample_rate_hz,
        ) ==> (
            start_ms <= loop_start_ms
                && loop_start_ms < loop_end_ms
                && loop_end_ms <= end_ms
                && crossfade_ms * 2 <= (loop_end_ms - loop_start_ms)
        ),
{
}

pub open spec fn spec_dag_edge_valid(
    src_id: u32,
    dst_id: u32,
    src_exists: bool,
    dst_exists: bool,
    edge_count: u32,
    max_edges: u32,
) -> bool {
    src_id != 0
        && dst_id != 0
        && src_id != dst_id
        && src_exists
        && dst_exists
        && edge_count < max_edges
}

pub proof fn lemma_dag_edge_rejects_self_loops_and_dangling(
    src_id: u32,
    dst_id: u32,
    edge_count: u32,
    max_edges: u32,
)
    ensures
        !spec_dag_edge_valid(src_id, src_id, true, true, edge_count, max_edges),
        !spec_dag_edge_valid(src_id, dst_id, false, true, edge_count, max_edges),
        !spec_dag_edge_valid(src_id, dst_id, true, false, edge_count, max_edges),
        !spec_dag_edge_valid(src_id, dst_id, true, true, max_edges, max_edges),
{
}

pub open spec fn spec_forge_profile_policy_valid(
    reproducible: bool,
    no_network: bool,
    max_wall_secs: u64,
    expected_artifact_count: u32,
) -> bool {
    reproducible
        && no_network
        && max_wall_secs > 0
        && max_wall_secs <= MAX_PIPELINE_WALL_SECS
        && expected_artifact_count > 0
}

pub proof fn lemma_forge_profile_requires_offline_reproducible_bounds(
    reproducible: bool,
    no_network: bool,
    max_wall_secs: u64,
    expected_artifact_count: u32,
)
    ensures
        spec_forge_profile_policy_valid(
            reproducible,
            no_network,
            max_wall_secs,
            expected_artifact_count,
        ) ==> (
            reproducible
                && no_network
                && max_wall_secs > 0
                && max_wall_secs <= MAX_PIPELINE_WALL_SECS
                && expected_artifact_count > 0
        ),
{
}

pub open spec fn spec_stage_transition_valid(from: u8, to: u8) -> bool {
    from < STAGE_PASSED && (to == STAGE_FAILED || (to <= STAGE_PASSED && to == from + 1))
}

pub proof fn lemma_pipeline_stage_monotonic_and_absorbing(from: u8, to: u8)
    ensures
        spec_stage_transition_valid(from, to) ==> from < to,
        !spec_stage_transition_valid(STAGE_PASSED, to),
        !spec_stage_transition_valid(STAGE_FAILED, to),
{
}

} // verus!

fn main() {}
