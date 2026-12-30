//! Host and Miri unit/integration regressions for `elysian-hsrforge-oracle`.

use alloc::string::String;
use alloc::vec;

use crate::catalog::{CatalogError, is_valid_rel_path, validate_catalog_schema};
use crate::cue::{CueError, validate_cue_sequence, validate_cue_timing};
use crate::fictionary::{FictionaryError, is_valid_citation_locator, validate_fictionary_dag};
use crate::fixtures::canonical_passing_fixture;
use crate::pipeline::{
    ForgeProfileError, OracleFailure, PipelineLatch, PipelineStage, render_report_json,
    run_hsrforge_oracle, validate_forge_profile,
};

#[test]
fn canonical_fixture_passes_all_stages_and_emits_json() {
    let fixture = canonical_passing_fixture();
    let report = run_hsrforge_oracle(&fixture);
    assert!(report.passed);
    assert_eq!(report.final_stage, PipelineStage::Passed);
    assert_eq!(report.cue_count, 3);
    assert!(report.failure.is_none());

    let json = render_report_json(&report);
    assert!(json.contains("\"stage\":\"passed\""));
    assert!(json.contains("\"passed\":true"));
    assert!(json.contains("\"cues\":3"));
    assert!(json.contains("\"dag_nodes\":3"));
    assert!(json.contains("\"failure\":null"));
}

#[test]
fn catalog_fingerprint_is_order_independent_and_rejects_bad_rows() {
    let mut fixture = canonical_passing_fixture();
    let first = validate_catalog_schema(&fixture.catalog).unwrap();
    fixture.catalog.tracks.reverse();
    fixture.catalog.assets.reverse();
    let reversed = validate_catalog_schema(&fixture.catalog).unwrap();
    assert_eq!(first.fingerprint, reversed.fingerprint);

    let mut bad_fk = canonical_passing_fixture();
    bad_fk.catalog.tracks[0].album_id = 9999;
    assert_eq!(
        validate_catalog_schema(&bad_fk.catalog),
        Err(CatalogError::DanglingForeignKey)
    );

    let mut dup_slug = canonical_passing_fixture();
    dup_slug.catalog.tracks[1].slug = dup_slug.catalog.tracks[0].slug.clone();
    assert_eq!(
        validate_catalog_schema(&dup_slug.catalog),
        Err(CatalogError::DuplicateSlug)
    );

    let mut bad_schema = canonical_passing_fixture();
    bad_schema.catalog.schema_version = 99;
    assert_eq!(
        validate_catalog_schema(&bad_schema.catalog),
        Err(CatalogError::UnsupportedSchemaVersion)
    );

    for bad_path in [
        "",
        "/etc/passwd",
        "audio//01.flac",
        "audio/../01.flac",
        "audio/.zfs/snapshot/a",
        "audio\\01.flac",
        "audio/01.flac/",
        "audio/\n01.flac",
    ] {
        assert!(!is_valid_rel_path(bad_path), "accepted {bad_path:?}");
    }
}

#[test]
fn cue_checker_rejects_invalid_loop_crossfade_overlap_and_sample_rate() {
    let fixture = canonical_passing_fixture();
    let mut cue = fixture.cues[0];
    assert!(validate_cue_timing(&cue, 180_000).is_ok());

    cue.loop_window = Some((10_000, 12_000));
    cue.crossfade_ms = 1_500; // exceeds half of 2000ms loop span
    assert_eq!(
        validate_cue_timing(&cue, 180_000),
        Err(CueError::CrossfadeCollision)
    );

    cue.loop_window = Some((80_000, 95_000)); // beyond end_ms=90_000
    cue.crossfade_ms = 500;
    assert_eq!(
        validate_cue_timing(&cue, 180_000),
        Err(CueError::InvalidLoopWindow)
    );

    cue.loop_window = None;
    cue.sample_rate_hz = 1_000;
    assert_eq!(
        validate_cue_timing(&cue, 180_000),
        Err(CueError::InvalidSampleRate)
    );

    let mut overlapping = fixture.cues[..2].to_vec();
    overlapping[1].start_ms = 89_999;
    assert_eq!(
        validate_cue_sequence(&overlapping, 180_000, false),
        Err(CueError::CueOverlap)
    );
    assert!(validate_cue_sequence(&overlapping, 180_000, true).is_ok());
}

#[test]
fn fictionary_dag_rejects_self_loops_n_cycles_dangling_and_unsafe_citations() {
    let mut fixture = canonical_passing_fixture();
    let assets = fixture.catalog.assets.iter().map(|a| a.id).collect();
    let ok = validate_fictionary_dag(
        &fixture.fictionary_entries,
        &fixture.citations,
        &assets,
        true,
    )
    .unwrap();
    assert_eq!(ok.topo_order.len(), 3);

    // 3-node cycle: 3 -> 1 (parent 1 -> 2, 2 -> 3)
    fixture.fictionary_entries[2].see_also_ids = vec![1];
    assert_eq!(
        validate_fictionary_dag(
            &fixture.fictionary_entries,
            &fixture.citations,
            &assets,
            true
        ),
        Err(FictionaryError::CycleDetected)
    );

    // Self-loop
    fixture.fictionary_entries[2].see_also_ids = vec![3];
    assert_eq!(
        validate_fictionary_dag(
            &fixture.fictionary_entries,
            &fixture.citations,
            &assets,
            true
        ),
        Err(FictionaryError::SelfLoop)
    );

    // Unverified citation in strict mode
    fixture.fictionary_entries[2].see_also_ids = vec![];
    fixture.citations[0].verified = false;
    assert_eq!(
        validate_fictionary_dag(
            &fixture.fictionary_entries,
            &fixture.citations,
            &assets,
            true
        ),
        Err(FictionaryError::UnverifiedCitation)
    );

    for bad_loc in [
        "",
        "javascript:alert(1)",
        "file:///etc/shadow",
        "http://insecure.example/x",
        "data:text/html,hi",
        "lore/../secret.md",
        "lore/a\\b.md",
        "lore/\nline.md",
    ] {
        assert!(!is_valid_citation_locator(bad_loc), "accepted {bad_loc:?}");
    }
    assert!(is_valid_citation_locator(
        "https://docs.example/hsrforge/starlight"
    ));
}

#[test]
fn forge_profile_and_pipeline_latch_fail_closed() {
    let mut fixture = canonical_passing_fixture();
    assert!(validate_forge_profile(&fixture.forge_profile).is_ok());

    fixture.forge_profile.repo_ref = String::from("tyler274/hsrforge;rm");
    let report = run_hsrforge_oracle(&fixture);
    assert!(!report.passed);
    assert_eq!(report.final_stage, PipelineStage::Failed);
    assert_eq!(
        report.failure,
        Some(OracleFailure::ForgeProfile(
            ForgeProfileError::InvalidRepoRef
        ))
    );

    let mut bad_linker = canonical_passing_fixture();
    bad_linker.forge_profile.linker = String::from("ld.bfd");
    assert_eq!(
        validate_forge_profile(&bad_linker.forge_profile),
        Err(ForgeProfileError::UnsupportedLinker)
    );

    let mut bad_online = canonical_passing_fixture();
    bad_online.forge_profile.no_network = false;
    assert_eq!(
        validate_forge_profile(&bad_online.forge_profile),
        Err(ForgeProfileError::NonReproducibleOrOnline)
    );

    let latch = PipelineLatch::new();
    assert!(!latch.transition(PipelineStage::CatalogOk));
    assert!(latch.transition(PipelineStage::Ingested));
    assert!(latch.fail());
    assert!(!latch.transition(PipelineStage::CatalogOk));
    assert!(!latch.transition(PipelineStage::Passed));
    assert_eq!(latch.stage(), PipelineStage::Failed);
}
