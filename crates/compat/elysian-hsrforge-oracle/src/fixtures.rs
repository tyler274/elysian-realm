//! Self-contained offline fixtures for `hsrforge` CI and regression tests.
//!
//! All entries are synthetic public-safe fixtures; zero private exports,
//! credentials, or external network access.

use alloc::string::String;
use alloc::vec;

use crate::catalog::{AlbumRow, CatalogSnapshot, MediaAssetRow, TrackRow, WorkRow};
use crate::cue::CueSpec;
use crate::fictionary::{CitationRecord, FictionaryEntry};
use crate::pipeline::{ForgeBuildProfile, OracleFixture};

const SYNTH_DIGEST_A: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SYNTH_DIGEST_B: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// Returns a canonical passing offline [`OracleFixture`] exercising catalog
/// relations, seamless looped music cues with crossfades, an acyclic fictionary
/// DAG with verified citations, and an offline `irontomb` + `ElyLD` + `ElyMalloc`
/// Forge CI build profile.
#[must_use]
pub fn canonical_passing_fixture() -> OracleFixture {
    OracleFixture {
        catalog: CatalogSnapshot {
            schema_version: 2,
            works: vec![WorkRow {
                id: 1,
                slug: String::from("astral-archive"),
                title: String::from("Astral Archive"),
            }],
            albums: vec![AlbumRow {
                id: 10,
                work_id: 1,
                slug: String::from("vol-1-overture"),
                title: String::from("Volume 1: Overture"),
            }],
            tracks: vec![
                TrackRow {
                    id: 100,
                    album_id: 10,
                    track_number: 1,
                    duration_ms: 180_000,
                    slug: String::from("departure-theme"),
                    title: String::from("Departure Theme"),
                },
                TrackRow {
                    id: 101,
                    album_id: 10,
                    track_number: 2,
                    duration_ms: 210_000,
                    slug: String::from("horizon-echo"),
                    title: String::from("Horizon Echo"),
                },
            ],
            assets: vec![
                MediaAssetRow {
                    id: 500,
                    rel_path: String::from("audio/vol1/01-departure.flac"),
                    size_bytes: 24_576_000,
                    sha256_hex: String::from(SYNTH_DIGEST_A),
                },
                MediaAssetRow {
                    id: 501,
                    rel_path: String::from("lore/glossary/starlight.md"),
                    size_bytes: 4_096,
                    sha256_hex: String::from(SYNTH_DIGEST_B),
                },
            ],
        },
        cues: vec![
            CueSpec {
                id: 1,
                track_id: 100,
                start_ms: 0,
                end_ms: 90_000,
                loop_window: Some((15_000, 75_000)),
                crossfade_ms: 2_000,
                sample_rate_hz: 48_000,
            },
            CueSpec {
                id: 2,
                track_id: 100,
                start_ms: 90_000,
                end_ms: 180_000,
                loop_window: Some((100_000, 170_000)),
                crossfade_ms: 1_500,
                sample_rate_hz: 48_000,
            },
            CueSpec {
                id: 3,
                track_id: 101,
                start_ms: 5_000,
                end_ms: 205_000,
                loop_window: None,
                crossfade_ms: 500,
                sample_rate_hz: 44_100,
            },
        ],
        allow_cue_overlap: false,
        fictionary_entries: vec![
            FictionaryEntry {
                id: 1,
                slug: String::from("astronomy"),
                title: String::from("Astronomy"),
                parent_id: None,
                see_also_ids: vec![],
            },
            FictionaryEntry {
                id: 2,
                slug: String::from("starlight"),
                title: String::from("Starlight"),
                parent_id: Some(1),
                see_also_ids: vec![3],
            },
            FictionaryEntry {
                id: 3,
                slug: String::from("navigation"),
                title: String::from("Celestial Navigation"),
                parent_id: Some(1),
                see_also_ids: vec![],
            },
        ],
        citations: vec![CitationRecord {
            id: 1,
            entry_id: 2,
            source_asset_id: 501,
            locator: String::from("lore/glossary/starlight.md#L1-L12"),
            excerpt_sha256_hex: String::from(SYNTH_DIGEST_B),
            verified: true,
        }],
        require_verified_citations: true,
        forge_profile: ForgeBuildProfile {
            repo_ref: String::from("tyler274/hsrforge"),
            forge_engine: String::from("irontomb"),
            linker: String::from("elyld"),
            allocator: String::from("elymalloc"),
            reproducible: true,
            no_network: true,
            max_wall_secs: 600,
            expected_artifact_count: 3,
        },
    }
}
