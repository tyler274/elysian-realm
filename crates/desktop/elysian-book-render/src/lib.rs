//! Pure-safe OmniVoice/Voicebox license-gated narration renderer, Whisper STT
//! QA gate, chaptered M4B / sealed `ReadAlongBundle` Whispersync DP aligner,
//! and reproducible FIPS 180-4 SHA-256 build manifest emitter.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod align;
pub mod manifest;
pub mod policy;
pub mod qa;
pub mod worker;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Errors returned by `elysian-book-render`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenderError {
    /// Requested `CC-BY-NC-4.0` weights are forbidden under `Commercial` profile.
    LicenseBlocked,
    /// `OmniVoice` (`CC-BY-NC-4.0`) selected without required attribution.
    MissingAttribution,
    /// Alignment input slices had mismatched lengths.
    AlignmentInputMismatch,
    /// Chapter track had negative duration or overlapped the preceding chapter.
    InvalidChapterSpan,
    /// Anchor timestamps were empty, negative duration, or non-monotonic.
    NonMonotonicAnchors,
    /// Measured p95 Whispersync drift exceeded `150 ms`.
    DriftSlaExceeded(u64),
}

#[cfg(all(test, not(loom)))]
mod tests {
    use crate::RenderError;
    use crate::align::{
        AnchorTimestamp, ChapterTrack, MAX_WHISPERSYNC_DRIFT_MS, ReadAlongBundle, align_anchors_dp,
        is_valid_chapter_span, p95_drift_ms, verify_drift_sla,
    };
    use crate::manifest::{
        BuildManifestEntry, build_reproducible_manifest, render_build_manifest_json, sha256,
        to_hex_lower,
    };
    use crate::policy::{
        DistributionProfile, VoiceBackend, check_voice_backend_allowed,
        resolve_voice_backend_with_fallback,
    };
    use crate::qa::{
        MAX_WER_BPS, compute_word_error_bps, evaluate_whisper_qa, run_chapter_qa_with_retries,
    };
    use crate::worker::RenderBatchLedger;

    #[test]
    fn distribution_profile_gates_cc_by_nc_strictly() {
        assert_eq!(
            check_voice_backend_allowed(
                DistributionProfile::NonCommercial,
                VoiceBackend::OmniVoiceCcByNc,
                true
            ),
            Ok(VoiceBackend::OmniVoiceCcByNc)
        );
        assert_eq!(
            check_voice_backend_allowed(
                DistributionProfile::NonCommercial,
                VoiceBackend::OmniVoiceCcByNc,
                false
            ),
            Err(RenderError::MissingAttribution)
        );
        assert_eq!(
            check_voice_backend_allowed(
                DistributionProfile::Commercial,
                VoiceBackend::OmniVoiceCcByNc,
                true
            ),
            Err(RenderError::LicenseBlocked)
        );
        let fb = resolve_voice_backend_with_fallback(
            DistributionProfile::Commercial,
            VoiceBackend::OmniVoiceCcByNc,
            true,
        )
        .unwrap();
        assert_eq!(fb.backend, VoiceBackend::DesignedOriginalFallback);
        assert!(fb.fallback_used);
    }

    #[test]
    fn whisper_qa_wer_terms_semantic_and_retries() {
        assert_eq!(
            compute_word_error_bps("Verus proves safety", "Verus proves safety"),
            0
        );
        let one_err = compute_word_error_bps("one two three four", "one two three five");
        assert_eq!(one_err, 2500);

        // Missing formal term must reject even at low WER.
        let miss = evaluate_whisper_qa(
            "Verus proves memory safety across every crate in the kernel today now",
            "Various proves memory safety across every crate in the kernel today now",
            &["Verus"],
            false,
            2000,
        );
        assert!(!miss.passed);
        assert_eq!(miss.missing_terms, vec!["Verus".to_owned()]);

        // Semantic regression must reject even at 0 WER.
        let sem = evaluate_whisper_qa(
            "Verus proves safety",
            "Verus proves safety",
            &["Verus"],
            true,
            MAX_WER_BPS,
        );
        assert!(!sem.passed);

        // Retry loop records attempt 2 pass cleanly.
        let stats = run_chapter_qa_with_retries(
            "ch01",
            "Verus proves safety",
            &["Verus"],
            &[
                ("Various proves safety", false),
                ("Verus proves safety", false),
            ],
            MAX_WER_BPS,
            3,
        );
        assert!(stats.passed);
        assert_eq!(stats.attempts, 2);
        assert_eq!(stats.best_wer_bps, 0);
    }

    #[test]
    fn whispersync_dp_align_m4b_and_log_seek() {
        let ids = ["tt-1", "tt-2", "tt-3", "tt-4"];
        let expected = [0u64, 1_000, 2_000, 3_000];
        // Slight out-of-order jitter around 1s/2s smoothed monotonically.
        let observed = [40u64, 1_080, 1_960, 3_060];
        let durs = [800u64, 800, 800, 800];
        let aligned = align_anchors_dp(&ids, &expected, &observed, &durs).unwrap();
        assert_eq!(aligned.len(), 4);
        for w in aligned.windows(2) {
            assert!(w[1].start_ms >= w[0].start_ms);
        }
        let drift = p95_drift_ms(&aligned, &expected);
        assert!(
            verify_drift_sla(drift),
            "drift {drift} > {MAX_WHISPERSYNC_DRIFT_MS}"
        );

        let chapters = vec![
            ChapterTrack {
                id: "ch1".to_owned(),
                title: "Chapter 1".to_owned(),
                start_ms: 0,
                end_ms: 2_000,
            },
            ChapterTrack {
                id: "ch2".to_owned(),
                title: "Chapter 2".to_owned(),
                start_ms: 2_000,
                end_ms: 4_000,
            },
        ];
        assert!(is_valid_chapter_span(0, 2_000));
        let bundle = ReadAlongBundle::seal("Elysian Book", chapters, aligned, &expected).unwrap();
        assert_eq!(bundle.seek_anchor_ms(1_200).unwrap().anchor_id, "tt-2");
        assert_eq!(bundle.seek_anchor_ms(3_100).unwrap().anchor_id, "tt-4");

        let m4b_meta = bundle.emit_m4b_chapters_txt();
        assert!(m4b_meta.starts_with(";FFMETADATA1"));
        assert!(m4b_meta.contains("[CHAPTER]"));
        assert!(m4b_meta.contains("TIMEBASE=1/1000"));

        // Direct StudioSnapshot -> timeline integration check.
        let art = elysian_book_director::translator::SourceArtifact {
            kind: elysian_book_director::translator::ArtifactKind::VerusProof,
            label: "lemma_ok".to_owned(),
            body: "requires x <= 8 ensures true".to_owned(),
            tooltip_anchor_id: "tt-1".to_owned(),
            badge: Some(elysian_book_audiobook::epub::ProofBadge::Verus),
        };
        let seg = elysian_book_director::translator::translate_artifact(1, &art).unwrap();
        let snap = elysian_book_director::snapshot::build_studio_snapshot(
            "Elysian Book",
            "Narrator",
            &[(seg, true)],
        )
        .unwrap();
        let tl = ReadAlongBundle::timeline_from_snapshot(&snap).unwrap();
        assert_eq!(tl.anchor_ids, vec!["tt-1".to_owned()]);
        assert_eq!(tl.start_ms.len(), 1);
        assert!(tl.duration_ms[0] > 0);

        // Exceeding 150ms p95 drift must fail closed.
        let bad_anchors = vec![AnchorTimestamp {
            anchor_id: "tt-1".to_owned(),
            start_ms: 500,
            end_ms: 900,
        }];
        assert!(matches!(
            ReadAlongBundle::seal("Bad", Vec::new(), bad_anchors, &[0]),
            Err(RenderError::DriftSlaExceeded(500))
        ));
    }

    #[test]
    fn sha256_nist_vectors_and_reproducible_manifest() {
        assert_eq!(
            to_hex_lower(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let e_b = BuildManifestEntry {
            path: "out/ch2.m4a".to_owned(),
            sha256_hex: to_hex_lower(&sha256(b"ch2")),
            size_bytes: 3,
        };
        let e_a = BuildManifestEntry {
            path: "out/ch1.m4a".to_owned(),
            sha256_hex: to_hex_lower(&sha256(b"ch1")),
            size_bytes: 3,
        };
        let m1 = build_reproducible_manifest(
            DistributionProfile::Commercial,
            VoiceBackend::DesignedOriginalFallback,
            45,
            2,
            1,
            vec![e_b.clone(), e_a.clone()],
        );
        let m2 = build_reproducible_manifest(
            DistributionProfile::Commercial,
            VoiceBackend::DesignedOriginalFallback,
            45,
            2,
            1,
            vec![e_a, e_b],
        );
        assert_eq!(m1.root_sha256_hex, m2.root_sha256_hex);
        let json = render_build_manifest_json(&m1);
        assert!(json.contains("elysian.book_render_manifest.v1"));
        assert!(json.contains("designed-original-fallback"));
    }

    #[test]
    fn worker_ledger_tracks_outcomes() {
        let ledger = RenderBatchLedger::new();
        assert_eq!(ledger.next_track_id(), 1);
        assert_eq!(ledger.next_track_id(), 2);
        ledger.record(true, 1);
        ledger.record(false, 2);
        assert_eq!(ledger.totals(), (1, 3, 1));
    }
}
