//! Pure-safe formal-proof narration translator, cross-LLM judge panel, and
//! `calibre-studio`-compatible `StudioSnapshot` emitter layered on
//! `elysian-book-audiobook`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod judge;
pub mod ledger;
pub mod snapshot;
pub mod translator;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Errors returned by `elysian-book-director`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectorError {
    /// Tooltip anchor ID was missing or contained disallowed characters.
    MissingTooltipAnchor,
    /// Translated narration or required metadata was empty.
    EmptyNarration,
    /// Segment was rejected or not approved by the cross-LLM judge panel.
    UnapprovedSegment(String),
    /// Unknown or disallowed `k2-fsa/OmniVoice` non-verbal tag.
    InvalidOmnivoiceTag(String),
    /// Speaking pace or pause duration fell outside safe bounds.
    InvalidProsodyTiming,
    /// Mocked or real judge transport returned an error.
    TransportFailure(String),
}

#[cfg(all(test, not(loom)))]
mod tests {
    use elysian_book_audiobook::epub::ProofBadge;

    use crate::DirectorError;
    use crate::judge::{
        JudgeFamily, JudgeSpec, JudgeTransport, JudgeVerdict, PRIMARY_JUDGE_MODEL,
        default_judge_panel, evaluate_panel_verdicts, run_judge_panel,
    };
    use crate::ledger::DirectorAuditLedger;
    use crate::snapshot::{
        OMNIVOICE_NONVERBAL_TAGS, build_studio_snapshot, is_valid_omnivoice_tag,
        is_valid_prosody_timing, render_studio_snapshot_json,
    };
    use crate::translator::{ArtifactKind, SourceArtifact, is_valid_anchor_id, translate_artifact};

    struct ScriptedJudgeTransport {
        hallucinate_on: Option<String>,
        pron_err_on: Option<String>,
        drop_anchor_on: Option<String>,
        fail_transport_on: Option<String>,
    }

    impl ScriptedJudgeTransport {
        fn all_approve() -> Self {
            Self {
                hallucinate_on: None,
                pron_err_on: None,
                drop_anchor_on: None,
                fail_transport_on: None,
            }
        }
    }

    impl JudgeTransport for ScriptedJudgeTransport {
        fn evaluate(
            &self,
            spec: &JudgeSpec,
            _segment: &crate::translator::DirectedSegment,
            _source: &SourceArtifact,
        ) -> Result<JudgeVerdict, DirectorError> {
            if self.fail_transport_on.as_deref() == Some(spec.model_id.as_str()) {
                return Err(DirectorError::TransportFailure("timeout".to_owned()));
            }
            let hallucinated = self.hallucinate_on.as_deref() == Some(spec.model_id.as_str());
            let pron_err = self.pron_err_on.as_deref() == Some(spec.model_id.as_str());
            let anchor_ok = self.drop_anchor_on.as_deref() != Some(spec.model_id.as_str());
            Ok(JudgeVerdict {
                model_id: spec.model_id.clone(),
                family: spec.family,
                approved: !hallucinated && !pron_err && anchor_ok,
                hallucinated_guarantee: hallucinated,
                pronunciation_error: pron_err,
                anchor_preserved: anchor_ok,
                rationale: "scripted".to_owned(),
            })
        }
    }

    fn sample_verus_artifact() -> SourceArtifact {
        SourceArtifact {
            kind: ArtifactKind::VerusProof,
            label: "lemma_bounds".to_owned(),
            body: "requires x <= 64 ensures x < 65 ==> true".to_owned(),
            tooltip_anchor_id: "tt-1".to_owned(),
            badge: Some(ProofBadge::Verus),
        }
    }

    #[test]
    fn translator_preserves_verbatim_anchors_and_verbalizes_all_tools() {
        for (kind, body, expected_frag) in [
            (
                ArtifactKind::VerusProof,
                "requires x <= 4 ensures y ==> z",
                "under precondition",
            ),
            (
                ArtifactKind::KaniHarness,
                "let v = kani::any(); assert!(v >= 0);",
                "arbitrary symbolic value",
            ),
            (
                ArtifactKind::LoomModel,
                "Ordering::Release and Ordering::Acquire",
                "release ordering",
            ),
            (
                ArtifactKind::MiriCheck,
                "Tree Borrows strict provenance leak-ON",
                "Tree Borrows aliasing model",
            ),
            (
                ArtifactKind::Lean4Theorem,
                "theorem t := by forall x -> x",
                "proved by",
            ),
            (ArtifactKind::MathExpr, "forall x ∈ S, x <= y", "for all"),
            (
                ArtifactKind::CodeBlock,
                "pub fn foo() -> u32",
                "public function",
            ),
        ] {
            let art = SourceArtifact {
                kind,
                label: "demo".to_owned(),
                body: body.to_owned(),
                tooltip_anchor_id: "tt-42".to_owned(),
                badge: Some(ProofBadge::Verus),
            };
            let seg = translate_artifact(1, &art).unwrap();
            assert_eq!(seg.tooltip_anchor_id, "tt-42");
            assert!(
                seg.spoken_text.contains(expected_frag),
                "missing {expected_frag} in {}",
                seg.spoken_text
            );
        }

        // Empty or invalid anchor fails closed.
        let mut bad = sample_verus_artifact();
        bad.tooltip_anchor_id = "tt bad!".to_owned();
        assert_eq!(
            translate_artifact(1, &bad),
            Err(DirectorError::MissingTooltipAnchor)
        );
        assert!(is_valid_anchor_id("tt-1_a"));
        assert!(!is_valid_anchor_id(""));
    }

    #[test]
    fn judge_panel_approves_valid_and_fails_closed_on_defects() {
        let art = sample_verus_artifact();
        let seg = translate_artifact(1, &art).unwrap();
        let panel = default_judge_panel();

        // Happy path: primary Qwen4 + Llama + Mistral all approve.
        let ok = run_judge_panel(&panel, &ScriptedJudgeTransport::all_approve(), &seg, &art);
        assert!(ok.approved);
        assert!(ok.primary_approved);
        assert_eq!(ok.distinct_families, 3);

        // Hallucinated guarantee from secondary judge must fail closed.
        let hal = ScriptedJudgeTransport {
            hallucinate_on: Some("meta-llama/Llama-4-Scout".to_owned()),
            ..ScriptedJudgeTransport::all_approve()
        };
        assert!(!run_judge_panel(&panel, &hal, &seg, &art).approved);

        // Pronunciation error must fail closed.
        let pron = ScriptedJudgeTransport {
            pron_err_on: Some(PRIMARY_JUDGE_MODEL.to_owned()),
            ..ScriptedJudgeTransport::all_approve()
        };
        assert!(!run_judge_panel(&panel, &pron, &seg, &art).approved);

        // Transport timeout must fail closed.
        let timeout = ScriptedJudgeTransport {
            fail_transport_on: Some("mistralai/Mistral-Small-3.1".to_owned()),
            ..ScriptedJudgeTransport::all_approve()
        };
        assert!(!run_judge_panel(&panel, &timeout, &seg, &art).approved);

        // Single-family panel must fail closed.
        let single = vec![panel[0].clone()];
        assert!(
            !run_judge_panel(&single, &ScriptedJudgeTransport::all_approve(), &seg, &art).approved
        );

        // Invalid pronunciation override token must fail closed.
        let mut bad_pron = seg.clone();
        bad_pron.pronunciation_override = Some("bad123[x]".to_owned());
        let dec = evaluate_panel_verdicts(
            &panel,
            &[
                JudgeVerdict {
                    model_id: PRIMARY_JUDGE_MODEL.to_owned(),
                    family: JudgeFamily::Qwen,
                    approved: true,
                    hallucinated_guarantee: false,
                    pronunciation_error: false,
                    anchor_preserved: true,
                    rationale: "ok".to_owned(),
                },
                JudgeVerdict {
                    model_id: "meta-llama/Llama-4-Scout".to_owned(),
                    family: JudgeFamily::Llama,
                    approved: true,
                    hallucinated_guarantee: false,
                    pronunciation_error: false,
                    anchor_preserved: true,
                    rationale: "ok".to_owned(),
                },
                JudgeVerdict {
                    model_id: "mistralai/Mistral-Small-3.1".to_owned(),
                    family: JudgeFamily::Mistral,
                    approved: true,
                    hallucinated_guarantee: false,
                    pronunciation_error: false,
                    anchor_preserved: true,
                    rationale: "ok".to_owned(),
                },
            ],
            &bad_pron,
            &art,
        );
        assert!(!dec.approved);
    }

    #[test]
    fn studio_snapshot_emits_approved_json_and_gates_unapproved() {
        let art = sample_verus_artifact();
        let mut seg = translate_artifact(1, &art).unwrap();
        seg.omnivoice_tag = Some("[confirmation-en]".to_owned());

        for tag in OMNIVOICE_NONVERBAL_TAGS {
            assert!(is_valid_omnivoice_tag(tag));
        }
        assert!(!is_valid_omnivoice_tag("[unknown-tag]"));
        assert!(is_valid_prosody_timing(92, 350, 400));
        assert!(!is_valid_prosody_timing(200, 0, 0));

        // Unapproved segment refused fail-closed.
        assert!(matches!(
            build_studio_snapshot("Elysian Book", "Narrator", &[(seg.clone(), false)]),
            Err(DirectorError::UnapprovedSegment(_))
        ));

        // Invalid OmniVoice tag refused fail-closed.
        let mut bad_tag = seg.clone();
        bad_tag.omnivoice_tag = Some("[bogus]".to_owned());
        assert!(matches!(
            build_studio_snapshot("Elysian Book", "Narrator", &[(bad_tag, true)]),
            Err(DirectorError::InvalidOmnivoiceTag(_))
        ));

        let snap = build_studio_snapshot("Elysian Book", "Narrator", &[(seg, true)]).unwrap();
        let json = render_studio_snapshot_json(&snap);
        assert!(json.contains("\"schema\": \"calibre-studio.snapshot.v1\""));
        assert!(json.contains(PRIMARY_JUDGE_MODEL));
        assert!(json.contains("CC-BY-NC-4.0"));
        assert!(json.contains("\"tooltip_anchor_id\": \"tt-1\""));
        assert!(json.contains("[confirmation-en]"));
    }

    #[test]
    fn audit_ledger_counts_monotonically() {
        let ledger = DirectorAuditLedger::new();
        assert_eq!(ledger.next_cue_id(), 1);
        assert_eq!(ledger.next_cue_id(), 2);
        ledger.record_decision(true);
        ledger.record_decision(false);
        assert_eq!(ledger.totals(), (1, 1));
    }
}
