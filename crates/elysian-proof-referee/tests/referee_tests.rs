//! Integration and negative-mutation tests for `elysian-proof-referee`.

#[cfg(not(miri))]
use elysian_proof_referee::probe_single_kernel;
use elysian_proof_referee::{
    RefereeError, build_proof_atlas, parse_json, parse_ndjson, verify_submission,
};

const META: &str =
    "{\"meta\":{\"format\":{\"version\":\"3.1.0\"},\"lean\":{\"version\":\"4.35.0\"}}}\n";

fn challenge_doc() -> String {
    format!(
        "{META}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"elysia_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"u\"}}}}\n\
{{\"in\":3,\"str\":{{\"pre\":0,\"str\":\"A\"}}}}\n\
{{\"il\":1,\"param\":2}}\n\
{{\"ie\":1,\"sort\":1}}\n\
{{\"ie\":2,\"bvar\":0}}\n\
{{\"ie\":3,\"forallE\":{{\"name\":3,\"type\":1,\"body\":2}}}}\n\
{{\"thm\":{{\"name\":1,\"levelParams\":[2],\"type\":3}}}}\n"
    )
}

fn valid_solution_doc(axiom_name: &str) -> String {
    format!(
        "{META}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"elysia_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"v\"}}}}\n\
{{\"in\":3,\"str\":{{\"pre\":0,\"str\":\"B\"}}}}\n\
{{\"in\":4,\"str\":{{\"pre\":0,\"str\":\"{axiom_name}\"}}}}\n\
{{\"in\":5,\"str\":{{\"pre\":0,\"str\":\"helper\"}}}}\n\
{{\"in\":6,\"str\":{{\"pre\":0,\"str\":\"unused\"}}}}\n\
{{\"il\":1,\"param\":2}}\n\
{{\"ie\":1,\"sort\":1}}\n\
{{\"ie\":2,\"bvar\":0}}\n\
{{\"ie\":3,\"forallE\":{{\"name\":3,\"type\":1,\"body\":2}}}}\n\
{{\"ie\":4,\"const\":{{\"name\":4,\"us\":[]}}}}\n\
{{\"ie\":5,\"const\":{{\"name\":5,\"us\":[]}}}}\n\
{{\"ie\":6,\"mdata\":{{\"expr\":3}}}}\n\
{{\"axiom\":{{\"name\":4,\"levelParams\":[],\"type\":1}}}}\n\
{{\"thm\":{{\"name\":5,\"levelParams\":[],\"type\":1,\"value\":4}}}}\n\
{{\"thm\":{{\"name\":1,\"levelParams\":[2],\"type\":6,\"value\":5}}}}\n"
    )
}

#[test]
fn accepts_alpha_equivalent_solution_with_mdata_and_helper_lemma() {
    let ch = parse_ndjson(&challenge_doc()).unwrap();
    let sol = parse_ndjson(&valid_solution_doc("propext")).unwrap();
    let verdict = verify_submission(&ch, &sol, &[]).unwrap();
    assert_eq!(verdict.verified_theorems, vec!["elysia_thm"]);
    assert_eq!(verdict.axioms_used, vec!["propext"]);

    let atlas = build_proof_atlas(&sol);
    assert_eq!(atlas.theorems.len(), 2);
    let json = atlas.to_json();
    assert!(json.contains("\"transitive_cone_count\":2"));
    assert!(atlas.to_markdown().contains("`elysia_thm`"));
    assert!(atlas.to_dot().contains("\"elysia_thm\" -> \"helper\""));
}

#[test]
fn rejects_all_four_negative_mutation_gates() {
    let ch = parse_ndjson(&challenge_doc()).unwrap();

    // (a) Mutated / weakened statement.
    let mutated = format!(
        "{META}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"elysia_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"u\"}}}}\n\
{{\"ie\":1,\"sort\":0}}\n\
{{\"thm\":{{\"name\":1,\"levelParams\":[2],\"type\":1,\"value\":1}}}}\n"
    );
    assert!(matches!(
        verify_submission(&ch, &parse_ndjson(&mutated).unwrap(), &[]),
        Err(RefereeError::StatementMismatch { .. })
    ));

    // (b) Custom / unpermitted axiom + compiler trust axioms.
    for bad_ax in ["customAxiom", "Lean.ofReduceBool", "Lean.trustCompiler"] {
        let sol = parse_ndjson(&valid_solution_doc(bad_ax)).unwrap();
        assert!(matches!(
            verify_submission(&ch, &sol, &[]),
            Err(RefereeError::ForbiddenAxiom { axiom, .. }) if axiom == bad_ax
        ));
    }

    // (c) sorryAx.
    let sorry_sol = parse_ndjson(&valid_solution_doc("sorryAx")).unwrap();
    assert!(matches!(
        verify_submission(&ch, &sorry_sol, &[]),
        Err(RefereeError::ForbiddenAxiom { axiom, .. }) if axiom == "sorryAx"
    ));

    // (d) Cyclic declaration dependency (indirect 2-cycle).
    let cyclic = format!(
        "{META}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"elysia_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"u\"}}}}\n\
{{\"in\":3,\"str\":{{\"pre\":0,\"str\":\"A\"}}}}\n\
{{\"in\":4,\"str\":{{\"pre\":0,\"str\":\"cycle_b\"}}}}\n\
{{\"il\":1,\"param\":2}}\n\
{{\"ie\":1,\"sort\":1}}\n\
{{\"ie\":2,\"bvar\":0}}\n\
{{\"ie\":3,\"forallE\":{{\"name\":3,\"type\":1,\"body\":2}}}}\n\
{{\"ie\":4,\"const\":{{\"name\":4,\"us\":[]}}}}\n\
{{\"ie\":5,\"const\":{{\"name\":1,\"us\":[]}}}}\n\
{{\"thm\":{{\"name\":1,\"levelParams\":[2],\"type\":3,\"value\":4}}}}\n\
{{\"thm\":{{\"name\":4,\"levelParams\":[],\"type\":1,\"value\":5}}}}\n"
    );
    assert!(matches!(
        verify_submission(&ch, &parse_ndjson(&cyclic).unwrap(), &[]),
        Err(RefereeError::CycleDetected(_))
    ));
}

#[test]
fn rejects_axiom_substituting_for_theorem_and_bad_format_version() {
    let ch = parse_ndjson(&challenge_doc()).unwrap();
    let cheated = format!(
        "{META}\
{{\"in\":1,\"str\":{{\"pre\":0,\"str\":\"elysia_thm\"}}}}\n\
{{\"in\":2,\"str\":{{\"pre\":0,\"str\":\"u\"}}}}\n\
{{\"in\":3,\"str\":{{\"pre\":0,\"str\":\"A\"}}}}\n\
{{\"il\":1,\"param\":2}}\n\
{{\"ie\":1,\"sort\":1}}\n\
{{\"ie\":2,\"bvar\":0}}\n\
{{\"ie\":3,\"forallE\":{{\"name\":3,\"type\":1,\"body\":2}}}}\n\
{{\"axiom\":{{\"name\":1,\"levelParams\":[2],\"type\":3}}}}\n"
    );
    assert!(matches!(
        verify_submission(&ch, &parse_ndjson(&cheated).unwrap(), &[]),
        Err(RefereeError::StatementMismatch { .. })
    ));

    let wrong_ver = "{\"meta\":{\"format\":{\"version\":\"2.0.0\"}}}\n";
    assert!(matches!(
        parse_ndjson(wrong_ver),
        Err(RefereeError::UnsupportedFormatVersion(v)) if v == "2.0.0"
    ));
    assert!(matches!(
        parse_ndjson("{}\n"),
        Err(RefereeError::MissingMetaHeader)
    ));
    assert!(parse_json("{\"a\":1,\"a\":2}").is_err());
    assert!(parse_json("{\"a\":1} trailing").is_err());
}

#[test]
#[cfg(not(miri))]
fn probe_missing_kernel_reports_unavailable_honestly() {
    let p = probe_single_kernel("elysian-nonexistent-kernel-checker-xyz");
    assert!(!p.available);
    assert_eq!(p.note, "unavailable");
    assert_eq!(p.version, None);
}
