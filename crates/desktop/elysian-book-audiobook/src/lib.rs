//! Pure-safe EPUB 3, narration, tooltip, pronunciation, and StarDict Fictionary
//! compiler for *The Design and Implementation of the Elysian Realm Operating
//! System - As I've Written*.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod alignment;
pub mod epub;
pub mod json;
pub mod pronunciation;
pub mod registry;
pub mod stardict;
pub mod zip;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Errors returned by `elysian-book-audiobook` compilers and validators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AudiobookError {
    /// Pronunciation token or phoneme override violated contract rules.
    InvalidPronunciation(String),
    /// Archive path failed traversal or character validation.
    InvalidPath(String),
    /// Input or serialized format was malformed.
    InvalidFormat(String),
    /// Bounded safety cap was exceeded.
    LimitExceeded(&'static str),
    /// Checked integer arithmetic overflowed.
    Overflow,
}

#[cfg(all(test, not(loom)))]
mod tests {
    use crate::epub::{
        BookChapter, DEFAULT_REPO_BLOB_BASE, compile_annotated_epub, compile_narration_epub,
        has_balanced_quotes, is_narration_item_clean, parse_citation_index,
        split_dialogue_segments,
    };
    use crate::pronunciation::{
        GlossaryEntry, build_pronunciations, default_pronunciations, parse_glossary_md,
        render_pronunciations_json, validate_omnivoice_phoneme, validate_pronunciation_token,
    };
    use crate::registry::PublicationRegistry;
    use crate::stardict::{emit_stardict, parse_stardict_idx};
    use crate::zip::{crc32_ieee, is_safe_zip_path, read_stored_zip};

    #[test]
    fn pronunciation_validation_matches_contract() {
        for good in [
            "Elysia",
            "eh-lee-see-ah",
            "em ell kem seven six eight",
            "O'Neill",
            "Café",
        ] {
            assert!(validate_pronunciation_token(good).is_ok(), "failed {good}");
        }
        for bad in [
            "",
            "   ",
            "x86",
            "ML-KEM-768",
            "foo[bar]",
            "foo(bar)",
            "bad\nline",
        ] {
            assert!(
                validate_pronunciation_token(bad).is_err(),
                "expected reject for {bad:?}"
            );
        }
        let too_long = "a".repeat(65);
        assert!(validate_pronunciation_token(&too_long).is_err());
        assert!(validate_omnivoice_phoneme("eh-LEE-see-ah").is_ok());
        assert!(validate_omnivoice_phoneme("").is_err());
        assert!(validate_omnivoice_phoneme("bad\0nul").is_err());

        for entry in default_pronunciations().unwrap() {
            assert!(validate_pronunciation_token(&entry.spoken).is_ok());
        }
    }

    #[test]
    fn dialogue_splitting_balances_quotes() {
        let segs = split_dialogue_segments(r#"The kernel logs "panic: none" and exits."#);
        assert_eq!(segs.len(), 3);
        assert!(segs.iter().all(|(_, t)| has_balanced_quotes(t)));

        let unclosed = split_dialogue_segments("He said \u{201C}keep moving");
        assert_eq!(unclosed.len(), 2);
        assert!(unclosed.iter().all(|(_, t)| has_balanced_quotes(t)));
    }

    #[test]
    fn stardict_roundtrip_and_zip_crc() {
        let glossary = vec![
            crate::pronunciation::GlossaryEntry {
                term: "Verus".to_owned(),
                definition: "SMT verifier".to_owned(),
            },
            crate::pronunciation::GlossaryEntry {
                term: "ACS".to_owned(),
                definition: "Access Control Services".to_owned(),
            },
        ];
        let bundle = emit_stardict("Elysian Glossary", &glossary).unwrap();
        assert_eq!(bundle.word_count, 2);
        assert!(bundle.ifo.contains("version=2.4.2"));
        assert!(bundle.ifo.contains("sametypesequence=m"));
        let parsed = parse_stardict_idx(&bundle.idx, bundle.dict.len()).unwrap();
        assert_eq!(parsed[0].0, "ACS");
        assert_eq!(parsed[1].0, "Verus");

        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert!(is_safe_zip_path("OEBPS/content.opf"));
        assert!(!is_safe_zip_path("../evil"));
        assert!(!is_safe_zip_path("/abs/path"));
    }

    #[test]
    fn registry_slots_and_monotonic_ids() {
        let reg = PublicationRegistry::new(2);
        assert_eq!(reg.next_artifact_id(), 1);
        assert_eq!(reg.next_artifact_id(), 2);
        assert!(reg.try_acquire_slot());
        assert!(reg.try_acquire_slot());
        assert!(!reg.try_acquire_slot());
        assert_eq!(reg.active_count(), 2);
        reg.release_slot();
        assert_eq!(reg.active_count(), 1);
        reg.release_slot();
        assert_eq!(reg.active_count(), 0);
    }

    #[test]
    fn epub_and_narration_in_memory_roundtrip() {
        let citations = parse_citation_index(
            "| Key | Reference | DOI |\n| --- | --- | --- |\n| `lattuada2023verus` | Lattuada et al. | `10.1145/3586037` |\n",
        );
        let chapters = vec![BookChapter {
            filename: "ch01-sample.md".to_owned(),
            title: "Sample".to_owned(),
            markdown: "# Sample\n\nVerus proves \"safety\" {{cite:lattuada2023verus}}.\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n\n```rust\nfn demo() {}\n```\n".to_owned(),
        }];
        let glossary = parse_glossary_md(
            "| Term | Definition |\n| --- | --- |\n| **Verus** | SMT verifier |\n",
        );
        assert_eq!(glossary.len(), 1);
        let prons = build_pronunciations(&glossary).unwrap();
        let pron_json = render_pronunciations_json(&prons);
        assert!(pron_json.contains("elysian.pronunciations.v1"));
        let _ = GlossaryEntry {
            term: "ACS".to_owned(),
            definition: "Access Control Services".to_owned(),
        };

        let annotated =
            compile_annotated_epub("Sample", &chapters, &citations, DEFAULT_REPO_BLOB_BASE)
                .unwrap();
        assert_eq!(annotated.tooltips.len(), 2);
        let ann_zip = read_stored_zip(&annotated.epub_bytes).unwrap();
        assert_eq!(ann_zip[0].0, "mimetype");

        let narrated = compile_narration_epub("Sample Narration", &chapters).unwrap();
        assert_eq!(narrated.isolated_items, 2);
        let narr_zip = read_stored_zip(&narrated.epub_bytes).unwrap();
        assert_eq!(narr_zip[0].0, "mimetype");
        for (name, bytes) in &narr_zip {
            if name.starts_with("OEBPS/narr-") && name.ends_with(".xhtml") {
                assert!(is_narration_item_clean(std::str::from_utf8(bytes).unwrap()));
            }
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn end_to_end_compiles_real_book_sources() {
        let book_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/book/src");
        let cite_md = std::fs::read_to_string(book_dir.join("citation-index.md")).unwrap();
        let citations = parse_citation_index(&cite_md);
        assert!(
            citations.len() >= 27,
            "expected >= 27 citations, got {}",
            citations.len()
        );

        let glossary_md = std::fs::read_to_string(book_dir.join("glossary.md")).unwrap();
        let glossary = parse_glossary_md(&glossary_md);
        assert!(!glossary.is_empty());

        let prons = build_pronunciations(&glossary).unwrap();
        let pron_json = render_pronunciations_json(&prons);
        assert!(pron_json.contains("elysian.pronunciations.v1"));
        assert!(pron_json.contains("CC-BY-NC-4.0"));
        for p in &prons {
            assert!(validate_pronunciation_token(&p.spoken).is_ok());
        }

        let stardict = emit_stardict("Elysian Realm Technical Fictionary", &glossary).unwrap();
        let idx_entries = parse_stardict_idx(&stardict.idx, stardict.dict.len()).unwrap();
        assert_eq!(idx_entries.len(), stardict.word_count);

        let mut chapters = Vec::new();
        for name in ["ch01-introduction.md", "ch02-kernel-organization.md"] {
            let markdown = std::fs::read_to_string(book_dir.join(name)).unwrap();
            let title = markdown
                .lines()
                .find_map(|l| l.strip_prefix("# ").map(str::trim))
                .unwrap_or(name)
                .to_owned();
            chapters.push(BookChapter {
                filename: name.to_owned(),
                title,
                markdown,
            });
        }

        let annotated = compile_annotated_epub(
            "Elysian Realm Book",
            &chapters,
            &citations,
            DEFAULT_REPO_BLOB_BASE,
        )
        .unwrap();
        assert!(!annotated.tooltips.is_empty());
        assert!(annotated.tooltips_json.contains("https://doi.org/"));
        let ann_zip = read_stored_zip(&annotated.epub_bytes).unwrap();
        assert_eq!(ann_zip[0].0, "mimetype");
        assert_eq!(ann_zip[0].1, b"application/epub+zip");

        let narrated = compile_narration_epub("Elysian Realm Narration", &chapters).unwrap();
        assert!(narrated.spoken_segments > 0);
        assert!(narrated.isolated_items > 0);
        let narr_zip = read_stored_zip(&narrated.epub_bytes).unwrap();
        assert_eq!(narr_zip[0].0, "mimetype");
        for (name, bytes) in &narr_zip {
            if name.starts_with("OEBPS/narr-") && name.ends_with(".xhtml") {
                let text = std::str::from_utf8(bytes).unwrap();
                assert!(is_narration_item_clean(text), "dirty narration item {name}");
            }
        }
    }
}
