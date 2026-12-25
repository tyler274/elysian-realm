# elysian-book-audiobook

Pure-safe (`#![forbid(unsafe_code)]`, zero runtime external dependencies)
compiler turning `docs/book/src/*.md`, `citation-index.md`, and `glossary.md`
into four deterministic artifacts:

1. **Annotated EPUB 3 + `tooltips.json`**: maps every `{{cite:<key>}}` marker
   and formal-proof anchor to a source permalink, crate/symbol reference, and
   `Verus` / `Kani` / `Loom` / `Miri` / `Lean 4` badge status with EPUB 3
   `<aside epub:type="footnote">` popup notes.
2. **Clean narration EPUB 3**: isolates `<figure>`, `<table>`, and raw
   code/proof listings into standalone non-narration spine items (`linear="no"`)
   while preserving balanced dialogue/quote splitting for TTS engines.
3. **`pronunciations.json`**: validates every spoken token against the
   `calibre-studio::session::validate_pronunciation_token` contract (`1..=64`
   Unicode alphabetic characters, spaces, apostrophes, or hyphens; zero digits
   or brackets) with optional `omnivoice_phoneme` overrides.
4. **StarDict technical Fictionary (`.ifo` / `.idx` / `.dict`)**: produces a
   lexicographically sorted, bounds-checked StarDict 2.4.2 bundle from the
   book's glossary entries.

## Verification

- Host unit tests (including end-to-end compilation of `docs/book/src/`).
- Strict-provenance Miri Tree Borrows (leak-ON).
- Loom DPOR concurrency checks on `PublicationRegistry` (`cfg(loom)`).
- Zero-`kani::assume` Kani/CBMC bounded model checking.
- Direct Verus specification proofs (`formal/verus/book_audiobook_invariants.rs`,
  registered via `formal/proof-manifest.d/w57h-book-audiobook.toml`).
