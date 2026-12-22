# elysian-book-citations

Pure-safe DOI and source-code line-range tooltip citation validator for *"The Design and Implementation of the Elysian Realm Operating System - As I've Written"* and companion papers `P1`-`P8`.

Part of the **Elysian Systems Stack**: [PhiLia093](https://github.com/tyler274/PhiLia093) | [Elysia](https://github.com/tyler274/Elysia) | [ElyLD](https://github.com/tyler274/ElyLD) | [ElyMalloc](https://github.com/tyler274/ElyMalloc) | [elysian-realm](https://github.com/tyler274/elysian-realm).

## Usage

```toml
[dependencies]
elysian-book-citations = "0.1.0"
```

Validate BibTeX keys, DOI syntax, commit SHAs, source line-range bounds, and HTML-escaped tooltip output before publishing book or paper revisions.

## Safety and Verification

- `#![forbid(unsafe_code)]` with zero external runtime dependencies.
- Verified with host unit tests (including `docs/references/references.bib` auditing), strict-provenance Miri Tree Borrows, and zero-`kani::assume` Kani/CBMC harnesses.

## Links and License

- Repository: https://github.com/tyler274/elysian-realm
- Book & Papers: https://github.com/tyler274/elysian-realm/tree/main/docs
- License: MIT OR Apache-2.0.
