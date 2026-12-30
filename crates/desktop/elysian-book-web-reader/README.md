# elysian-book-web-reader

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external
runtime dependencies) final `[M15.4]` web reader bundle and JSON/HTML API
contract for `calibre-web` and `DabneyMoeWebsite` (`/elysian/book`), layered
directly on `elysian-book-audiobook`, `elysian-book-director`, and
`elysian-book-render`:

1. **XSS-safe escaping & URL allowlist** (`escape.rs`): strict HTML/attribute
   escaping and fail-closed `is_safe_href` rejecting `javascript:`, `data:`,
   `vbscript:`, protocol-relative `//`, quotes, whitespace, and control chars.
2. **WCAG 2.2 AA accessibility validator** (`a11y.rs`): enforces keyboard nav,
   `aria-live="polite"`, `aria-describedby`, `role="main"`, `tabindex="0"`,
   `prefers-reduced-motion: reduce`, visible focus ring, and `>= 4.5:1`
   contrast (`450` x100).
3. **Interactive Whispersync + proof-tooltip bundle** (`bundle.rs`): exposes
   `/elysian/book` API contract JSON, `O(log n)` binary-search seek endpoint
   backed by `ReadAlongBundle::seek_anchor_ms`, and self-contained escaped
   HTML5 reader output.
4. **Lock-free `WebReaderSessionLedger`** (`session.rs`): concurrent seek and
   tooltip telemetry (`#[cfg(all(test, loom))]`).

Zero audio binaries, model weights, or raw unescaped HTML are emitted.

## Verification

- Host unit tests (XSS injection tests, `O(log n)` seek API, WCAG checks,
  complete `ReadAlongBundle` -> HTML/JSON roundtrip).
- Strict-provenance Miri Tree Borrows (leak-ON).
- Loom DPOR concurrency tests (`cfg(all(test, loom))`).
- Zero-`kani::assume` Kani/CBMC bounded model checking.
- Direct Verus proofs (`formal/verus/book_web_reader_invariants.rs`,
  registered via `formal/proof-manifest.d/w63h-book-web-reader.toml`).
