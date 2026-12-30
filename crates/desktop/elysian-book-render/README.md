# elysian-book-render

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external
runtime dependencies) final rendering and alignment stage built on
`elysian-book-audiobook` and `elysian-book-director`:

1. **Distribution & voice license gate** (`policy.rs`):
   `DistributionProfile::NonCommercial` permits `OmniVoice` (`CC-BY-NC-4.0`)
   only with attribution; `DistributionProfile::Commercial` strictly refuses
   `CC-BY-NC-4.0` weights and routes to `DesignedOriginalFallback`.
2. **Whisper STT QA gate** (`qa.rs`): integer basis-point Levenshtein WER
   thresholding, required technical/formal term recall, cross-LLM semantic
   regression rejection, and per-chapter pass/retry stats.
3. **Chaptered M4B & sealed `ReadAlongBundle` Whispersync aligner** (`align.rs`):
   monotonic dynamic-programming anchor alignment enforcing `<= 150 ms` p95
   drift, `O(log n)` binary-search anchor seek, and `;FFMETADATA1` M4B chapter
   emission.
4. **Reproducible FIPS 180-4 SHA-256 build manifest** (`manifest.rs`): pure-Rust
   SHA-256 with NIST test vectors and deterministic JSON serialization.
5. **Lock-free `RenderBatchLedger`** (`worker.rs`): concurrent track sequence
   allocation and outcome accounting (`#[cfg(all(test, loom))]`).

Zero large audio binaries or CC-BY-NC model weights are stored in git.

## Verification

- Host unit tests (incl. NIST SHA-256 vectors, DP alignment, `O(log n)` seek,
  WER/retry stats, and commercial license gating).
- Strict-provenance Miri Tree Borrows (leak-ON).
- Loom DPOR concurrency tests (`cfg(all(test, loom))`).
- Zero-`kani::assume` Kani/CBMC bounded model checking.
- Direct Verus proofs (`formal/verus/book_render_invariants.rs`, registered via
  `formal/proof-manifest.d/w62h-book-render.toml`).
