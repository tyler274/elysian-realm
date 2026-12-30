# elysian-book-director

Pure-safe (`#![forbid(unsafe_code)]`, zero external runtime dependencies)
narration director layered directly on `elysian-book-audiobook`:

1. **Formal-proof & code-block narration translator** (`translator.rs`):
   translates Verus, Kani, Loom, Miri, Lean 4, math expressions, and code
   blocks into spoken narration segments paired verbatim with exact
   `tooltip_anchor_id` values and formal-verification badges.
2. **Cross-LLM judge panel** (`judge.rs`): requires primary model
   `MobiusDevelopment/Qwen4-35B-A3B-Uncensored-A8E4-128K` plus at least one
   additional distinct open-weight model family, failing closed on any
   transport error, hallucinated guarantee, pronunciation violation, missing
   anchor, or rejection.
3. **`calibre-studio`-compatible `StudioSnapshot` JSON emitter** (`snapshot.rs`):
   refuses to emit any unapproved cue, attaches deterministic pace/pause and
   allowlisted `k2-fsa/OmniVoice` prosody cues (`CC-BY-NC-4.0` gated), and
   reuses `elysian-book-audiobook::json::push_json_str`.
4. **Lock-free `DirectorAuditLedger`** (`ledger.rs`): tracks approved/rejected
   counts and monotonic cue sequence IDs (`cfg(loom)`-aware).

## Verification

- Host unit tests (including mocked multi-family judge transport tests).
- Strict-provenance Miri Tree Borrows (leak-ON).
- Loom DPOR concurrency verification on `DirectorAuditLedger`.
- Zero-`kani::assume` Kani/CBMC bounded model checking.
- Direct Verus proofs (`formal/verus/book_director_invariants.rs`, registered
  via `formal/proof-manifest.d/w60c-book-director.toml`).
