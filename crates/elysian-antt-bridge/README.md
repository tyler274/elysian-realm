# elysian-antt-bridge

Clean-room, pure-safe (`#![forbid(unsafe_code)]`) embedding bridge for the AnTT
proof engine (`DAB-3414`, Milestone M50.1).

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero external runtime dependencies and
zero C dependencies.

## Modules

- `cache`: isolated `ANTT_CACHE_DIR` validator rejecting relative paths, bare
  `/`, traversal segments, backslashes, control bytes, and case-insensitive
  shared/untrusted/protected roots (`/tmp`, `/var/tmp`, `/boot`, `/dev`, `/etc`,
  `/proc`, `/sys`, `/rpool`, `/var/lib/sbctl`, `/home`).
- `project`: typed `antt-project.json` model and bounded validator enforcing
  unique dependency names, safe module paths, bounded sizes/counts, and acyclic
  module graphs.
- `verifier`: strict `antt-core --show` report parser and axiom/extension
  allowlist gate rejecting unknown axioms, `sorry`, `admit`, `unsafe`,
  `trust_me`, and disallowed extensions.
- `lsp`: bounded JSON-RPC 2.0 `Content-Length` framing helpers for `antt-lsp`
  (header count/line caps, body size cap, UTF-8 validation, strict numeric IDs,
  and JSON string escaping).
- `blueprint`: typed `mimalloc -> ElyMalloc` and `libc -> elysian-sys` swap
  blueprint model for `tyler274/rattle/antt`.
- `latch`: lock-free single-word `AtomicAnttLatch` (`#[cfg(all(test, loom))]`)
  packing `(seq, active, fault)` with an irreversible absorbing fault bit.

## Companion Artifacts

- Zero-IFD NixOS module: `nix/modules/elysian-antt.nix` (`enable = false` by default).
- Swap blueprint doc: `docs/architecture/antt-elymalloc-elysian-sys-blueprint.md`.
- Formal models: `formal/verus/m50_1_antt_bridge.rs`,
  `formal/lean/M50_1AnttBridge.lean`, and
  `formal/proof-manifest.d/m50-1-antt-bridge.toml`.

## Verification

- Unit/integration tests: `cargo test -p elysian-antt-bridge`
- Kani: `cargo kani -p elysian-antt-bridge`
- Loom DPOR: `RUSTFLAGS="--cfg loom" cargo test -p elysian-antt-bridge --release`
- Miri Tree Borrows: `cargo +nightly miri test -p elysian-antt-bridge`
