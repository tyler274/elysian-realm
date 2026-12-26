# elysian-pw-cli

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` PipeWire CLI subcommand dispatcher and deterministic JSON/table formatter suite covering `pw-cli`, `pw-top`, `pw-dump`, `pw-link`, `pw-cat`, and `pw-metadata`.

## Safety and Verification

- `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` with zero external runtime or C/C++ dependencies.
- Argument parsing rejects empty inputs, over-length arguments (`> 128`), control bytes, `..` traversal, and shell metacharacters.
- JSON output strictly escapes control characters, quotes, and backslashes.
- Formal proofs live in `formal/verus/w97c_libjack_cli.rs` (`formal/proof-manifest.d/w97c-libjack-cli.toml`), `src/kani_proofs.rs`, and `src/loom_tests.rs`.
