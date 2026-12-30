# elysian-forge-schema

Pure-safe (`#![forbid(unsafe_code)]`), zero-runtime-dependency schema and state
machine crate defining canonical entities, provenance mapping, untrusted text
isolation, and anti-loop multi-forge mirroring for the self-hosted Rust forge
and CI control plane (`DAB-1013`, `DAB-1012`).

## Modules

- `entities`: Canonical database entity types (`Repo`, `GitRef`, `PullRequest`,
  `Review`, `WorkItem`, `Milestone`, `Label`, `Comment`, `CiRun`, `CheckRun`,
  `Release`) and `ExternalForgeRef` provenance mappings. `WorkItem` aligns with
  `irontomb-core` concepts without depending on external repositories.
- `untrusted`: `UntrustedText` opaque isolation wrapper tagged by `TextOrigin`
  (`CanonicalOwner`, `ExternalImported`, `BotGenerated`). Imported or
  bot-generated text cannot coerce to plain strings or authorize control-plane
  or CI actions (`authorize_control_plane`, `authorize_action`).
- `reconcile`: Idempotent canonical-outward + safe-inbound anti-loop mirroring
  state machine (`decide_reconcile_raw`, `reconcile_event`, `next_epoch`) and
  atomic `MirrorFence` claim-once high-water epoch guard.

## Verification

- Host tests: `cargo test --locked`
- Miri (Tree Borrows, strict provenance, leak-ON):
  `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --lib`
- Loom DPOR:
  `LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" cargo test --release --lib`
- Kani (zero `kani::assume`):
  `cargo kani --solver cadical`
- Verus:
  `formal/verus/forge_schema_invariants.rs` (registered in
  `formal/proof-manifest.d/w57f-forge-schema.toml`)
