# elysian-oci-containment

Pure-safe (`#![forbid(unsafe_code)]`) rootless OCI 3-tier containment policy
engine, ZFS ephemeral dataset auto-reaping state machine, and permissive Rust
adoption manifest (`DAB-599`).

## Components

- `subid`: overflow-safe UID/GID subid range validator enforcing non-overlap in
  both host and container namespaces and forbidding host root (`0`) mapping.
- `caps`: 3-tier containment policy evaluator (`Tier1UserNs`,
  `Tier2LandlockSeccomp`, `Tier3MicroVmZfs`) computing the monotone
  intersection of requested, `seccomp`, Landlock, Capsicum, and tier-ceiling
  capability masks.
- `dataset`: lock-free `DatasetPool<N>` with strict state transitions
  (`Free -> Allocating -> Mounted -> Reaping -> Reaped -> Free`), RAII
  `EphemeralDatasetGuard` auto-reaping on drop, and byte-slice ZFS dataset name
  validation.
- `edera`: fail-closed permissive license allowlist and adoption manifest for
  container/isolation Rust crates.

## Verification

- Host tests: `cargo test --locked`
- Clippy & rustdoc: `cargo clippy --locked --all-targets -- -D warnings`
- Loom DPOR: `LOOM_MAX_PREEMPTIONS=2 cargo test --locked --release --lib --features loom`
- Miri (Tree Borrows, leak detection on): `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test --locked --target x86_64-unknown-linux-gnu`
- Kani (zero `kani::assume`): `cargo kani --solver cadical -j --output-format=terse`
- Verus: `formal/verus/oci_zfs_containment_invariants.rs`
