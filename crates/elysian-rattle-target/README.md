# elysian-rattle-target

Clean-room, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0` crate implementing the
freestanding `no_std` dual-arch (`x86_64` and `aarch64`) Rattle kernel target
specification, low-level ABI/MMIO/privileged-assembly contract checkers,
clean-cache `antt-core` verdict binding, and verified pure-safe pilot models
for `DAB-3419` (Milestone `M50.6`).

## Modules

- `target`: Canonical `x86_64-elysia-none` and `aarch64-elysia-none` target
  specs enforcing `no_std`, `ElyLD`, `ElyMalloc`, `panic = abort`, disabled
  `x86_64` red-zone, stack alignment, and UEFI handover parity via
  `elysian-uefi-model`.
- `layout`: Validators for `repr(packed)` structs (no direct unaligned refs,
  monotonic non-overlapping fields), `repr(C)` enums (unique in-range tags,
  exhaustive match), volatile MMIO accesses (effective `UC`/`WC` check via
  `elysian-x86-model-oracle` and `DSB` barrier check via
  `elysian-aarch64-model`), and privileged kernel `asm fn` contracts.
- `verdict`: Clean-cache `antt-core` verdict binding using
  `elysian-antt-bridge` (`validate_cache_config`, `parse_show_output`,
  `AxiomPolicy::core_only()`, non-zero artifact digest, zero-error gate).
- `pilots`: Pure-safe reference models for the `ElyMalloc` slab/quarantine core
  (generation-checked tokens, FIFO quarantine ring, conservation invariant) and
  AVX-512/NEON/SVE memory-scrubber kernel contracts referencing
  `elysian-x86-model-oracle` and `elysian-aarch64-model`.
- `latch`: Single-word lock-free absorbing `AtomicRattleTargetLatch`.

## Verification

- Formal proofs: `formal/verus/m50_6_rattle_target.rs`,
  `formal/lean/M50_6RattleTarget.lean`, and
  `formal/proof-manifest.d/m50-6-rattle-target.toml`.
- Concurrency and bounded model checks: `src/loom_tests.rs` (`--cfg loom`) and
  `src/kani_proofs.rs` (zero `kani::assume`).
- Declarative Nix bootstrap module: `nix/modules/elysian-rattle.nix`
  (`enable = false` default, zero-IFD).
