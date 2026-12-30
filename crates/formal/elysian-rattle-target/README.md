# elysian-rattle-target

Clean-room, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0` crate implementing the
freestanding `no_std` cross-ISA (`x86_64`, `aarch64`, and `riscv64`) Rattle kernel
target specification, low-level ABI/MMIO/privileged-assembly contract checkers,
clean-cache `antt-core` verdict binding, uniform 4-model deterministic trace
export (`x86_64`, `aarch64`, `riscv64`, `uefi`), and verified pure-safe pilot
models (`DAB-3419`, Milestone `M50.6`; extended in `DAB-3458`, Milestone `M56.1`).

## Modules

- `target`: Canonical `x86_64-elysia-none`, `aarch64-elysia-none`, and
  `riscv64-elysia-none` target specs enforcing `no_std`, `ElyLD`, `ElyMalloc`,
  `panic = abort`, disabled `x86_64` red-zone, stack alignment, and UEFI
  handover parity via `elysian-uefi-model` (failing closed for `riscv64`).
- `layout`: Validators for `repr(packed)` structs (no direct unaligned refs,
  monotonic non-overlapping fields), `repr(C)` enums (unique in-range tags,
  exhaustive match), volatile MMIO accesses (effective `UC`/`WC` check via
  `elysian-x86-model-oracle`, `DSB` barrier check via `elysian-aarch64-model`,
  and canonical VA / PMP checks via `elysian-riscv64-model`), and privileged
  kernel `asm fn` contracts (`Ring0`, `El1`/`El2`, `Supervisor`/`Machine`).
- `verdict`: Clean-cache `antt-core` verdict binding using
  `elysian-antt-bridge` (`validate_cache_config`, `parse_show_output`,
  `AxiomPolicy::core_only()`, non-zero artifact digest, zero-error gate).
- `cross_isa`: Uniform clean-room bindings and deterministic JSON/FNV-1a trace
  export across all four Elysian machine models (`elysian-x86-model-oracle`,
  `elysian-aarch64-model`, `elysian-riscv64-model`, and `elysian-uefi-model`)
  for external black-box differential verification (`M56.2`).
- `pilots`: Pure-safe reference models for the `ElyMalloc` slab/quarantine core
  (generation-checked tokens, FIFO quarantine ring, conservation invariant) and
  AVX-512/NEON/SVE/RVV memory-scrubber kernel contracts referencing
  `elysian-x86-model-oracle`, `elysian-aarch64-model`, and
  `elysian-riscv64-model`.
- `latch`: Single-word lock-free absorbing `AtomicRattleTargetLatch`.

## Verification

- Formal proofs: `formal/verus/m50_6_rattle_target.rs`,
  `formal/lean/M50_6RattleTarget.lean`,
  `formal/proof-manifest.d/m50-6-rattle-target.toml`,
  `formal/verus/m56_1_rattle_cross_isa.rs`,
  `formal/lean/M56_1RattleCrossIsa.lean`, and
  `formal/proof-manifest.d/m56-1-rattle-cross-isa.toml`.
- Concurrency and bounded model checks: `src/loom_tests.rs` (`--cfg loom`) and
  `src/kani_proofs.rs` (zero `kani::assume`).
- Declarative Nix bootstrap module: `nix/modules/elysian-rattle.nix`
  (`enable = false` default, zero-IFD).
