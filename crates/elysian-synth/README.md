# elysian-synth

Clean-room, pure-Rust, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` RTL
synthesis, AIG/MIG optimization, and FPGA technology mapping engine for the
Elysian EDA stack (`DAB-1438`, Milestone M25.2). Licensed `MIT OR Apache-2.0`
with zero GPL/YosysHQ/ABC source code copied and zero external runtime
dependencies.

## Modules

- `ir_bridge`: Self-contained typed synthesis IR (`NetSignal`, `SynthDesign`,
  `MacPattern`, `BramPattern`) and `SynthInputIr` trait decoupling `elysian-synth`
  from frontend crates while enforcing fail-closed topological and capacity caps.
- `aig`: And-Inverter Graph (AIG) and Majority-Inverter Graph (MIG) builder with
  structural hashing (strashing), constant propagation, complement annihilation,
  iterative dead-code elimination (DCE), bounded balanced-tree depth rewriting,
  exhaustive truth-table equivalence checking (`N <= 12`), and lock-free
  `AtomicSynthStats` telemetry.
- `techmap`: Bounded `K`-LUT (`K in 2..=6`) cut enumeration and area/depth cover
  mapping with exact 64-bit `INIT` truth-table masks, `DSP48E2` MAC inference,
  `LutRam`/`Bram18k`/`Bram36k` inference, deterministic `ELYSIAN_NETLIST v1`
  emission, and mapped-netlist truth-table equivalence verification.

## Verification

- Host unit/adversarial tests verifying strashing, DCE, balancing, `K`-LUT
  (`K = 2..=6`), `DSP48E2`, `BRAM`, deterministic netlist output, and exhaustive
  `2^N` equivalence (including mutated-`INIT` fault detection).
- Kani zero-`kani::assume` harnesses for `AigLit` bit-packing, `K`-LUT bounds,
  `DSP48E2` tile counts, `BRAM` classification, and `AtomicSynthStats` packing.
- Loom DPOR models for concurrent `AtomicSynthStats` updates and absorbing
  equivalence-failure latching.
- Miri Tree Borrows + strict provenance checks (leak detection enabled).
- Standalone Verus invariants in `formal/verus/w84e_synth_aig_lut.rs`.

## External Oracles

Optional differential comparisons against external `yosys` or `abc` binaries are
`[env-blocked]` when those binaries are absent from the host environment; all
synthesis correctness checks run natively via the built-in truth-table
equivalence verifier.
