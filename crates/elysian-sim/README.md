# elysian-sim

Clean-room (`MIT OR Apache-2.0`), pure-Rust, `#![forbid(unsafe_code)]` dual-engine HDL
timing and levelized compiled simulator for the Elysian Realm EDA stack.

## Capabilities

- **IEEE 4-state logic (`logic`)**: Full `0`/`1`/`X`/`Z` truth tables (`not4`, `buf4`,
  `and4`, `or4`, `xor4`, `nand4`, `nor4`, `xnor4`, `mux2_4`) and tri-state bus resolution
  (`resolve4`).
- **Delta-cycle event-driven timing engine (`event_sim`)**: Deterministic min-heap
  ordering `(time_ps, delta, seq)`, inertial and transport delay scheduling, SDF delay
  annotation by timing corner (`min`/`typ`/`max`), and fail-closed bounds on simulation
  time, delta cycles per timestamp, and queued events.
- **Levelized compiled engine (`compiled_sim`)**: Topological DAG levelization with
  deterministic combinational-loop detection, two-phase clock-edge flip-flop updates, and
  built-in cycle-for-cycle equivalence checking against `EventSim`.
- **Bounded SDF parser & validator (`sdf`)**: Clean-room `min:typ:max` triplet parser
  enforcing input byte, entry count, and nesting caps plus `min <= typ <= max` ordering.
- **Bounded VCD and binary trace writer (`trace`)**: IEEE 1364 VCD output and a
  clean-room framed binary trace codec (`ELYFST01` magic + varint timestamp deltas +
  FNV-1a checksum + strict decoder). Both enforce hard `max_signals`, `max_samples`, and
  `max_bytes` caps and sanitize signal identifiers against command/newline injection.
- **Cancellation & progress latch (`cancel`)**: Single-word lock-free absorbing cancel
  latch with Loom DPOR concurrency tests.
- **Differential oracle interface (`oracle`)**: Optional hook for comparing simulation
  output against external tools (such as `verilator`, `iverilog`, or `ghdl`) when
  installed; reports `Unavailable` honestly when absent.

## Clean-Room & Security Notes

- Zero code is copied from GPL/CDDL simulators or waveform viewers (Verilator, Icarus,
  GHDL, GTKWave). The `ELYFST01` binary codec is a clean-room bounded trace format.
- Both `src/lib.rs` and `src/main.rs` enforce `#![forbid(unsafe_code)]`.
- All parsers, event queues, netlist builders, and trace writers enforce hard capacity
  bounds and fail closed without panicking.

## CLI

```sh
cargo run -p elysian-sim -- self-test
cargo run -p elysian-sim -- demo --corner typ --format vcd --max-bytes 4096
cargo run -p elysian-sim -- demo --corner max --format fst --max-bytes 4096
```

## Formal Verification

- Standalone Verus proof: `formal/verus/w85a_sim_timing.rs`
- Proof manifest: `formal/proof-manifest.d/w85a-sim.toml`
- Kani harnesses: `src/kani_proofs.rs` (zero `kani::assume`)
- Loom DPOR tests: `src/cancel.rs` (`#[cfg(all(test, loom))]`)
- Miri Tree Borrows strict-provenance leak-ON compatible
