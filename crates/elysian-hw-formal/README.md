# elysian-hw-formal

Clean-room, pure-safe (`#![forbid(unsafe_code)]`), zero-runtime-dependency Rust
engine for formal hardware verification and logical equivalence checking
(`DAB-1440`, `M25.4`).

## Capabilities

- **CDCL SAT solver (`sat`)**: Iterative Boolean Constraint Propagation (BCP),
  1-UIP-style clause learning with bounded learned-clause capacity, VSIDS-lite
  integer activity heuristic, non-chronological backjumping, resource limits,
  and an independent SAT witness verifier (`verify_model`).
- **Bounded circuit IR (`ts`)**: Non-recursive DAG node table with Tseitin CNF
  encoding and concrete bit-level simulation (`eval_circuit`).
- **Bounded Model Checking (`bmc`)**: Unrolls transition systems up to
  `MAX_BMC_DEPTH` and independently simulates every counterexample trace before
  reporting `BmcResult::Counterexample`.
- **PDR / IC3 frame solver (`pdr`)**: Monotone frame sequence, proof-obligation
  queue, literal-dropping inductive generalization, frame propagation, and an
  independent 3-check inductiveness verifier (`Init => Inv`, `Inv && T => Inv'`,
  `Inv => P`).
- **Logical Equivalence Checking (`lec`)**: Combinational XOR miter checks and
  sequential k-induction equivalence proofs with independently verified
  non-equivalence witnesses.
- **Proof-obligation exporter (`export`)**: Strict identifier sanitization
  emitting standalone Verus and Lean 4 obligations without escape tokens.
- **Absorbing verification latch (`latch`)**: Lock-free single-word monotonic
  outcome latch (`Pending -> Proved | Refuted | ResourceLimit`) verified with
  Loom DPOR.

## Commands

```text
elysian-hw-formal self-test
elysian-hw-formal demo-bmc
elysian-hw-formal demo-pdr
elysian-hw-formal demo-lec
elysian-hw-formal export-verus <name>
elysian-hw-formal export-lean4 <name>
```

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero GPL or CDDL source code is copied
or vendored.
