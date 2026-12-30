# elysian-pnr-sta-audit

Pure-safe (`#![forbid(unsafe_code)]`) independent Purple-Team security auditor
for Milestones M25 and M26 (`DAB-1439` through `DAB-1444`, `DAB-1213`).

## Attack Surfaces Covered

1. **Adversarial GPU placement poisoning (`placement_audit`, `85C`):** die bounds,
   site-type mismatch, cell overlap, fixed-pin moves, clock-region capacity
   overflow, and non-finite score rejection.
2. **Adversarial GPU routing & BVH poisoning (`routing_audit`, `85D`):** PIP
   short circuits across distinct nets, self-loops, clock-tree isolation,
   DRC spacing violations, missing sink connectivity, and BVH index bounds.
3. **PR/DFX frame-boundary escape (`dfx_audit`, `85F`):** static-region write
   blocking, disabled lock-latch rejection, cross-RP PPLOC enforcement, and
   overflow-free frame range checks.
4. **Malformed `SDF`/`SDC`/`VCD`/`FST` DoS & Tcl injection (`format_dos_audit`,
   `85A`/`85E`):** byte/depth/token/delay caps, control-byte stripping, and
   dangerous Tcl command rejection in `SDC`/`XDC` constraints.
5. **Formal solver & miter soundness (`solver_audit`, `85B`):** bounded BMC
   depth/clauses, port-count parity on LEC miters, and non-empty obligation IDs.
6. **Concurrent audit accounting (`audit_ledger`):** lock-free
   `AtomicPnrAuditLedger` verified with Loom DPOR.

## Usage

```sh
HOST_TARGET="$(rustc -vV | awk '/^host:/{print $2}')"
cargo run --manifest-path crates/elysian-pnr-sta-audit/Cargo.toml \
  --target "$HOST_TARGET" -- self-test
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
