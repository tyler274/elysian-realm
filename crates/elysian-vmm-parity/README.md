# elysian-vmm-parity

Pure-safe Rust (`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`) VMM parity
subsystem models composable with `elysian-vmm` (`M46.6`, `DAB-1948`).

## Modules

- `gfx`: `rutabaga_gfx`-style GPU capset allowlist, bounded resource registry,
  overflow-checked buffer sizing, and detached-host poison semantics.
- `xhci`: xHCI USB slot/TRB-ring bounds, guest DMA range validation, and
  surprise-detach abort enforcement.
- `pflash`: SMM `pflash` tamper-resistance state machine with write-protect
  gating and an absorbing lock-down latch.
- `latch`: single-word atomic lifecycle latch (`core`/`loom` compatible) with
  disjoint bit packing and monotonic epoch.
- `audit`: 4-point `M46` parity and security audit evaluator (explicitly marking
  live KVM/silicon checks as `DeferredHardware`).
- `main`: CLI providing `--audit` and `--bench` release microbenchmarks.

## Build & Verify

```sh
cargo test -p elysian-vmm-parity
cargo run --release -p elysian-vmm-parity -- --audit
cargo run --release -p elysian-vmm-parity -- --bench
```
