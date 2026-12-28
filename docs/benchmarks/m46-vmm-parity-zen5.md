# M46 Pure-Rust VMM Parity Zen 5 Release Benchmarks (`DAB-1948`)

Measured in-process release timings for the pure-safe `elysian-vmm` and
`elysian-vmm-parity` hot paths (`#![forbid(unsafe_code)]`, zero external C
dependencies).

## Testbed

- CPU: `AMD Ryzen 9 9950X3D 16-Core Processor` (`x86_64`, 32 logical CPUs)
- Build: `cargo +1.100.1 run --release -p elysian-vmm-parity -- --audit --bench`
- Date: `2026-12-28`

## Measured Results

| Benchmark | Iterations | Total (ns) | Latency (ns/op) | Throughput (ops/sec) |
| --- | ---: | ---: | ---: | ---: |
| `vmm_manifest_render` | 50,000 | 9,495,430 | 189.91 | 5,265,691 |
| `vmm_rpc_status_dispatch` | 100,000 | 12,490,421 | 124.90 | 8,006,135 |
| `gfx_submit_command` | 200,000 | 491,757 | 2.46 | 406,704,938 |
| `xhci_submit_trb` | 200,000 | 429,467 | 2.15 | 465,693,522 |
| `pflash_smm_write_gate` | 200,000 | 262,128 | 1.31 | 762,986,022 |
| `pflash_locked_tamper_deny` | 200,000 | 129,400 | 0.65 | 1,545,595,054 |

## Interpretation and Scope Limits

- Policy enforcement paths (`gfx`, `xhci`, and `pflash`) run in single-digit
  nanoseconds per operation with zero heap allocations on the steady-state hot
  path.
- `vmm_manifest_render` and `vmm_rpc_status_dispatch` include formatting and
  string allocation for deterministic control-plane responses.
- Live KVM VM-exit latency, physical VFIO GPU passthrough throughput, and host
  xHCI silicon timings are **not** measured here and remain marked
  `DEFERRED_HARDWARE` in `docs/security/m46-vmm-parity-audit.md`.
