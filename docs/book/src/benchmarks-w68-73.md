# Verified Zen 5 Benchmarks Compendium (Waves 68-73)

> **Status:** `[Shipped]` (verified Waves 68-73 Zen 5 compendium); physical bare-metal rows remain `[hardware-blocked: DAB-638]`.

This compendium records reproduced release-mode benchmark measurements from
Waves 68-73 on the primary AMD Zen 5 test host (`AMD Ryzen 9 9950X3D`,
`rustc 1.99.1`, `--release`, median of 3 runs). Unmeasured physical-device
metrics remain marked `[hardware-blocked: DAB-638]`.

## 1. Core Formatting, I/O Vector, and Time-Sync (`Elysia#151`, Track `73H`)

Tracked under `DAB-1283` with the `#4318` 4-point Security-Invariant
Preservation Audit (pure-safe `#![forbid(unsafe_code)]`, Verus `8 verified (0 errors)`,
Kani `11/11` zero-`kani::assume`, Loom `2/2`, Miri Tree Borrows leak-ON `21/21`):

| Benchmark | Before (us) | After (us) | Speedup | Change | Technique |
| --- | ---: | ---: | ---: | ---: | --- |
| `proc_maps_line_x100k_us` | 286,056 | 2,268 | 126.1x | -99.2% | Stack `[u8; 80]` prefix, zero intermediate `String`, zero `core::fmt` |
| `proc_id_map_x100k_us` | 611,592 | 111,420 | 5.49x | -81.8% | Stack `format_id_map_into` `[u8; 33]` |
| `ptp_from_ns_x500k_us` | 882 | 562 | 1.57x | -36.3% | 64-bit hardware div fast path for `ns <= u64::MAX` |
| `ptp_e2e_x500k_us` | 2,393 | 1,599 | 1.50x | -33.2% | `div2_i128` truncating shift helper |
| `proc_status_x50k_us` | 61,457 | 58,846 | 1.04x | -4.2% | Allocation-bound control |
| `copy_range` (control) | 310 | 196 | 1.58x | -36.8% | Existing bounds-checked path |
| `iov` (control) | 1,267 | 1,034 | 1.23x | -18.4% | Existing bounds-checked path |

## 2. Measurement Methodology and Guardrails

- All reported numbers above come from standalone release builds with explicit
  before/after comparisons on identical inputs.
- Security-preserving optimizations require a 4-point audit verifying
  memory safety, fail-closed bounds equivalence, absence of secret leakage, and
  preservation of formal proof obligations.
- Bare-metal Zen 5 PMU/IBS hardware counters, multi-socket NVMe DMA/P2P latency,
  and physical GPU/display frame-pacing captures remain
  `[hardware-blocked: DAB-638]`.

## 3. Verification Note

- Cross-runner CI cache isolation (`Elysia#132`) prevents `ubuntu-latest` Miri
  artifacts from poisoning the self-hosted `cyrene-elysia` runner (`ProtectHome=true`).
- See Chapter 31 (`ch31-formal-telemetry-and-hardening-w68-73.md`) for the exact
  five-repository proof telemetry baseline (`1,242 verified (0 errors)`).
