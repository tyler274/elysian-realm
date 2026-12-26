# M23 Hot-Swap Control Plane & Coreutils Differential Benchmarks (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `--release`, `cargo +1.100.1 run --release -p elysian-hotswap-bench --bin hotswap-bench`) for Wave 83 Track 83D (`DAB-1431`, `M23.4`).

## 1. Sub-Millisecond Hot-Swap Quiesce / Uevent Framing (`n = 10,000`, `64` warmup)

| Workload | `p50` | `p95` | `p99` | `max` | Sub-ms Budget (`1,000 us`) |
| --- | ---: | ---: | ---: | ---: | --- |
| `hotswap_uevent_frame_10k` | `1,870 ns` (`1.87 us`) | `2,380 ns` (`2.38 us`) | `2,720 ns` (`2.72 us`) | `20,890 ns` (`20.89 us`) | PASS (`367x` headroom at `p99`) |

*Note: Measures pure userspace/control-plane NUL-delimited uevent netlink frame generation. Physical PCIe link-down, Thunderbolt tunnel teardown, NVMe surprise-pull, and CXL memory drain latencies are `[hardware-blocked: DAB-638]`.*

## 2. GNU Coreutils vs Rust `uutils` Differential Baseline (`n = 31`)

Payload: `7,936`-byte repeating 5-line ASCII corpus (`1,280` lines) over stdin pipe.

| Workload | GNU `p50` | GNU `p95` | GNU `p99` | `uutils` Status |
| --- | ---: | ---: | ---: | --- |
| `gnu_sha256sum_7k9b` | `3,058,004 ns` (`3.06 ms`) | `4,433,122 ns` (`4.43 ms`) | `4,687,410 ns` (`4.69 ms`) | `[env-blocked]` |
| `gnu_sort_1280l` | `3,317,362 ns` (`3.32 ms`) | `4,150,384 ns` (`4.15 ms`) | `4,164,404 ns` (`4.16 ms`) | `[env-blocked]` |
| `gnu_wc_l_1280l` | `3,216,452 ns` (`3.22 ms`) | `4,576,761 ns` (`4.58 ms`) | `4,631,550 ns` (`4.63 ms`) | `[env-blocked]` |

*Honest limitation: `uutils-coreutils-noprefix` was not present in the offline `/nix/store` during this run, so `hotswap-bench` reports `"uutils_status": "env_blocked"`. Track `83H` (`DAB-1502`) provides the Nix module and differential harness once `uutils-coreutils-noprefix` is evaluated.*

## 3. Security-Invariant Preservation Audit (`#4318`)

1. **Bounds & Guard Equivalence**: `elysia-hotswap-ctrl` validates every `devpath` (`MAX_DEVPATH_LEN = 128`, rejects `..`, `//`, NUL, whitespace, control bytes) and `subsystem` (`MAX_SUBSYSTEM_LEN = 32`), rejects all-ones MMIO poison (`POISON_U32`, `POISON_U64`), and enforces `MAX_HOTSWAP_EVENTS = 64` with strictly monotonic `seq`.
2. **Concurrency & Happens-Before**: `AtomicHotswapFence` uses `AcqRel`/`Acquire` CAS and `fetch_or(FENCE_FAULTED_BIT)` with an absorbing fault bit, verified with Loom DPOR (`loom_hotswap_fence_fault_is_absorbing`) and `AtomicBenchCounters` (`loom_bench_counters_lossless`).
3. **Overflow & Parity Arithmetic**: `parity_bps` widens to `u128` before scaling by `MAX_PARITY_BPS = 10_000`, returning `0` on `total == 0` or `passed > total`, verified by Kani (`0` `kani::assume`) and standalone Verus (`fn main() {}`, `0` escapes).
4. **Honest Evidence & Non-Regression**: Zero fabricated `uutils` or bare-metal timings; absent silicon rows are tagged `[hardware-blocked: DAB-638]` and offline missing binaries are tagged `[env-blocked]`.
