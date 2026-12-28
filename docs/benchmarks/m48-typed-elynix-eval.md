# Milestone M48 Typed `elynix` Evaluation Benchmarks (AMD Ryzen 9 9950X3D)

- **Ticket**: `DAB-3296` (`M48.5`)
- **Host**: `Linux 7.3.8 x86_64`, `AMD Ryzen 9 9950X3D 16-Core Processor` (`32` logical CPUs)
- **Driver**: `crates/elynix/elynix-typed-audit/examples/bench_typed_elynix.rs` (`--release`, `iters = 2000`)
- **Fixture**: `01-hello-x86_64-elysia` (`aterm_bytes = 149`, canonical SHA-256 prefix `c5622932cd18ae04`)
- **Mode 2 live GHC 9.12+**: `[toolchain-optional]` (no GHC 9.12+ path configured on host)

## Measured Results (`--release`, real Zen 5 run)

| Frontend | Cold Eval (us) | Warm Eval (us/iter) | Speedup vs `elynix-lang/eval` | Peak RSS (`VmHWM`, KiB) | ATerm Size (B) | SHA-256 Prefix |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `elynix-lang/eval` | `1453.66` | `56.88` | `1.0x` | `4564` | `149` | `c5622932cd18ae04` |
| `elynix-rs-dsl` | `5.93` | `2.19` | `26.0x` | `4564` | `149` | `c5622932cd18ae04` |
| `elynix-dep` | `252.39` | `18.70` | `3.0x` | `4860` | `149` | `c5622932cd18ae04` |
| `elynix-hs(json)` | `39.95` | `13.92` | `4.1x` | `4860` | `149` | `c5622932cd18ae04` |

## 4-Point Benchmark & Methodology Audit

1. **Zero synthetic placeholders**: every figure above was measured directly
   via `cargo +1.100.1 run --release --manifest-path crates/elynix/Cargo.toml -p elynix-typed-audit --example bench_typed_elynix`
   on the host Zen 5 processor.
2. **Cold vs warm separated**: cold time records the first uncached invocation
   before allocator/cache warm-up; warm time averages `2000` iterations with
   `std::hint::black_box` to prevent dead-code elimination.
3. **Byte-identical output**: all four frontends lowered to the exact same
   149-byte canonical `elynix_drv::to_aterm` payload (`sha256` prefix
   `c5622932cd18ae04`).
4. **Shared-process RSS caveat**: `VmHWM` is reported cumulatively across the
   single benchmark process (`4564 KiB` to `4860 KiB`); per-frontend isolated
   cold process RSS and Mode 2 live GHC 9.12+ subprocess overhead remain
   unmeasured (`[toolchain-optional]`).
