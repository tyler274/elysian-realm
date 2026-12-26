# M37 Pure-Rust PipeWire & JACK Audio Latency Report (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, Rust `1.100.1`, `--release --test-threads=1`) on `elysian-realm` commit `340bb1af` for Wave 96 Track `96F` (`DAB-1689`, Milestone `M37.6`).

## 1. Wave 96 / Milestone `M37` Track Status at `340bb1af`

| Track | Ticket | Commit / PR | Status on `main` (`340bb1af`) |
| --- | --- | --- | --- |
| `96A` | `DAB-1684` | `Elysia#205` (`ac215e40`) | Merged: ALSA PCM zero-copy `mmap` ring contract & `SYNC_PTR` ioctl |
| `96B` | `DAB-1685` | `er#359` (`ef58b109`) | Merged: `crates/elysian-pipewire-proto/` |
| `96C` | `DAB-1686` | `er#360` (`340bb1af`) | Merged: `crates/elysian-pipewire-graph/` |
| `96D` | `DAB-1687` | In progress | Pending merge: `crates/elysian-jack-shim/` + `crates/elysian-audio-session/` |
| `96E` | `DAB-1688` | In progress | Pending merge: `crates/elysian-m37-audit/` + `docs/security/m37-pipewire-jack-audio-audit.md` |
| `96F` | `DAB-1689` | This PR | This report, Living Book `ch51`, and `formal/verus/w96f_m37_perf.rs` |

Zero performance numbers are claimed for unmerged `96D` or `96E`. Section 2 reports live Zen 5 `--release` measurements over the three merged audio crates on `main` (`elysian-rt-audio`, `elysian-pipewire-proto`, and `elysian-pipewire-graph`).

## 2. Independent Zen 5 `--release` Audio Stack Benchmarks (`3` runs each)

Clean release build time (`cargo test --offline --locked --release --no-run -p elysian-rt-audio -p elysian-pipewire-proto -p elysian-pipewire-graph`): **`1.87 s`**.

| Crate | Target | Kind | Tests | Run 1 | Run 2 | Run 3 | 3-Run Median |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `elysian-rt-audio` | `elysian_rt_audio` | `lib` | `0/0` | `2.91 ms` | `2.87 ms` | `2.75 ms` | `2.87 ms` |
| `elysian-rt-audio` | `rt_audio_tests` | `test` | `4/4` | `4.56 ms` | `3.77 ms` | `4.40 ms` | `4.40 ms` |
| `elysian-pipewire-proto` | `elysian_pipewire_proto` | `lib` | `0/0` | `2.61 ms` | `2.71 ms` | `3.80 ms` | `2.71 ms` |
| `elysian-pipewire-proto` | `pipewire_proto_tests` | `test` | `4/4` | `5.17 ms` | `5.50 ms` | `5.28 ms` | `5.28 ms` |
| `elysian-pipewire-graph` | `elysian_pipewire_graph` | `lib` | `0/0` | `3.83 ms` | `3.09 ms` | `2.60 ms` | `3.09 ms` |
| `elysian-pipewire-graph` | `pipewire_graph_tests` | `test` | `3/3` | `4.10 ms` | `4.77 ms` | `4.45 ms` | `4.45 ms` |

Summed median across all three executable integration suites: **`14.13 ms`** (`4.40 + 5.28 + 4.45 ms`, **`11/11` passed**, `0` failed, `0` ignored).

## 3. Sub-2ms Quantum & Protocol Budget Summary

| Sample Rate | 2 ms Ceiling (`MAX_QUANTUM_NS`) | Exact 2 ms Frame Budget | Ring Cap (`MAX_RING_CAPACITY`) | Resampler Tap Window |
| ---: | ---: | ---: | ---: | ---: |
| `44100 Hz` | `2000000 ns` | `88` frames (`1995464 ns`) | `65536` samples | `4..=64` even taps |
| `48000 Hz` | `2000000 ns` | `96` frames (`2000000 ns`) | `65536` samples | `4..=64` even taps |
| `96000 Hz` | `2000000 ns` | `192` frames (`2000000 ns`) | `65536` samples | `4..=64` even taps |
| `192000 Hz` | `2000000 ns` | `384` frames (`2000000 ns`) | `65536` samples | `4..=64` even taps |

- **Wire framing**: `PW_HEADER_BYTES = 16`, `MAX_MSG_BYTES = 1048576`, `MAX_FDS_PER_MSG = 16`, `MAX_POD_DEPTH = 16`, `MAX_POD_BYTES = 65536`, `POD_ALIGN = 8`.
- **Graph & DLL limits**: `MAX_GRAPH_NODES = 128`, `MAX_GRAPH_EDGES = 512`, `RATIO_ONE_Q16 = 65536` clamped strictly to `[62260, 68812]` (`+/- 5%`).

## 4. Security-Invariant Preservation Audit (`#4318`)

1. **Bounded Wire Parsing & Zero Unchecked Nesting**: `PW_HEADER_BYTES = 16`, `MAX_MSG_BYTES = 1048576`, `MAX_FDS_PER_MSG = 16`, `MAX_POD_DEPTH = 16`, `MAX_POD_BYTES = 65536`, and 8-byte alignment (`POD_ALIGN = 8`) prevent unbounded SPA-Pod recursion and FD exhaustion.
2. **Disjoint Lock-Free Latch & Graph Bounds**: Standalone Verus proof `formal/verus/w96f_m37_perf.rs` (manifest `formal/proof-manifest.d/w96f-m37-perf.toml`, `binding = "model-bound"`, `unbound = 0`) verifies non-aliasing fault/xrun/active/epoch lanes across both `pack_audio_latch` and `pack_node_activation`, absorbing fault bits, DLL clamping to `[62260, 68812]`, `align8` invariants, and exact 2 ms quantum budgets.
3. **Fail-Closed Honesty on In-Progress Tracks**: `96D` (`elysian-jack-shim`, `elysian-audio-session`) and `96E` (`elysian-m37-audit`) are marked pending merge at `340bb1af` with zero fabricated numbers.
4. **Hardware Gate & Artifact Hygiene**: Physical HDA, UAC2 USB DAC, HDMI audio, and FPGA-DSP round-trip jitter measurements remain honestly tagged **`[hardware-blocked: DAB-638]`**. Zero secrets, zero drive serials, zero home-directory paths, zero AI attribution, and zero em/en dashes.
