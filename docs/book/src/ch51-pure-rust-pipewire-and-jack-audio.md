# Chapter 51. Pure-Rust PipeWire, ALSA mmap, and JACK Audio (`M37`)

Milestone `M37` replaces legacy C audio daemons with a pure-safe (`#![forbid(unsafe_code)]`, `#![no_std]` + `alloc`) real-time audio stack anchored by Wave 95/96 deliverables: kernel ALSA zero-copy `mmap` (`96A`), PipeWire native wire protocol and SPA-Pod codec (`96B`), cycle-rejecting Kahn DAG audio graph with adaptive DLL clock-drift compensation (`96C`), and upcoming JACK/session policy crates (`96D`).

## 51.1 Architecture of Merged Tracks (`96A`-`96C`)

- **Kernel ALSA `mmap` (`96A`, `Elysia#205` `ac215e40`)**: Implements the zero-copy `mmap` ring contract and `SYNC_PTR` ioctl with strict `appl_ptr`/`hw_ptr` bounds validation, Loom DPOR tests, Miri strict-provenance checks, and zero new `unsafe`.
- **Real-Time Ring & Quantum Core (`crates/elysian-rt-audio`)**: Wait-free SPSC ring (`MAX_RING_CAPACITY = 65536`), sub-2ms quantum scheduler (`MAX_QUANTUM_NS = 2000000` at `48/96/192 kHz`), and absorbing `AtomicAudioLatch` (`AUDIO_FAULT_BIT` at bit `63`, `AUDIO_XRUN_MASK` in bits `0..31`).
- **PipeWire Wire Protocol & SPA-Pod (`96B`, `crates/elysian-pipewire-proto`)**: Enforces `PW_HEADER_BYTES = 16`, `MAX_MSG_BYTES = 1048576`, `MAX_FDS_PER_MSG = 16`, `MAX_POD_DEPTH = 16`, `MAX_POD_BYTES = 65536`, and 8-byte alignment (`POD_ALIGN = 8`).
- **Graph Compiler, DLL & DSP (`96C`, `crates/elysian-pipewire-graph`)**: Cycle-rejecting Kahn DAG (`MAX_GRAPH_NODES = 128`, `MAX_GRAPH_EDGES = 512`), double-buffered lock-free swap, absorbing `AtomicNodeActivation` (`NODE_FAULT_BIT` bit `63`, `NODE_ACTIVE_BIT` bit `62`, `NODE_GEN_MASK` bits `0..31`), Q16.16 DLL drift compensation clamped to `[62260, 68812]` (`+/- 5%`), and zero-alloc `F32`/`S24`/`S32` mixer and `4..=64` even-tap polyphase resampler (`44.1/48/96/192 kHz`).

Tracks `96D` (`elysian-jack-shim`, `elysian-audio-session`) and `96E` (`elysian-m37-audit`) are running in parallel and not yet merged at `340bb1af`.

## 51.2 Zen 5 `--release` Latency Profile

Full per-run data and the `#4318` 4-point audit live in [`docs/benchmarks/m37-pipewire-jack-latency.md`](../../benchmarks/m37-pipewire-jack-latency.md). Measured on **AMD Ryzen 9 9950X3D** (`Linux 7.3.8`, Rust `1.100.1`, `--release --test-threads=1`):

| Crate : Target | Result | 3-Run Median |
| --- | --- | ---: |
| `elysian-rt-audio:rt_audio_tests` | `4/4 passed` | `4.40 ms` |
| `elysian-pipewire-proto:pipewire_proto_tests` | `4/4 passed` | `5.28 ms` |
| `elysian-pipewire-graph:pipewire_graph_tests` | `3/3 passed` | `4.45 ms` |

Total summed median across all three integration suites is **`14.13 ms`** (`11/11` passed), with a clean release build time of **`1.87 s`**.

## 51.3 Formal Audio & Wire-Safety Invariants

Standalone Verus proof `formal/verus/w96f_m37_perf.rs` (manifest `formal/proof-manifest.d/w96f-m37-perf.toml`, `binding = "model-bound"`, `unbound = 0`) proves:

- Disjoint bit lanes and absorbing fault bits for both `pack_audio_latch` and `pack_node_activation`.
- Exact 2 ms quantum budgets (`96`, `192`, `384` frames at `48`, `96`, `192 kHz`; `88` frames at `44.1 kHz` <= `2000000 ns`).
- Q16.16 DLL clamping strictly inside `[62260, 68812]` (`+/- 5%` around `65536`).
- `align8` idempotence and 8-byte alignment for bounded SPA-Pod payloads (`<= MAX_POD_BYTES`).

All physical HDA, UAC2 USB DAC, HDMI audio, and FPGA-DSP round-trip jitter gates remain honestly tagged **`[hardware-blocked: DAB-638]`**.
