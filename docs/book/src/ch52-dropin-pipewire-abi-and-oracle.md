# Chapter 52. Drop-In PipeWire & JACK ABI Shims and Differential Oracle (`M38`)

Milestone `M38` turns Elysia's pure-Rust audio stack (Chapter 51) into ABI-compatible drop-in shared libraries, PulseAudio/ALSA compatibility plugins, and CLI tooling without copying GPL/LGPL C sources.

## 52.1 Merged Drop-In Crates (`97A`-`97C`)

- **`elysian-libpipewire-abi` (`97A`, `er#364` `b5d186b3`)**: Exports `libpipewire-0.3.so.0` (`LIBSPA_ABI_VERSION = 2`) backed by bounded handle and property tables (`MAX_ABI_HANDLES = 1024`, `ABI_PROP_MAX_ENTRIES = 128`, `ABI_PROP_MAX_BYTES = 4096`) and orthogonal lifecycle bits (`ABI_INIT_BIT = 1`, `ABI_FAULT_BIT = 2`, `ABI_EPOCH_STEP = 4`).
- **`elysian-libjack-abi` (`97A`, `er#364` `b5d186b3`)**: Pure-Rust `cdylib` JACK1/JACK2 shim supporting up to `MAX_JACK_ABI_CLIENTS = 64`, orthogonal port flags (`INPUT = 1`, `OUTPUT = 2`, `PHYSICAL = 4`, `MIDI = 16`), transport start/stop/query, and an atomic epoch/fault word (`JACK_ABI_FAULT_BIT = 1`, `JACK_ABI_EPOCH_SHIFT = 1`).
- **`elysian-pw-pulse` (`97B`, `er#366` `519016b1`)**: Native PulseAudio wire framing (`PA_NATIVE_DESCRIPTOR_BYTES = 20`, `PA_MAX_FRAME_BYTES = 16 MiB`), TagStruct codec, bounded streams/devices (`PA_MAX_STREAMS = 128`, `PA_MAX_SINKS = 32`, `PA_MAX_SOURCES = 32`), `PA_MAX_VOLUME = 65536`, and absorbing `AtomicPulseLatch`.
- **`elysian-pw-alsa` (`97B`, `er#366` `519016b1`)**: ALSA control plugin shim (`ALSA_MAX_CTL_ELEMS = 64`, volume range `0..=65536`, matching PulseAudio unity gain exactly).
- **`elysian-pw-cli` (`97C`, `er#365` `9d073de0`)**: Clean-room CLI surface matching `pw-cli` inspection workflows.

Tracks `97D` (`scripts/pipewire_abi_oracle.py`, `tests/pipewire-abi-baseline.json`) and `97E` (`crates/elysian-m38-audit/`) are running in parallel and not yet merged at `519016b1`.

## 52.2 Zen 5 `--release` Latency & Upstream Presence

Full per-run data and the `#4318` 4-point audit live in [`docs/benchmarks/m38-pipewire-dropin-vs-upstream.md`](../../benchmarks/m38-pipewire-dropin-vs-upstream.md). On **AMD Ryzen 9 9950X3D** (`Linux 7.3.8`, Rust `1.100.1`, `--release --test-threads=1`, clean build **`2.08 s`**):

| Crate : Target | Result | 3-Run Median |
| --- | --- | ---: |
| `elysian-libpipewire-abi:libpipewire_abi_tests` | `4/4 passed` | `4.61 ms` |
| `elysian-libjack-abi:libjack_abi_tests` | `2/2 passed` | `3.92 ms` |
| `elysian-pw-pulse` (`lib`) | `3/3 passed` | `4.10 ms` |
| `elysian-pw-alsa` (`lib`) | `2/2 passed` | `3.40 ms` |
| `elysian-pw-cli:pw_cli_tests` | `2/2 passed` | `4.60 ms` |

Summed executable suite median: **`20.63 ms`** (`13/13` passed). On this host, `pipewire` and `pw-cli` exist under `/run/current-system/sw/bin/`; `jackd`, `pulseaudio`, and `pactl` are absent and honestly tagged **`[env-blocked]`**.

## 52.3 Formal ABI & Compatibility Invariants

Standalone Verus proof `formal/verus/w97f_m38_perf.rs` (manifest `formal/proof-manifest.d/w97f-m38-perf.toml`, `binding = "model-bound"`, `unbound = 0`) proves:

- Disjoint `ABI_INIT_BIT`, `ABI_FAULT_BIT`, and `ABI_EPOCH_STEP` lifecycle lanes.
- Orthogonal JACK port flags (`INPUT`, `OUTPUT`, `PHYSICAL`, `MIDI`).
- Roundtrip injectivity and absorbing fault bits (`bit 0`) for both `pack_jack_word` and `pack_pulse_latch`.
- Exact volume-scale parity between PulseAudio and ALSA (`PA_MAX_VOLUME == ALSA_CTL_MAX_VOLUME == 65536`) and bounded client/handle/stream counts.

Live physical audio hardware and desktop application swap gates remain honestly tagged **`[hardware-blocked: DAB-638]`**.
