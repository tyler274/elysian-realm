# M38 Drop-In PipeWire / JACK ABI vs Upstream Report (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, Rust `1.100.1`, `--release --test-threads=1`) on `elysian-realm` commit `519016b1` for Wave 97 Track `97F` (`DAB-1699`, Milestone `M38.6`).

## 1. Wave 97 / Milestone `M38` Track Status at `519016b1`

| Track | Ticket | Commit / PR | Status on `main` (`519016b1`) |
| --- | --- | --- | --- |
| `97A` | `DAB-1694` | `er#364` (`b5d186b3`) | Merged: `crates/elysian-libpipewire-abi/` + `crates/elysian-libjack-abi/` |
| `97B` | `DAB-1695` | `er#366` (`519016b1`) | Merged: `crates/elysian-pw-pulse/` + `crates/elysian-pw-alsa/` |
| `97C` | `DAB-1696` | `er#365` (`9d073de0`) | Merged: `crates/elysian-pw-cli/` |
| `97D` | `DAB-1697` | In progress | Pending merge: `scripts/pipewire_abi_oracle.py` + `tests/pipewire-abi-baseline.json` |
| `97E` | `DAB-1698` | In progress | Pending merge: `crates/elysian-m38-audit/` + `docs/security/m38-pipewire-abi-dropin-audit.md` |
| `97F` | `DAB-1699` | This PR | This report, Living Book `ch52`, and `formal/verus/w97f_m38_perf.rs` |

Zero results are claimed for unmerged `97D` or `97E`.

## 2. Independent Zen 5 `--release` Drop-In Crate Benchmarks (`3` runs each)

Clean release build time across all 5 merged `97A`-`97C` crates: **`2.08 s`**.

| Crate | Target | Kind | Tests | Run 1 | Run 2 | Run 3 | 3-Run Median |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `elysian-libpipewire-abi` | `elysian_libpipewire_abi` | `cdylib` | `0/0` | `2.95 ms` | `2.91 ms` | `2.46 ms` | `2.91 ms` |
| `elysian-libpipewire-abi` | `libpipewire_abi_tests` | `test` | `4/4` | `4.29 ms` | `6.65 ms` | `4.61 ms` | `4.61 ms` |
| `elysian-libjack-abi` | `elysian_libjack_abi` | `cdylib` | `0/0` | `3.49 ms` | `3.05 ms` | `2.81 ms` | `3.05 ms` |
| `elysian-libjack-abi` | `libjack_abi_tests` | `test` | `2/2` | `3.92 ms` | `3.92 ms` | `3.92 ms` | `3.92 ms` |
| `elysian-pw-pulse` | `elysian_pw_pulse` | `lib` | `3/3` | `3.96 ms` | `4.32 ms` | `4.10 ms` | `4.10 ms` |
| `elysian-pw-alsa` | `elysian_pw_alsa` | `lib` | `2/2` | `3.16 ms` | `4.21 ms` | `3.40 ms` | `3.40 ms` |
| `elysian-pw-cli` | `elysian_pw_cli` | `lib` | `0/0` | `2.85 ms` | `2.77 ms` | `3.06 ms` | `2.85 ms` |
| `elysian-pw-cli` | `pw_cli_tests` | `test` | `2/2` | `4.60 ms` | `4.24 ms` | `4.68 ms` | `4.60 ms` |

Summed median across all 5 executable suites: **`20.63 ms`** (`4.61 + 3.92 + 4.10 + 3.40 + 4.60 ms`, **`13/13` passed**, `0` failed, `0` ignored).

## 3. Upstream Host Daemon Availability Matrix

| Upstream Tool / Daemon | Host Path Status | Comparison Status |
| --- | --- | --- |
| `pipewire` | Present (`/run/current-system/sw/bin/pipewire`) | Full live ABI swap & differential oracle pending `97D` (`er`) |
| `pw-cli` | Present (`/run/current-system/sw/bin/pw-cli`) | Full live CLI diff pending `97D` (`er`) |
| `jackd` | Absent on `PATH` | **`[env-blocked]`** |
| `pulseaudio` | Absent on `PATH` | **`[env-blocked]`** |
| `pactl` | Absent on `PATH` | **`[env-blocked]`** |

No upstream C daemon latency numbers are extrapolated or fabricated on this host.

## 4. Security-Invariant Preservation Audit (`#4318`)

1. **Bounded C ABI Handle & Property Limits**: `elysian-libpipewire-abi` enforces `LIBSPA_ABI_VERSION = 2`, `MAX_ABI_HANDLES = 1024`, `ABI_PROP_MAX_ENTRIES = 128`, and `ABI_PROP_MAX_BYTES = 4096`; `elysian-libjack-abi` bounds `MAX_JACK_ABI_CLIENTS = 64`.
2. **Disjoint Flag Bits & Absorbing Fault Words**: Standalone Verus proof `formal/verus/w97f_m38_perf.rs` (manifest `formal/proof-manifest.d/w97f-m38-perf.toml`, `binding = "model-bound"`, `unbound = 0`) verifies orthogonal `ABI_INIT_BIT` / `ABI_FAULT_BIT` / `ABI_EPOCH_STEP` lanes, orthogonal JACK port flags (`1`, `2`, `4`, `16`), roundtrip injectivity and absorbing bit-0 fault flags for both `pack_jack_word` and `pack_pulse_latch`, and exact Pulse/ALSA volume parity (`PA_MAX_VOLUME == ALSA_CTL_MAX_VOLUME == 65536`).
3. **Fail-Closed Honesty on Pending Tracks & Absent Daemons**: `97D`/`97E` are marked pending merge; `jackd`, `pulseaudio`, and `pactl` are marked `[env-blocked]`.
4. **Hardware Gate & Artifact Hygiene**: Physical audio hardware round-trip and live desktop app swap tests stay tagged **`[hardware-blocked: DAB-638]`**. Zero secrets, zero drive serials, zero home-directory paths, zero AI attribution, and zero em/en dashes.
