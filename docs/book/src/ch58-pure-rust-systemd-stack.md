# Chapter 58. Pure-Rust Systemd Stack, ABI Facades, and Audit (`M47`)

Milestone M47 delivers a clean-room, `MIT OR Apache-2.0` pure-Rust replacement
foundation for core `systemd` and `udev` components with zero copied LGPL-2.1
C source code and zero external C dependencies.

## 58.1 Twelve-Crate Architecture (`M47.1`-`M47.6`)

| Track | Crates | Safety Boundary | Responsibility |
| --- | --- | --- | --- |
| `M47.1` (`DAB-2001`) | `elysian-systemd-core`, `elysian-init` | `#![forbid(unsafe_code)]` | Unit parser, drop-in merger, `%` specifiers, cycle-free DAG solver, PID 1 supervisor, `NOTIFY_SOCKET`, `FDSTORE`, cgroup v2 paths |
| `M47.2` (`DAB-2002`) | `elysian-journald`, `elysian-logind`, `elysian-sysdaemons` | `#![forbid(unsafe_code)]` | Bounded journal ring with control-byte sanitization, seat/session/inhibitor manager, `tmpfiles`/`sysusers`/`hostnamed`/`timedated`/`resolved` cores |
| `M47.3` (`DAB-2003`) | `elysian-udevd`, `elysian-libudev-abi` | Pure core + isolated `ffi.rs` | Netlink uevent parsing, `/sys` coldplug, declarative `.rules` (denies `RUN`/`PROGRAM`/`IMPORT`), `libudev.so.1` C-ABI facade (`81/92` symbols matched) |
| `M47.4` (`DAB-2004`) | `elysian-systemd-client`, `elysian-libsystemd-abi` | Pure core + isolated `ffi.rs` | `sd_notify`, `sd_listen_fds`, `sd_journal_*`, `sd_bus_*`, `sd_login_*`, `sd_event_*`, `libsystemd.so.0` C-ABI facade (`24/886` symbols matched) |
| `M47.5` (`DAB-2005`) | `elysian-systemd-cli`, `elysian-systemd-nss-pam` | Pure core + isolated `ffi.rs` | 11 CLI tools (`systemctl`, `journalctl`, `systemd-run`, `udevadm`, etc.), D-Bus & Varlink dispatchers, `libnss_systemd.so.2` & `pam_systemd.so` |
| `M47.6` (`DAB-2006`) | `elysian-systemd-oracle` | `#![forbid(unsafe_code)]` | Read-only ELF symbol/version-script/layout differential oracle, `tests/systemd-abi-baseline.json`, opt-in `nix/modules/elysian-systemd.nix` |

Nine of the 12 crates enforce `#![forbid(unsafe_code)]`. The three C-ABI
facades isolate pure logic in safe `core.rs` modules and confine `extern "C"`
shims to `ffi.rs` with `catch_unwind`, opaque integer handle IDs, NULL/bounds/UTF-8
validation, and `// SAFETY:` comments on every `unsafe` block.

## 58.2 Differential ABI Honesty & NixOS Integration

`tests/systemd-abi-baseline.json` records host ELF comparisons read-only
against stock `systemd 262`:

- `libudev.so.1`: `81/92` defined `FUNC` symbols matched (`79` exact version
  tags, `2` version mismatches, `11` missing symbols listed verbatim).
- `libsystemd.so.0`: `24/886` defined `FUNC` symbols matched (`22` exact
  version tags, `2` version mismatches, `2` Elysia safe wrappers, `862` missing).

`nix/modules/elysian-systemd.nix` defaults to `enable = false` so importing
the module is side-effect free and validates `runtimeDir` with `isSafeAbsPath`.

## 58.3 Independent Purple-Team Audit (`M47.7`)

`crates/elysian-systemd-audit` runs separation-of-duties adversarial checks
(`DAB-1213`) across all 12 crates and verifies `MIT OR Apache-2.0` licensing,
zero C/external dependencies, zero copied LGPL-2.1 code, and isolated FFI
boundaries. Zero Critical or High issues were found. Eight Low-severity
hardening and parity items (`M47-1` through `M47-8`), including the
non-blocking `udevadm control` privilege guard (`#6380`) and `#6353`
`elysian-libudev-abi` notes, are tracked in
`docs/security/m47-pure-rust-systemd-audit.md`.

## 58.4 Zen 5 Component Benchmarks & Live Boot Roadmap

Measured `--release` Zen 5 in-process results (AMD Ryzen 9 9950X3D,
`ITERS = 2,000`) reach `4.86 us/op` for unit parse + DAG solve, `2.21 us/op`
for journal append + query, `1.25 us/op` for udevd rule parse + eval,
`0.13 us/op` for `systemctl is-active` dispatch, `0.33 us/op` for
`journalctl -o json` formatting, and `1.21 us/op` for oracle diffing, with
cumulative process `VmHWM` between `3,472 KiB` and `5,980 KiB`. Full
methodology and read-only host C `systemd 262` CLI baselines are recorded in
`docs/benchmarks/m47-rust-systemd-vs-c-systemd.md`. Live PID 1 Stage-2 boot,
`SCM_RIGHTS`/`SCM_CREDENTIALS` socket enforcement, `openat2`/`O_NOFOLLOW`
`tmpfiles.d` execution, and OpenSSH `UsePAM = true` validation remain tracked
under `DAB-3380` (`M45.19`).
