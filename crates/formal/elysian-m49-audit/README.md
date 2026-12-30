# elysian-m49-audit

Independent (`DAB-1213`) Purple-Team audit harness, zero-GPL/LGPL contamination
checker, and Zen 5 `--release` differential benchmark driver covering Milestone
`M49.1`-`M49.4` (`DAB-3412`, Milestone `M49.5`).

## Scope

- **`elysian-sys`** (`M49.3`): verifies Linux `-4095..=-1` error-range predicate,
  register/clobber expectations for `x86_64` `syscall` and `aarch64` `svc #0`,
  and records the non-blocking `from_raw_result` range note (`#6400`).
- **ABI facades** (`M49.1`-`M49.2`): exercises `libudev.so.1`, `libsystemd.so.0`,
  `libnss_systemd.so.2`, and `pam_systemd.so` audit invariants and records the
  non-blocking `sd_listen_fds` `entries.len() as c_int` cast note (`#6413`).
- **`elysian-app-corpus-oracle`** (`M49.4`): verifies Mode 2 default-off gate,
  separator-bounded sandbox confinement, W^X rejection across ELF64/PE64/Mach-O,
  and records the non-blocking Fat32 slice-overlap check note (`#6427`).
- **Zero-copyleft check**: scans M49 crate manifests to assert
  `MIT OR Apache-2.0` licensing with zero GPL/LGPL contamination or vendor blobs.

`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`, zero external dependencies.
See `docs/security/m49-abi-sys-corpus-audit.md` and
`docs/benchmarks/m49-direct-syscall-and-abi-bench.md`.
