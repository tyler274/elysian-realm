# elysian-systemd-oracle

Clean-room, pure-Rust, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`
differential ABI and behavior oracle comparing Elysia's `libsystemd.so.0`,
`libudev.so.1`, and systemd CLI replacements against read-only stock C
`systemd` outputs (`DAB-2006`, Milestone M47.6). Zero LGPL-2.1 C `systemd`
source code is copied; stock libraries are inspected strictly as external
read-only ELF oracles.

## Modules

- `elf_oracle`: Version-script parser (`LIBSYSTEMD_*`, `LIBUDEV_*`),
  `readelf --dyn-syms --wide` parser, exact symbol/version differential report
  generator (never masks missing symbols or version mismatches), struct
  size/alignment comparator, and C-caller return/errno comparator.
- `cli_oracle`: Deterministic exit-code and output comparator for
  `systemctl`, `journalctl`, `udevadm`, and `loginctl`.
- `latch`: Single-word lock-free absorbing `AtomicOracleLatch`
  (`#[cfg(all(test, loom))]`).

## Baseline and Unverified Scope

Live read-only host ELF symbol measurements are recorded in
`tests/systemd-abi-baseline.json`, explicitly flagging every missing symbol
and version mismatch. Full stage-2 `elysian-init` PID 1 / Wayland / SDDM /
OpenSSH `UsePAM = true` boot parity waits on `DAB-3380` (`M45.19`).

## License

Dual-licensed under `MIT OR Apache-2.0`.
