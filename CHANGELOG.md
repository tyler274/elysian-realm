# Changelog

All notable changes to `elysian-realm` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **M46-M48 (VMM, Systemd, Typed `elynix`)**: Added GPU/xHCI/pflash parity
  models and M46 audit/ch56 (`#413`); pure-Rust `journald`, `logind`,
  `sysdaemons`, `udevd`, `libudev.so.1`, `systemd-client`, `systemd-cli`,
  `systemd-nss-pam`, `systemd-oracle`, `systemd-audit`, and ch58
  (`#414`-`#416`, `#418`-`#420`, `#422`, `#423`, `#444`); optional GHC 9.12+
  bridge, M48 audit, and ch57 (`#412`, `#417`).
- **M49-M50 (Direct Syscalls, Rattle, AnTT, Machine Models)**: Added zero-libc
  `elysian-sys`, cross-OS corpus oracle, and M49 audit/ch59 (`#421`, `#424`,
  `#425`); `elysian-antt-bridge`, `elysian-x86-model-oracle`,
  `elysian-aarch64-model`, `elysian-uefi-model`, `elynix-rattle`,
  `elysian-rattle-target` (with cross-ISA 4-model bindings), and M50
  audit/ch60 (`#426`-`#429`, `#431`-`#433`, `#446`).
- **M51 (`riscv64` & Confined `simpipe` Oracle)**: Added
  `elysian-riscv64-model` (`#436`), clean-room confined black-box
  `elysian-simpipe-oracle` (`#438`), independent `elysian-m51-audit` (`#440`),
  and Zen 5 benchmarks/ch61 (`#441`).
- **M52-M54 (L1 Self-Update, Dev Env, Audio ABI, Live PipeWire)**: Added
  decoupled `bootMode`/`update-l1`, self-update pipeline with SSH mux and
  `elysia-prev` rollback, `hardwareProfile` presets, `elysian-dev-qa`, and
  M52 benchmarks/ch62 (`#430`, `#434`, `#435`, `#437`, `#442`, `#445`,
  `#448`-`#451`); PipeWire/JACK C-ABI parity (`#443`) and live `pipewire-0`
  transport/NixOS module (`#447`).
- **M54.3, M55.2, M59.2, M62.6, M63-M64**: Exported 10 opt-in modules and
  remaining `kdeBranding`/`zedElyos` modules (`40/40`) with `ANTT_CACHE_DIR`
  alignment (`#454`, `#466`, `DAB-3471`); added `vm-ctl`, log ACLs,
  `--efi-only` update, and stale `nix-daemon` socket cleanup (`#455`, `#457`,
  `DAB-3486`); added zero-IFD `mkFullFormalPackages`, pinned Kani `0.68.0` and
  nightly-`2026-08-21` SRI hashes, and `kani-compiler` wrap/nixfmt fixes
  (`#456`, `#463`, `#464`, `DAB-3502`); bootstrapped dual-mode `xtask` and
  unified `elysian-oracle` CLI with `swap-deadlock-gate` (`#458`, `#465`,
  `DAB-3493`, `DAB-3517`); added `elysian-pipewire-daemon` binary, systemd
  unit, and v2 ABI oracle (`#467`, `DAB-3462`); added `elysian-init` and
  `elysian-systemd-cli` binaries, `elysian-systemd.nix`, wake-pipe fds, and
  `AtomicNssPamState` fault latch (`#468`, `DAB-3463`, `DAB-3500`).

### Changed

- Synced `.agents/skills` to `fb3a66ce` (`#439`).
- Applied `cfg(loom)` dev-dep filtering to transitive workspace crates
  (`#453`, `DAB-3503`); colocated 254 Verus/Lean proofs into owning crates and
  tightened `unsafe-audit` proof skipping (`#459`, `#462`, `DAB-3501`);
  organized 184 crates into 10 domain directories (`#460`, `DAB-3502`);
  consolidated 9 `m*-audit` crates into `elysian-milestone-audits` (`#461`,
  `DAB-3494`).

### Fixed

- Updated `docs/release/elysian-realm-publish-tiers.toml` `excluded` paths to
  match the 10-domain `crates/<domain>/` layout (`DAB-3473`).

## [0.1.0-alpha.2] - 2026-12-20

### Added

- Ported the `elysian-realm` CLI to `clap` 4 derive (`#3`).
- Added the least-privilege `ElevationBroker` (`polkit` / `run0` / `sudo`) and
  declarative `nix/modules/polkit.nix` module with Kani proofs (`#4`, `#7`, `#9`, `#11`).
- Added the headless-friendly `ratatui` LiveUSB installer wizard (`elysian-realm install tui`)
  with fail-closed confirmation gating, zero-secret display, `TestBackend` tests,
  Miri Tree Borrows verification, and zero-`kani::assume` Kani proofs (`#5`, `#9`).
- Added hardened pure-Rust SSH + sandboxed SFTP (`russh` + `russh-sftp` + `ssh-key`):
  `SshPolicy` state machine, `mlkem768x25519-sha256` PQ KEX default, key-only Ed25519
  auth (fail-closed on `SkEd25519` while `russh` omits FIDO2 `UP`/`UV` flags),
  `elysian-realm sshd`, `nix/modules/sshd.nix`, target-arch-gated Unix `O_NOFOLLOW`,
  `RemoteInstallSshProfile` argv builder, and real OpenSSH interop test (`#6`, `#8`, `#10`).
- Added `--mode full` (automated install followed by ISO-less post-install reboot
  verification) and `build_post_install_reboot_argv` to `nix/tests/live_usb_zfs_harness.py`.
- Imported `polkit.nix` and `sshd.nix` (both default `enable = false`) in
  `nix/modules/live-usb.nix` (`#9`), with live `zdb`, `ElevationBroker`, and eval tests (`#11`).

### Notes

- Non-publishing release preparation only; crate packaging is verified via `cargo package`.
- Default bootloader policy remains `enable_sprout = false` (`cyrene.boot.useSprout = false`).

## [0.1.0-alpha.1] - 2026-12-19

### Added

- Initial `elysian-realm` OS stack CLI, declarative ZFS provisioning planner
  (`mirror`/`raidz1`/`raidz2`/`raidz3`, optional `bpool`, image-file opt-in guard),
  `zdb` verification, migrated LiveUSB oracle/provisioner packages, and
  `live_usb_zfs_harness.py` (`plan`, `image`, `qemu` modes) (`#1`, `#2`).
