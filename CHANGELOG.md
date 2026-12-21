# Changelog

All notable changes to `elysian-realm` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
