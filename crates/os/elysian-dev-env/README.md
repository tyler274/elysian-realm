# elysian-dev-env

Clean-room, pure-safe (`#![forbid(unsafe_code)]`) Rust CLI and policy library
for the turnkey Elysian developer environment (`DAB-1846`, `M45.2`).

## Safety invariants

- Zero external runtime dependencies (`loom = "0.7"` is a `cfg(loom)` dev-dependency only).
- Enforces passphrase-encrypted ED25519 key generation (`~/.ssh/elysian_dev_ed25519`,
  `ssh-keygen -t ed25519 -a 100`, `0600` private / `0644` public permissions).
- Rejects empty or short passphrases (`< 12` characters), control bytes, path
  traversal, `/nix/store` private key destinations, and legacy key prefixes.
- Enforces the M28.6 storage denylist (`144d:a80a`, `144d:a80c`, `rpool`,
  `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`) on passthrough and L2
  chaos target arguments.
- Pins Polkit delegation action `moe.dabney.elysian.subhost.manage` strictly to
  exact `/nix/store/...` helper executables.
- Builds argv-only `std::process::Command` invocations with zero shell string
  interpolation.

## Commands

- `elysian-dev-env init [--key-path PATH] [--seed-dir DIR]`
- `elysian-dev-env keygen [--key-path PATH] [--comment TEXT]`
- `elysian-dev-env ssh [--port PORT] [--user USER] [--key-path PATH] [-- ARGS...]`
- `elysian-dev-env reset [--refresh-base]`
- `elysian-dev-env restart [--helper PATH] [--dry-run]`
- `elysian-dev-env status [--state-dir DIR] [--runtime-dir DIR]`
- `elysian-dev-env l1-update [--flake REF] [--dry-run]`
- `elysian-dev-env deploy-efi --efi PATH [--sha256 HEX] [--no-reboot] [--wait-secs N] [--dry-run]`
- `elysian-dev-env l2-chaos [--scenario SCENARIO] [--target PATH] [--dry-run]`
