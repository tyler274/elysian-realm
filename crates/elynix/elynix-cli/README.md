# elynix-cli

Pure-safe (`#![forbid(unsafe_code)]`) drop-in command-line dispatcher for
`nix`, `nix-*`, and `nixos-*` personalities, wired directly to the ElyNix crate
stack (`elynix-compat`, `elynix-lang`, `elynix-eval`, `elynix-drv`,
`elynix-nar`, `elynix-narinfo`, `elynix-store`, `elynix-build`, and
`elynix-cache`).

## Supported personalities

Invoking the `elynix` binary through a symlink (or via `argv[0]`) selects the
matching CLI personality:

- `elynix` / `nix`: unified commands (`eval`, `build`, `instantiate`, `store`,
  `hash`, `nar`, `drv`, `flake`, `cache`, `shell`, `env`, `copy-closure`,
  `nixos-rebuild`, `nixos-install`, `nixos-enter`, `version`, `help`)
- `nix-eval`, `nix-build`, `nix-instantiate`, `nix-store`, `nix-hash`,
  `nix-shell`, `nix-env`, `nix-copy-closure`
- `nixos-rebuild`, `nixos-install`, `nixos-enter`

## Safety and verification

- Zero `unsafe` code (`#![forbid(unsafe_code)]`) and zero third-party runtime
  dependencies outside the sibling ElyNix crates (optional `loom` feature is
  for DPOR model checking only).
- Byte-slice validation rejects NUL bytes, ASCII control characters, leading
  flag-injection tokens on flake references, relative or traversing `--root`
  paths, and out-of-range `--jobs` counts (`1..=64`).
- `JobLedger<N>` tracks per-job state transitions (`Pending -> Running ->
  {Done, Failed}`) with single-winner atomic CAS claiming and absorbing
  terminal states, verified under Loom DPOR
  (`LOOM_MAX_PREEMPTIONS=2 cargo test --locked --release -p elynix-cli --lib --features loom`),
  Kani (zero `kani::assume`), Miri (Tree Borrows with leak detection on), and
  Verus (`formal/verus/elynix_cli_invariants.rs`).

## Scope note

Commands that require a live store daemon, remote substituter transport, or
privileged root switching validate inputs and emit deterministic dry-run plans
under `--dry-run`. Live daemon and privileged execution fail closed with an
explicit error until end-to-end closure parity lands in the follow-up track.
