# elysian-uname

Clean-room pure-safe Rust (`#![forbid(unsafe_code)]`) POSIX and GNU/uutils
`uname` replacement for ElyOS environments.

## Behavior

- Supports `-a`/`--all`, `-s`/`--kernel-name`, `-n`/`--nodename`,
  `-r`/`--kernel-release`, `-v`/`--kernel-version`, `-m`/`--machine`,
  `-p`/`--processor`, `-i`/`--hardware-platform`, `-o`/`--operating-system`,
  combined short flags (for example `-srmo`), `--`, `--help`, and `--version`.
- Maps `-o`/`--operating-system` dynamically from `sysname`:
  - `Elysia` -> `ElyOS`
  - `Linux` -> `GNU/Linux`
  - Other non-empty names -> `sysname` unchanged
  - Empty `sysname` -> `unknown`
- Uses `rustix::system::uname()` on Linux (no direct `unsafe` code, zero C
  dependencies in this crate).
- Omits `processor` and `hardware-platform` in `-a` mode when their value is
  `unknown`, matching GNU coreutils and uutils `uname -a`.

## Formal Verification

- Verus: `formal/verus/m45_14_elysian_uname.rs`
- Proof manifest: `formal/proof-manifest.d/m45-14-elysian-uname.toml`
- Kani: `crates/elysian-uname/src/kani_proofs.rs` (zero `kani::assume`)
- Miri: Tree Borrows with strict provenance and leak detection enabled
- Lean 4: `formal/lean/ElysianUname.lean` (Core Lean 4 only)

## License

Dual-licensed under `MIT OR Apache-2.0`.
