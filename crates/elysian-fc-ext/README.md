# elysian-fc-ext

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`
Firecracker fast-loop extension layer for Milestone M46.4 (`DAB-1946`).

Composes directly with `elysian-vmm-faultblk`, `elysian-vmm-seedfat`, and
`elysian-vmm-usernet` with zero GPL/LGPL/C dependencies.

## Modules

- `cpuid`: opt-in AMD SVM / Intel VMX CPUID mask and MSR allowlist policy
  (`enable_nested_virt = false` by default).
- `gdbstub`: strict `gdbstub` endpoint validator (default-disabled; allows only
  `127.0.0.1:<1024..=65535>` or `0600` Unix sockets under `/agents/elysian/vms/`
  or `/run/elysian-`).
- `devices`: validated attachment builders for `elysian-vmm-faultblk`,
  `elysian-vmm-seedfat` (read-only GPT + FAT32), and `elysian-vmm-usernet`
  (loopback `hostfwd` only).
- `config`: deterministic Firecracker JSON config + extension manifest generator
  and lock-free `AtomicFcExtLifecycle` (`Draft -> Validated -> Launched`,
  absorbing `Aborted`).
- `patches/README.md`: minimal surgical upstream Firecracker extension seams
  (no vendored GPL/C code).

## Verification

- Verus: `formal/verus/m46_4_fc_ext.rs` (standalone `fn main() {}`, zero
  escapes) bound by `formal/proof-manifest.d/m46-4-fc-ext.toml`.
- Lean 4: `formal/lean/M46_4FcExt.lean` (Core-only, zero `sorry`).
- Kani: `cargo +1.100.1 kani -p elysian-fc-ext --solver cadical`.
- Loom: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release -p elysian-fc-ext --lib`.
- Miri: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-fc-ext --lib`.
