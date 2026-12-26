# elysian-zfs-delegate

Pure-safe `#![no_std]` (`+ alloc`) scoped host-to-VM ZFS `agents/` delegation
policy crate for Milestone M30.2 (`DAB-1488`, `DAB-1213`).

## Modules

- `policy`: allowlisted `agents/elysian/{cache,src,ci,forge,vms}` dataset and
  host-path validators enforcing read-only base CAS vs read-write clones,
  `virtiofs` / `NFSv4.2` transport checks (rejecting `no_root_squash`), and a
  fail-closed denylist blocking `rpool`, `/boot`, `/efi`, `/etc/nixos`,
  `/var/lib/sbctl`, `.zfs/..`, traversal, control bytes, and encryption keys.
- `session`: single-word lock-free epoch-tagged `AtomicSessionGate` for CoW
  session clone/mount/rollback lifecycles with bounded concurrency and an
  absorbing `Revoked` state.

## NixOS Module

Exported as `nixosModules.zfsVmDelegation` (`nix/modules/zfs-vm-delegation.nix`,
opt-in `enable = false`).

## Verification

- Verus: `formal/verus/zfs_vm_delegation.rs` (standalone `fn main() {}`, zero
  escapes) bound by `formal/proof-manifest.d/m30-2-zfs-delegation.toml`.
- Kani: `cargo +nightly kani -p elysian-zfs-delegate --solver cadical -j`.
- Loom: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release -p elysian-zfs-delegate --lib`.
- Miri: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-zfs-delegate --lib`.
- NixOS module tests: `python3 -W error -B -m unittest -v tests/test_zfs_vm_delegation.py`.
