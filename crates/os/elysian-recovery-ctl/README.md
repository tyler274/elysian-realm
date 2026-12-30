# elysian-recovery-ctl

Pure-safe (`#![forbid(unsafe_code)]`), zero-dependency read-only forensic
disaster-recovery controller and guided repair planner for Elysian Realm.

## Guarantees

- **Read-only forensic first**: `OperationMode::ReadOnlyForensic` unconditionally
  refuses all mutating and destructive actions.
- **Protected pool defense**: `agents` and `rpool` cannot be destroyed under any
  mode (`PolicyError::ProtectedPoolDestroyDenied`). Mutating repairs targeting a
  protected pool require `confirm_mutating = true`, `confirm_protected = true`,
  and a matching `typed_pool_name`.
- **Allowlisted argv**: emits sanitized argv vectors strictly for approved
  recovery binaries (`zpool`, `zfs`, `zdb`, `cryptsetup`, `nvme`, `smartctl`,
  `sgdisk`, `efibootmgr`, `sbctl`, `fsck`, `mount`, `umount`).

## Quick Usage

```sh
elysian-recovery-ctl self-test
elysian-recovery-ctl inspect --scenario broken-initrd --pool rpool --altroot /mnt
elysian-recovery-ctl plan --scenario locked-encrypted-pool --pool rpool --altroot /mnt \
  --repair --confirm-mutating --confirm-protected --typed-pool rpool
```

## Verification

- Unit tests: `cargo test --target x86_64-unknown-linux-gnu`
- Miri Tree Borrows: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --target x86_64-unknown-linux-gnu`
- Kani (4 zero-`kani::assume` proofs): `cargo kani -j --solver cadical`

## License

Dual-licensed under MIT or Apache-2.0.
Repository: <https://github.com/tyler274/elysian-realm>
