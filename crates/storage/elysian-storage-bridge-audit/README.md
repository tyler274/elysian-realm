# elysian-storage-bridge-audit

Pure-safe (`#![forbid(unsafe_code)]`) independent Purple-Team security auditor
for Milestone M30 (`DAB-1491`, `DAB-1213`).

## Attack Surfaces Covered

1. **ZFS host-to-VM delegation (`zfs_audit`):** denylist blocking `rpool`,
   `/boot`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sdd`, `.zfs/..`, encryption
   keys, symlink/percent-encoding escapes, and RW writes to RO CAS datasets.
2. **Flake and Nix module leak scanning (`flake_leak`):** detects secret paths,
   private key headers, and hardcoded drive serial / `by-id` strings without
   echoing raw secret values.
3. **L1 `0bda:9210` NVMe provisioning (`l1_provision_audit`):** unconditionally
   blocks protected host VID:PIDs (`144d:a80a`, `144d:a80c`), `rpool`, missing
   sentinels, and `ashift < 12`.
4. **NFSv4.2 transport (`nfs_audit`):** export-root escape checks,
   `root_squash` / `all_squash` uid mapping (`65534`), and `stateid`
   boot-epoch, replay, and token-forgery validation.
5. **RDMA MR / `rkey` safety (`rdma_audit`):** active-state, protection-domain,
   generation (UAF), `rkey`, permission-mask, and overflow-free bounds checks,
   plus a lock-free `AtomicAuditLedger` verified with Loom DPOR.

## Usage

```sh
HOST_TARGET="$(rustc -vV | awk '/^host:/{print $2}')"
cargo run --manifest-path crates/elysian-storage-bridge-audit/Cargo.toml \
  --target "$HOST_TARGET" -- self-test
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
