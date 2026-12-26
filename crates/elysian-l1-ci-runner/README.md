# elysian-l1-ci-runner

Pure-safe `#![no_std]` + `alloc` (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) isolation policy and CoW clone-per-job planner for L1 self-hosted CI runners in `elysian-realm` (`DAB-1647`).

## Contents

- Scoped ZFS dataset enforcement strictly under `agents/elysian/ci` (`validate_ci_dataset`, `plan_job_clone`), generating per-job clone and teardown specs with safe identifier checks.
- Read-only cache and Nix store mount validator (`validate_mount_spec`) enforcing `ro,nosuid,nodev,noexec` on cache mounts and rejecting writable host/store mounts or path traversal.
- Fail-closed host-storage, secret, and PCI denylist checks blocking `rpool`, `/boot`, `/var/lib/sbctl`, `144d:a80a`, `144d:a80c`, and ambient secret environment variables.
- Single-word lock-free `AtomicJobLatch` with absorbing fault/revocation state (`#[cfg(all(test, loom))]` DPOR tested).
- Companion NixOS module: `nix/modules/l1-selfhosted-ci.nix`.

## Status

- `[hardware-blocked]` Live L1 ZFS-delegated multi-runner soak against GitHub Actions ephemeral registration tokens requires host NixOS activation and user-supplied runner secrets.
- Formal verification: standalone Verus model `formal/verus/l1_ci_isolation_policy.rs`, Kani harnesses (zero `kani::assume`), Loom DPOR, and Miri Tree Borrows.
