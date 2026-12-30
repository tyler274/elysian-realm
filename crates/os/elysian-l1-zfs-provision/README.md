# elysian-l1-zfs-provision

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` autonomous L1
encrypted OpenZFS provisioning planner and safety gate (`DAB-1489`, `M30.3`).

Composes directly with `elysian-cutover-gate` (`M28.6`) so real hardware
provisioning on the 2 TB Crucial NVMe inside the `0bda:9210` RTL9210 USB3 bridge
is strictly gated by the host-storage denylist (`144d:a80a`, `144d:a80c`,
protected pool backing roles/BDFs) and an explicit operator sentinel.

## Responsibilities

- **Dataset layout (`layout`)**: defines encrypted `l1agents/elysian`
  (`ashift=12`, `aes-256-gcm`, `raw`) and all 7 child datasets (`work`, `cache`,
  `build`, `forge`, `vms`, `ci`, `audit`) with strict host-pool collision denial
  (blocks `rpool`, `agents`, `bpool`, `boot`, `recovery`).
- **Fail-closed target guard (`guard`)**:
  - `VirtualNvmeImage`: confines virtual NVMe images strictly under
    `/agents/elysian/vms/` (trailing slash, blocks `..`, `.`, `.zfs`, `\`,
    control bytes, `//`) with 4 KiB alignment and `[64 MiB, 4 TiB]` bounds.
  - `RealUsbNvme0bda9210`: composes
    `elysian_cutover_gate::{evaluate_host_storage_denylist, evaluate_passthrough_candidate}`,
    requires exact `0bda:9210` VID/PID, rejects `rpool`/`agents` membership and
    mounted partitions, and verifies the explicit provisioning sentinel in
    constant time.
- **Provisioning state latch (`state`)**: lock-free single-word epoch-tagged
  `AtomicProvisionLatch` (`Idle -> Validated -> Provisioning -> Ready` /
  absorbing `Aborted`), verified under Loom, Kani, Miri, and Verus.

## Privacy and Safety

Zero hardcoded drive serial numbers, WWNs, EUIs, or credentials appear in this
crate or its companion Nix module (`nix/modules/l1-nvme-zfs.nix`).

## Verification

- Host tests: `cargo test -p elysian-l1-zfs-provision`
- Miri (Tree Borrows, leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test -p elysian-l1-zfs-provision`
- Loom: `RUSTFLAGS="--cfg loom" cargo test -p elysian-l1-zfs-provision --lib loom_tests`
- Kani: `cargo kani -p elysian-l1-zfs-provision --solver cadical`
- Verus: `formal/verus/l1_nvme_zfs_provision.rs` (manifest: `formal/proof-manifest.d/m30-3-l1-nvme-zfs.toml`)
