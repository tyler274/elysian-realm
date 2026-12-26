# Chapter 10. Elysia-ZFS: CoW Storage & Integrity

> **Status:** `[Shipped]` (unified `elysia-zfs` CoW, encryption, and OpenZFS parity models).

**Elysia-ZFS** (`elysia-zfs`, `elysia-zfs-cli`, `elysia-zfs-ioctl`) is a
pure-safe, `#![no_std]` + `alloc` Rust implementation of the OpenZFS on-disk
format, combining pooled copy-on-write transactions {{cite:bonwick2003zfs}}
with end-to-end block checksums {{cite:zhang2010zfs}}. All three crates compile
with `#![forbid(unsafe_code)]`, isolating parsing, transactional planning,
encryption, compression, and ACL policy away from raw block-device I/O.

## 10.1. Layered On-Disk Stack

The `elysia-zfs` module layout maps directly onto OpenZFS architectural layers:

| Layer | Key Modules | Core Responsibilities |
| --- | --- | --- |
| Physical & Labels | `label`, `nvlist`, `uberblock`, `blkptr`, `mirror`, `raidz` | On-disk vdev labels (`L0..L3`), XDR `nvlist` encoding, uberblock election, 128-byte `Blkptr`, mirror/RAIDZ redundancy |
| Integrity & ZIO | `checksum`, `zio`, `compress`, `codec_ddt`, `accel` | Fletcher-2/4, SHA-256, BLAKE3, `zio_eck_t` trailers, multi-DVA failover, gang blocks, embedded BPs, pure `no_std` `lz4`/`zle`/`zstd` |
| Native Encryption | `crypto`, `crypto_keys`, `boot_key` | `aes-256-gcm` encryption, `PBKDF2-HMAC-SHA1`, `HKDF-SHA512`/`HKDF-SHA256`, `DSL_CRYPTO_KEY` unwrapping, `objset_phys_t` HMAC checks, zeroized key buffers |
| Object & DSL Layer | `dmu`, `mos`, `txg`, `spacemap`, `zil`, `bookmark`, `send_recv` | Multi-level MOS `meta_dnode` promotion, CoW TXG writer, metaslab/log-spacemap allocation, ZIL replay, snapshots, clones, persistent bookmarks, `DRR_*` streams |
| POSIX & Block Frontends | `zpl`, `sa`, `acl_xattr`, `casefold`, `quota`, `delegation_vdev`, `zvol` | POSIX ZPL operations, SA bonus/spill & `xattr=sa`, POSIX.1e/NFSv4 ACLs, ZFS dataset leases, ZVOL block devices |
| Assurance & Fault Injection | `verify`, `inject`, `scrub`, `arc_pressure`, `loom_tests`, `proptest_tests` | Kani format/bounds harnesses, corruption injection, scrub recovery, ARC pressure simulation, Loom/proptest suites |

## 10.2. Transactional Object Store & Bookmarks

Copy-on-write semantics guarantee that a committed transaction group (TXG)
transitions atomically from one consistent uberblock to the next:

- **Multi-level MOS growth:** `meta_dnode` indirect-block promotion lets pools
  scale dynamically without fixed upfront inode tables.
- **Snapshots, clones & bookmarks:** Atomic snapshot creation and CoW clones
  preserve historical block trees at zero copy cost, while persistent bookmarks
  pin the exact TXG/GUID origin needed for incremental replication without
  retaining old snapshot data.
- **Crash recovery (ZIL):** Dirty-pool replay reconstructs acknowledged
  synchronous writes from the ZFS Intent Log before exposing the mounted
  dataset to userspace.

## 10.3. Checksums, Compression & Native Encryption

Every non-embedded block pointer carries an end-to-end cryptographic or
high-speed checksum (`fletcher2`, `fletcher4`, `sha256`, `blake3`) paired with
self-describing `zio_eck_t` trailers {{cite:zhang2010zfs}}. Silent disk
corruption triggers automatic failover across mirror or RAIDZ DVAs rather than
returning tampered bytes to applications.

Pure `no_std` decompression handles `lz4`, `zle`, and `zstd` directly inside
`#![forbid(unsafe_code)]` Rust. Native dataset encryption wraps per-dataset
master keys with `PBKDF2-HMAC-SHA1` and `HKDF-SHA512`/`HKDF-SHA256`, encrypts
dnodes and normal data blocks with `aes-256-gcm`, verifies `objset_phys_t`
HMACs, preserves ciphertext verbatim across raw `DRR_*` send/receive streams,
and scrubs transient key buffers on drop.

## 10.4. Differential Verification Against OpenZFS 2.4.5

Rather than relying on self-authored unit fixtures alone, Elysia-ZFS compares
pool images, `zdb -e -bbcc`, `zstream`, `zfs`, and `zpool` CLI behavior
directly against **unmodified OpenZFS `2.4.5`** oracle tooling. Format
decoders and space-map encoders inside `verify.rs` carry heavy Kani coverage
{{cite:kroening2014cbmc}} (58 documented `kani::assume` sites accounting for
fixed on-disk bit widths, examined in companion paper **P2**).

Physical multi-drive NVMe pool expansion, resilvering, and fault-recovery ZTS
runs on bare-metal Cyrene hardware remain pending dedicated hardware bring-up;
image-level oracle parity is verified continuously on hosts.

## 10.5. OpenZFS 2.3+ Feature Gate & Torture Harnesses

To guard existing host pools during dual-boot and Stage 4 bring-up,
`elysian-realm` layers three safety-first tools in front of live storage:

- **Feature compatibility gate (`crates/elysian-zpool-compat`,
  `tyler274/elysian-realm#52`, `DAB-682`):** A `#![no_std]`
  `#![forbid(unsafe_code)]` OpenZFS 2.3+ feature registry, fail-closed
  read-only/read-write mount policy, and vdev label/uberblock anti-clobber
  detector operating purely on caller-supplied byte slices (zero block-device
  opens). It encodes the exact 19 canonical features observed across the Cyrene
  reference pools: `agents` (18 active features) and the `rpool` mirror (19
  active features, adding `large_dnode`).
- **Synthetic pool torture (`nix/packages/zfs-torture/`,
  `tyler274/elysian-realm#51`, `DAB-678`):** The `elysian-zfs-torture/v1` CLI
  and companion `.github/workflows/zfs-torture.yml` run synthetic file-backed
  vdev torture, crash-replay, mirror-heal, and anti-clobber checks strictly
  inside validated ephemeral directories, refusing protected paths
  (`/dev/nvme*`, `/dev/sd*`, `/dev/disk/*`, `/var/lib/sbctl`, `/boot`, `/efi`,
  `/etc/secureboot`, `/proc`, `/sys`).
- **Multi-lock scratch NVMe/USB torture (`nix/packages/scratch-hw-torture/`,
  `tyler274/elysian-realm#53`, `DAB-684`):** A read-only-by-default
  (`plan`/`--dry-run`) scratch-device torture and read-only `agents` probe
  harness. No personal device serial numbers are committed in version control;
  operators supply target and protected serials strictly at runtime.

## 10.6. Pre-Rebuild Snapshots & Safe Rollback (`elysian.zfs.rebuildSnapshots`)

To protect live encrypted OpenZFS workstations across `nixos-rebuild` upgrades,
`elysian-realm` exports the opt-in NixOS module
`nixosModules.zfsRebuildSnapshots` (`nix/modules/zfs-rebuild-snapshots.nix`,
default `enable = false`) and the pure-Python stdlib CLI
`elysian-zfs-rollback` (`nix/packages/zfs-rebuild-snapshots/`):

- **Generation-tagged checkpoints:** On activation
  (`system.activationScripts.elysian-zfs-rebuild-snapshot`), non-excluded
  descendants of `datasets` receive `@<prefix>-gen-<N>-<YYYYMMDD-HHMMSS>`
  snapshots tagged with ZFS user properties `org.elysian:gen`,
  `org.elysian:system`, `org.elysian:kernel`, and `org.elysian:phase=switch`.
  Datasets matching `excludeDatasets` (and their children, such as caches and
  temporary trees) are skipped.
- **Explicit pre-rebuild wrapper:** When `enablePreRebuildWrapper` is `true`
  (default), `elysian-rebuild` records an explicit
  `org.elysian:phase=pre-rebuild` checkpoint before invoking
  `nixos-rebuild "$@"`.
- **Bounded retention:** Pruning removes managed `<prefix>-gen-*` snapshots
  older than `retentionDays` (default `14`) while guaranteeing that at least
  `minKeep` (default `5`) newest rebuild snapshots per dataset remain intact.
  Safety `@pre-rollback-*`, legacy `@nixos-*`, and manual snapshots are never
  pruned automatically.
- **Safe rollback & boot-environment recovery (`elysian-zfs-rollback`):**
  - `list` shows generation-tagged checkpoints (`@<prefix>-*` and legacy
    `@nixos-*`) with generation, system store path, kernel, timestamp, and
    referenced bytes.
  - `diff <snapshot>` previews filesystem changes via `zfs diff`.
  - `rollback <snapshot>` and `clone-boot <snapshot> --target <dataset>` are
    **dry-run by default** and require `--apply`. Both create a safety
    `@pre-rollback-<YYYYMMDD-HHMMSS>` snapshot before mutating state. Direct
    `rollback` refuses to proceed when newer non-excluded snapshots exist
    unless `--recursive` or `--force-newer` is explicitly passed; for live-safe
    recovery that leaves newer snapshots and `@pre-rollback-*` untouched, use
    `clone-boot`.

For unencrypted `root=zfs:<dataset>` kernel boot support added in `Elysia#76`
(`64138383`, `DAB-782`), see [Chapter 3, Section 3.8](ch03-boot-and-handoff.md#waves-48-52-branding-guards--rootzfsdataset-boot-addendum).
