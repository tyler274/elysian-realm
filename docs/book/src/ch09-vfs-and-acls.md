# Chapter 9. Virtual File System, Naming & Access Control

> **Status:** `[Shipped]` (VFS, ACL, and network filesystem validators).

The Virtual File System (VFS) gives applications a uniform POSIX namespace over
wildly different backing stores: copy-on-write pooled storage (`Elysia-ZFS`),
classic block filesystems (`ext4`, `FAT32`), immutable compressed images
(`SquashFS`), layered sandboxes (`overlay`), and synthetic kernel interfaces
(`procfs`, `sysfs`, `devfs`, `cgroup2`, `tmpfs`, `anon`). Following classic BSD
VFS layering {{cite:mckusick2014freebsd}}, Elysia isolates every trait
boundary, path normalizer, and access-control codec inside
`#![forbid(unsafe_code)]` crates.

## 9.1. Core VFS Trait Architecture

Inside `vfs` (`attr`, `blk`, `casefold`, `path`, `pathbuf`, `stats`,
`kani_proofs`), four orthogonal abstractions separate block mechanics from
open-file state:

1. **`BlockDevice`:** Raw block-addressable storage beneath filesystems.
2. **`Filesystem`:** A mounted filesystem instance exposing its root `Inode`.
3. **`Inode`:** A stateless handle to a filesystem object performing explicit
   offset I/O (`read_at`, `write_at`), metadata inspection, and directory
   traversal.
4. **`File`:** A stateful open file description carrying a current cursor and
   supporting sequential `read`, `write`, and `seek`.

Companion pure-safe crates decompose the rest of the VFS surface:

| Category | Crates (`#![forbid(unsafe_code)]`) |
| --- | --- |
| Mount & Dispatch | `mount`, `open-flags`, `seek`, `copy-range`, `partition` |
| Metadata & Attributes | `stat`, `stat-abi`, `statfs-abi`, `xattr` |
| Concrete Filesystems | `fs-ext4`, `fs-fat32`, `fs-squashfs`, `fs-tmpfs`, `fs-overlay` |
| Synthetic & Control FS | `fs-anon`, `fs-cgroup`, `fs-dev`, `fs-sys`, `proc-dir`, `proc-fmt` |
| Copy-on-Write Pool | `elysia-zfs`, `elysia-zfs-cli`, `elysia-zfs-ioctl` (covered in [Chapter 10](ch10-elysia-zfs.md)) |

Splitting argument validators such as `open-flags`, `seek`, and `copy-range`
(`copy_file_range(2)` rejecting non-zero flags, negative offsets, and identical
source/destination ranges) keeps `errno` semantics consistent across every
filesystem driver without duplicating bounds checks.

## 9.2. Path Containment & Naming Policies

Directory lookup is historically fertile ground for TOCTOU races, symlink
escapes, and Unicode normalization bugs. Elysia constrains resolution with two
mechanisms:

- **Traversal Containment:** Resolution primitives enforce `RESOLVE_BENEATH`
  and descriptor-relative confinement, rejecting `..` escapes and absolute
  jumps outside the anchored directory handle without falling back to racy
  string-prefix checks.
- **Bounded-Buffer Casefolding & Normalization:** `vfs::casefold` implements
  OpenZFS-compatible `casesensitivity` (`sensitive`, `insensitive`, `mixed`)
  using fixed buffers capped at POSIX `NAME_MAX` (`MAX_CASEFOLD_LEN = 255`),
  guaranteeing zero unbounded heap allocation and panic-free handling of
  malformed UTF-8.

Dataset naming policy extends cleanly into `elysia-zfs::acl_xattr`, which
enforces immutable `casesensitivity`, `normalization` (`none`, `formC`, `formD`,
`formKC`, `formKD`), and `utf8only` properties, failing closed on ambiguous
normalization collisions.

## 9.3. Extended Attributes (`xattr`) & Inline SA Spillover

Linux extended attribute operations (`setxattr`, `getxattr`, `listxattr`,
`removexattr`) validate flags, attribute name lengths (`MAX_XATTR_NAME_LEN =
255`, excluding NUL), and payload sizes (`MAX_XATTR_VALUE_SIZE = 2 MiB`)
inside the pure-safe `xattr` crate.

For persistent ZFS datasets, `elysia-zfs::acl_xattr` mirrors OpenZFS `2.4.5`
storage semantics across all three `xattr` modes:

- **`xattr=off`:** Disables extended attribute storage explicitly.
- **`xattr=sa`:** Stores small attributes inline inside the object's System
  Attribute (SA) bonus buffer for low-latency reads and writes, transparently
  spilling oversized attributes into a hidden attribute directory while
  enforcing configured quotas.
- **`xattr=dir`:** Places extended attributes directly in directory-backed
  storage objects.

## 9.4. Dual ACL Engines: POSIX.1e & NFSv4

Elysia implements both major UNIX access-control models inside pure-safe,
wire-format-verified codecs (`elysia-zfs::acl_xattr`):

| Model | Wire Format & Key Properties | Core Semantics |
| --- | --- | --- |
| POSIX.1e | `system.posix_acl_{access,default}` | Mask enforcement, `to_mode` / `apply_chmod` synchronization, ordered access checks, default-ACL inheritance onto newly created children |
| NFSv4 / ZFS | `ace_t` entries (`acltype={off,nfsv4,posix}`) | Per-bit ordered evaluation giving earlier `DENY` entries strict precedence over later `ALLOW` entries, triviality detection, `aclmode={discard,groupmask,passthrough,restricted}` on `chmod`, and `aclinherit={discard,noallow,restricted,passthrough,passthrough-x}` propagation |

Because both codecs are `#![no_std]` and `#![forbid(unsafe_code)]`, they are
model-checked directly with Kani on short, malformed, and boundary-length byte
buffers, ensuring truncated or corrupt on-disk ACL headers always fail closed
without panicking.

## 9.5. Looking Ahead to Persistent Integrity

The VFS layer deliberately treats checksums, transactional updates, and dataset
encryption as lower-layer responsibilities. [Chapter 10](ch10-elysia-zfs.md)
examines how `elysia-zfs` delivers pooled copy-on-write storage, end-to-end
block integrity {{cite:bonwick2003zfs}} {{cite:zhang2010zfs}}, snapshots,
bookmarks, and live parity testing against OpenZFS `2.4.5`.
