# Chapter 10. Elysia-ZFS: CoW Storage & Integrity

**Elysia-ZFS** is a pure-safe Rust implementation of the OpenZFS on-disk
format, combining pooled copy-on-write transactions {{cite:bonwick2003zfs}}
with end-to-end block checksums {{cite:zhang2010zfs}}.

## Core Architecture

- **Transactional Object Store:** Multi-level MOS `meta_dnode` promotion
  supports arbitrary dataset growth, persistent bookmarks, and atomic TXG
  mutation planning.
- **Checksums, Compression & Encryption:** Fletcher-4 and SHA-256 verification,
  LZ4/ZLE/ZSTD codecs, and native dataset encryption with PBKDF2 key wrapping,
  zeroized key buffers, and raw send/receive (`DRR_*`) streams.
- **Differential Verification:** Pool layout, `zdb`, `zstream`, `zpool`, and
  `zfs` CLI surfaces are cross-checked directly against unmodified OpenZFS
  `2.4.5` oracle tooling across `cli_root/*` and `cli_user/*` ZTS suites.
