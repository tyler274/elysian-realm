# RFC: bcachefs and elysia-zfs Clean-Room Cross-Pollination

Status: Draft (`DAB-1386`, Wave 76 Track 76C)

## Summary

Elysia uses `elysia-zfs` (`MIT OR Apache-2.0`) as its clean-room primary filesystem and ships `bcachefs-tools` (`https://github.com/koverstreet/bcachefs-tools`) strictly as a standalone `GPL-2.0-only` userspace package for interoperability, differential testing (`xfstests`, `format`, `show-super`, `fsck -n`, `fusemount`), and LiveUSB recovery.

This RFC documents:

1. Hard license boundaries keeping `GPL-2.0-only` and `CDDL` code completely out of `MIT OR Apache-2.0` kernel crates.
2. Architectural ideas from `bcachefs` that may be studied conceptually and independently re-implemented in clean-room Rust inside `elysia-zfs`.
3. Non-goals and verification gates.

## License Boundaries

| Component | Upstream / Origin | License | Allowed Placement |
| --- | --- | --- | --- |
| `elysia-zfs` | Clean-room Rust (Elysia) | `MIT OR Apache-2.0` | Kernel and userspace crates |
| `bcachefs-tools` | `koverstreet/bcachefs-tools` (nixpkgs `bcachefs-tools-1.39.7`) | `GPL-2.0-only` | Standalone userspace Nix package ONLY |
| OpenZFS reference | `openzfs/zfs` | `CDDL-1.0` | External differential oracle / wire spec ONLY |

Hard rule: zero `GPL-2.0-only` or `CDDL-1.0` source code may be copied, translated, or linked into any `MIT OR Apache-2.0` kernel crate. `nix/packages/bcachefs-tools/default.nix` emits `LICENSE-BOUNDARY.json` enforcing `kernel_crate_reuse = "forbidden"`.

## Observed ElyLD Link-Audit Baseline

From `nix/packages/elyos-link-audit/reports/liveusb.json`:

- `bcachefs-tools-1.39.7`: `elf = 1`, `elyld = 0`, `non_elyld = 1`, `seed = false`.

The standalone wrapper (`nix/packages/bcachefs-tools/default.nix`) exposes `bcachefs-tools-link-audit` so subsequent LiveUSB/desktop closures can measure link status once `bcachefs-tools` is switched to build under the `ElyLD` stdenv.

## Clean-Room Ideas Worth Studying

The following are high-level design concepts (not source ports) suitable for independent formal design inside `elysia-zfs`:

1. **Multi-tier bucket allocation & foreground/background copygc**: Separating latency-sensitive foreground allocations from background compaction with bounded work credits complements `elysia-zfs`'s metaslab/TXG allocator under flash fragmentation and RT workloads.
2. **Extent merging & compact B-tree key layout**: Coalescing contiguous physical extents and keeping fixed-size key prefixes reduces metadata traversal depth and mirrors `elysia-zfs` ZAP/DMU hot-path goals.
3. **Inline checksums & scrub reconciliation**: Pairing per-extent cryptographic/CRC checksums with background reconcile workers aligns with `elysia-zfs` Fletcher-4 / SHA-256 verification and `DAB-1213` hostile-hardware assumptions.
4. **Dynamic flash geometry (`ashift` / physical sector floor)**: `bcachefs`'s explicit block-size vs bucket-size separation parallels `elysia-zfs` Wave 75A (`DAB-1353`) NVMe `lbads`/`NPWG` `ashift = 12` floor detection.
5. **Multi-device erasure coding & rebalance**: Studying EC stripe placement vs RAID-Z helps quantify write-amplification and degraded-rebuild latency tradeoffs in `xfstests` benchmarks.
6. **Self-contained `show-super` + `fsck -n` differential contract**: `nix/packages/bcachefs-tools/bcachefs_oracle.py` validates `format`, `show-super`, `fsck -n`, and `fusemount` capabilities cleanly against sparse temporary images and feeds into Wave 76B (`DAB-1385`) `xfstests` runs.

## Non-Goals

- Porting or embedding `bcachefs` into the Elysia kernel.
- Copying any `GPL-2.0-only` code from `bcachefs-tools` or Linux into `elysia-zfs` or any `MIT OR Apache-2.0` crate.
- Modifying `docs/book/`, `README.md`, or `metrics-snapshot.md` in this track.
- Running destructive commands against physical block devices.

## Verification Gates

- Unit tests: `python3 -W error -B -m unittest nix/packages/bcachefs-tools/test_bcachefs_oracle.py -v`
- Plan mode: `python3 -W error -B nix/packages/bcachefs-tools/bcachefs_oracle.py --mode plan`
- Live interop (requires `bcachefs-tools` in `PATH` and optional `/dev/fuse`): `bcachefs-oracle --mode live --allow-skip`
- Link audit: `bcachefs-tools-link-audit <report.json>`
- Repo guards: `scripts/check-repo-ownership.py`, `scripts/check-proof-drift.py`, `scripts/check-no-stale-brand-refs.sh`.
