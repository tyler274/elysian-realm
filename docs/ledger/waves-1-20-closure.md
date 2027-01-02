# Waves 1-20 Closure and Deferred-Item Ledger (`DAB-628`)

This ledger audits Waves 1 through 20 across `tyler274/elysian-realm` and
`tyler274/Elysia` against live merged PR commits, local proof files/manifests,
and Linear ticket IDs. Validate offline with:

```sh
python3 -W error -B scripts/verify-ledger.py
python3 -W error -B -m unittest -v scripts/test_verify_ledger.py
```

## Schema

Every audit row uses exactly 7 pipe-delimited columns:

`| Wave | Linear | Repo | PR | Commit | Proof Path | Status |`

Allowed `Status` values: `CLOSED`, `PARTIAL`, `OPEN`, `DEFERRED`, `HW-BLOCKED`.
`Proof Path` must be either `none` or a repository-relative path that exists
in this checkout (for `elysian-realm` proofs) or `external:<repo>/<path>` for
kernel-repo proofs verified in `tyler274/Elysia`.

## Audit Table

| Wave | Linear | Repo | PR | Commit | Proof Path | Status |
| --- | --- | --- | --- | --- | --- | --- |
| W1 | DAB-671 | elysian-realm | #44 | 70e4464d | none | CLOSED |
| W2 | DAB-675 | elysian-realm | #45 | 1b16a3e1 | none | CLOSED |
| W3 | DAB-676 | elysian-realm | #46 | 47666e5b | none | CLOSED |
| W4 | DAB-655 | elysian-realm | #47 | c386c115 | crates/formal/elysian-milestone-audits/proofs/verus/elysian_realm_invariants.rs | CLOSED |
| W5 | DAB-604 | elysian-realm | #48 | 15c88855 | none | CLOSED |
| W6 | DAB-548 | elysian-realm | #49 | 0eda233d | crates/desktop/elysian-ai-copilot/proofs/verus/qwen3_tts_invariants.rs | CLOSED |
| W7 | DAB-657 | elysian-realm | #50 | 8c6ea973 | crates/os/elysian-relibc/proofs/verus/relibc_ldso_invariants.rs | CLOSED |
| W8 | DAB-678 | elysian-realm | #51 | 904fc1b3 | none | CLOSED |
| W9 | DAB-682 | elysian-realm | #52 | 62a00c61 | none | CLOSED |
| W10 | DAB-684 | elysian-realm | #53 | 2ebf9c18 | none | CLOSED |
| W11 | DAB-665 | elysian-realm | #54 | 8d34516a | none | CLOSED |
| W12 | DAB-667 | elysian-realm | #55 | b51e0873 | crates/virt/elysian-hw-profiles/proofs/verus/hw_profile_invariants.rs | CLOSED |
| W13 | DAB-681 | elysian-realm | #61 | 363ef096 | none | CLOSED |
| W14 | DAB-638 | elysian-realm | #62 | 63c60547 | none | HW-BLOCKED |
| W15 | DAB-666 | elysian-realm | #63 | 1a48ccb9 | none | PARTIAL |
| W16 | DAB-683 | elysian-realm | #64 | d24ab68a | none | CLOSED |
| W17 | DAB-639 | elysian-realm | #66 | 39cc2dbb | none | CLOSED |
| W18 | DAB-583 | Elysia | #2 | 801852d6 | external:Elysia/formal/verus/atg_sched_invariants.rs | CLOSED |
| W19 | DAB-629 | Elysia | #6 | 35dae04c | external:Elysia/formal/proof-manifest.toml | CLOSED |
| W20 | DAB-630 | Elysia | #7 | ec8fe05a | external:Elysia/formal/proof-manifest.toml | CLOSED |
| W20 | DAB-593 | Elysia | #8 | 417c4f2c | external:Elysia/crates/security/cve-proofs | CLOSED |
| W20 | DAB-631 | Elysia | #9 | 039fdeec | external:Elysia/formal/proof-manifest.toml | CLOSED |
| W20 | DAB-600 | Elysia | #10 | 9b2f2a3c | external:Elysia/crates/security/oci-sandbox | CLOSED |
| W20 | DAB-602 | Elysia | #11 | 767c9569 | external:Elysia/crates/zfs/zfs-container-lease | CLOSED |
| W20 | DAB-620 | Elysia | #12 | 9a32ead7 | external:Elysia/crates/drivers/drm | CLOSED |
| W20 | DAB-625 | Elysia | #13 | 64d9919f | external:Elysia/crates/security/eac-lockdown | CLOSED |
| W20 | DAB-546 | Elysia | #14 | abfa8fba | external:Elysia/crates/drivers/dmabuf-nvme | CLOSED |
| W20 | DAB-610 | Elysia | #15 | 1913b0ea | external:Elysia/crates/virt/vmm-nested-multi | CLOSED |
| W20 | DAB-640 | Elysia | #16 | 85cab8ae | none | CLOSED |
| W20 | DAB-238 | Elysia | #17 | 37a32c29 | external:Elysia/crates/drivers/usb | PARTIAL |
| W20 | DAB-249 | Elysia | #18 | e1543bee | external:Elysia/crates/drivers/pci | PARTIAL |
| W20 | DAB-633 | Elysia | #19 | 05ff5323 | external:Elysia/crates/zfs/elysia-zfs | CLOSED |
| W20 | DAB-332 | Elysia | #20 | 4a7d051f | external:Elysia/formal/proof-manifest.toml | CLOSED |
| W20 | DAB-621 | Elysia | #22 | ebe8498d | external:Elysia/crates/drivers/drm-amd | PARTIAL |
| W20 | DAB-635 | Elysia | #23 | d6e06783 | external:Elysia/crates/fs/dm-crypt | PARTIAL |
| W20 | DAB-669 | Elysia | #28 | 06461b07 | external:Elysia/formal/proof-manifest.toml | CLOSED |
| W20 | DAB-693 | Elysia | #31 | 78694a9f | external:Elysia/formal/proof-manifest.toml | CLOSED |
| W20 | DAB-694 | Elysia | #33 | 2d08e522 | external:Elysia/formal/proof-manifest.toml | CLOSED |
| W20 | DAB-696 | Elysia | #34 | 48391d0a | external:Elysia/formal/proof-manifest.toml | CLOSED |

## Open / Hardware-Blocked Notes

- `DAB-638` (`HW-BLOCKED`): Physical bare-metal bring-up on Cyrene, ThinkPad
  P16 Gen 2, and Surface Pro 11 (`X1E80100`) remains gated on physical hardware
  execution.
- `DAB-666` (`PARTIAL`): Host/QEMU differential benchmarks landed; bare-metal
  Tier 3 WCET deltas remain gated on `DAB-638`.
- `DAB-238`, `DAB-249`, `DAB-621`, `DAB-635` (`PARTIAL`): Core crates and
  model/VM verification landed in Wave 20; physical peripheral/GPU/LUKS2
  hardware validation remains gated on `DAB-638` (and ongoing Wave 68/69
  hardening via `DAB-1213` / `DAB-1241`).
- Every commit hash above is copied verbatim from merged GitHub PR history on
  `tyler274/elysian-realm` and `tyler274/Elysia`.
