# elysian-uefi-model

Clean-room pure-safe (`#![forbid(unsafe_code)]`) formal UEFI 2.10+ and pre-boot machine model (`DAB-3417`, Milestone `M50.5`) for `PhiLia093` and `ElyLD-PE`.

## Role

- Models `EFI_SYSTEM_TABLE` / `EFI_BOOT_SERVICES` lifecycle, page-aligned non-overlapping `MemoryMap`, monotonic `map_key` invalidation, and one-way `ExitBootServices` ownership transfer.
- Models Secure Boot `Setup`/`User`/`Audit`/`Deployed` mode transitions, `PK`/`KEK`/`db`/`dbx` databases (`dbx` deny-wins), SBAT component generation revocation checks, and Authenticode digest enforcement.
- Models PE32+/COFF and UKI section validation (`x86_64` `0x8664` and `aarch64` `0xaa64`, strict W^X, `.linux`/`.initrd`/`.cmdline`/`.osrel`/`.sbat`).
- Models TPM2 PCR `0..=7` SHA-256 extend chains with clean-room FIPS 180-4 SHA-256, strict monotonicity, and full event-log replay verification.
- Models the dual-arch `PhiLia093 -> Elysia` handover contract and provides a lock-free absorbing `AtomicUefiLatch`.
- License: `MIT OR Apache-2.0`, zero external runtime dependencies, zero `unsafe`.

## Limitations

- This crate is a deterministic host/formal model; live OVMF + `swtpm` UEFI boot and physical motherboard Secure Boot enrollment remain verified in `PhiLia093` and `Elysia`.
