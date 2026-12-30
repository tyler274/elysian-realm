# elysian-m51-audit

Independent (`DAB-1213`) Purple-Team security audit harness and automated
clean-room license/provenance verifier covering Milestone `M51.1`-`M51.5`
(`DAB-3444`, Milestone `M51.6`).

## Scope

- `tyler274/Elysia#251` (`6b787e87`) and `#254` (`67f9602b`): Sv39/Sv48/Sv57
  W^X and PMP isolation, S-mode trap/syscall/RVV register boundaries, and all
  11 net-new `riscv64` `unsafe` items.
- `tyler274/PhiLia093#64` (`d3d0aed8`): `PL093RV6` handoff validation,
  memory-map normalization, and Secure Boot PE/COFF `0x5064` chain.
- `tyler274/ElyLD#46` (`65497c19`): `EM_RISCV` relocation/relaxation bounds and
  fail-closed `R_RISCV_ALIGN`.
- `tyler274/elysian-realm#436` (`1609338d`) and `#438` (`193f91b7`):
  `elysian-riscv64-model` and `elysian-simpipe-oracle` subprocess sandbox
  containment.
- Automated `MIT OR Apache-2.0` / zero-copyleft provenance checks across
  `Elysia`, `PhiLia093`, `ElyLD`, and `elysian-realm`.

`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`, zero external dependencies.
See `docs/security/m51-riscv64-and-simpipe-oracle-audit.md`.
