# Milestone M36 Workstation & Hardening Security Audit (`DAB-1678`, `DAB-1213`)

Independent Purple-Team security audit for Wave 95 Milestone M36 on
`tyler274/elysian-realm` `main` (`eb53b78c`), paired with the pure-safe
`#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` auditor crate
`crates/elysian-m36-audit/` and standalone Verus proof
`formal/verus/w95e_m36_audit_invariants.rs`.

## Wave 95 Track Status (at Audit Snapshot `eb53b78c`)

| Track | Ticket | Repo | Status at Snapshot | Key Security Surfaces |
| --- | --- | --- | --- | --- |
| `95A` | `DAB-1674` | `tyler274/Elysia` | In-flight (not yet merged) | Atomic CRTC/plane bounds, VRR range (`min <= max <= 480`), HDR metadata, monotonic `DRM_SYNCOBJ_TIMELINE` |
| `95B` | `DAB-1675` | `tyler274/Elysia` | In-flight (not yet merged) | `#5685` KVM MMIO `next_rip > rip` + operand decode, bounded `futex_waitv` (`<= 128`), `NTSync` batch ordering (`<= 64`) |
| `95C` | `DAB-1676` | `tyler274/elysian-realm` | In-flight (not yet merged) | Wait-free power-of-2 SPSC audio ring buffer, sub-2ms quantum (`48`/`96`/`192` kHz) |
| `95D` | `DAB-1677` | `tyler274/elysian-realm` | In-flight (not yet merged) | Closure of `M33`-`M35` findings (`#5708` case-insensitive `RPOOL` + `active_gen <= MAX_ZFS_GEN`, `#5676` word-bounded HTTP 429) |

## Prior Milestone Finding Closure Baseline (`M33`-`M35`)

- `M33` (`elysian-realm#343`, `22e178fe`): 6-crate SASS pipeline clean-room IP audit (`0` `unsafe`, `0` vendor blobs); non-blocking `M33-1`..`M33-5` tracked for `95D`.
- `M34` (`elysian-realm#346`, `6cb79074`): resolved `#339` `validate_safe_path` bypass (`aea56999`); non-blocking `M34-1`..`M34-5` tracked for `95D`.
- `M35` (`elysian-realm#354`, `62e73ad7`): resolved `#350` Nix `ciDataset`/`roCachePaths` bypasses (`d6e319f8`); non-blocking `M35-1`..`M35-5` tracked for `95D`.
- `Elysia#202` (`93B`, `75cd491a`): direct `ioeventfd`/`irqfd` GSI wiring merged; `#5685` MMIO write `next_rip > rip` and `datamatch` operand decode tracked for `95B`.
- `elysian-realm#351` (`94D`, `d3900fe1`): zero-mutation cutover pre-flight merged; `#5708` case-insensitive `RPOOL` and `active_gen <= MAX_ZFS_GEN` tracked for `95D`.

## Honest Unverified / In-Flight Scope

- Tracks `95A`, `95B`, `95C`, and `95D` have not yet merged at snapshot `eb53b78c`; each PR still requires independent per-PR audit upon opening (`elysian-m36-audit` encodes the fail-closed contract baseline).
- Physical display VRR/HDR output, live GPU gaming workloads, physical low-latency audio DAC/ADC hardware, and bare-metal 3-device cutover remain `[hardware-blocked: DAB-638]`.
