# elysian-m38-audit

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` Purple-Team
security audit crate for Milestone M38 (`DAB-1698`, `DAB-1213`), covering
merged Tracks `97A` (`elysian-libpipewire-abi`, `er#364`), `97B`
(`elysian-pw-pulse` and `elysian-pw-alsa`, `er#366`), and `97C`
(`elysian-libjack-abi` and `elysian-pw-cli`, `er#365`).

## Scope

- Zero runtime dependencies and zero C dependencies.
- Models `extern "C"` handle-ID, `pw_properties_get` generation/invalidation,
  bounded C-string scan, fault-latch fail-closed, and callback-slot invariants.
- Models `pipewire-pulse` framing, tagstruct, name-length, table-capacity, and
  `SCM_RIGHTS` FD-budget containment invariants, plus ALSA ring widening.
- Models `pw-cli` argument safety and JSON escaping invariants, and verifies
  the M38 `unsafe-ratchet.json` footprint (`blk=497, ln=4176`).
- Provides `AtomicM38AuditLatch` with absorbing fault semantics tested under
  Loom DPOR.

See `docs/security/m38-pipewire-abi-dropin-audit.md` for findings `M38-1`
through `M38-8`.
