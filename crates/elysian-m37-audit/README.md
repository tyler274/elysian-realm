# elysian-m37-audit

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` Purple-Team
security audit crate for Milestone M37 (PipeWire/JACK audio stack and kernel
ALSA PCM `mmap` ring, covering merged Tracks `96A`, `96B`, and `96C`).

## Scope

- Zero runtime dependencies and zero C dependencies.
- Validates PipeWire `protocol-native` header sizes, `SCM_RIGHTS` FD budgets,
  canonical SPA-Pod nesting/alignment/padding, and proxy ID table invariants.
- Validates ALSA PCM `mmap` geometry, `SYNC_PTR` bounds and atomic commit
  ordering, and overflow-free wraparound pointer arithmetic.
- Validates DAG admission (bounds, self-loops, cycles, parallel edges), RT
  priority-inversion avoidance, mixer `NaN`/`Inf` rejection, and Q16.16 DLL
  clock-drift clamping.
- Provides `AtomicM37AuditLatch` with absorbing fault semantics tested under
  Loom DPOR.

See `docs/security/m37-pipewire-jack-audio-audit.md` for findings `M37-1`
through `M37-6`.
