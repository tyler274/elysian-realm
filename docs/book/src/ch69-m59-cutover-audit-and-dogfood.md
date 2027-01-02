# Chapter 69. M59 Cutover Purple-Team Audit, Benchmarks & Dogfood Corpus (`M59`)

Milestone `M59` (`DAB-3472`, `DAB-3478`) documents the `DAB-1213` Purple-Team
audit across `elysian-vmm`, PipeWire, and NixOS cutover modules, the `#4318`
live cutover benchmark specification, and the offline/live dogfood corpus
runner (`scripts/run-m59-dogfood-corpus.py`).

## 69.1 Purple-Team Audit Summary (`M59.4`, `DAB-3478`)

Full line-cited findings live in `docs/security/m59-cutover-purple-team-audit.md`:

- Baseline snapshot (`Wave 31D`): `0` Critical, `3` High (`M59-PW-1..3`),
  `5` Medium (`M59-PW-4..6`, `M59-VMM-1..2`), `3` Low (`M59-VMM-3..4`,
  `M59-NIX-1`), and `2` verified Pass controls (`M59-OK-1..2`).
- Wave 32 closed all six PipeWire findings (`M59-PW-1`..`M59-PW-6`) across
  `elysian-pipewire-daemon`, `elysian-libpipewire-abi`, and
  `nix/modules/elysian-pipewire-live.nix` ([Chapter 64](ch64-pipewire-production-stack.md)).
- Remaining `elysian-vmm` (`M59-VMM-1..4`) and `world-rebuild.nix` (`M59-NIX-1`)
  items track toward live cutover parity while `services.elysianSubhostVm.backend`
  defaults safely to `"qemu"`.

## 69.2 Dogfood & Compatibility Corpus Runner (`M59.3`, `DAB-3472`)

`scripts/run-m59-dogfood-corpus.py` (tests:
`scripts/test_run_m59_dogfood_corpus.py`; plan:
`docs/verification/m59-dogfood-corpus-plan.md`) is a pure Python 3 stdlib,
`shell=False` runner covering five suites: `win-gdk-compat`, `hoyoverse-aagl`,
`cross-os-app-corpus`, `cross-os-ux-perf`, and `autonomous-dogfood`. It enforces
path/symlink/forbidden-prefix confinement, strips secrets from child
environments, bounds captured output, and reports unmeasured live runs honestly
as `PendingLive`, `skipped_absent`, or `[hardware-blocked: DAB-638]`.

## 69.3 Cutover Benchmarks (`PendingLive`)

All `qemu` vs `elysian-vmm`, PipeWire audio/video, and NixOS cutover rows in
`docs/benchmarks/m59-cutover-benchmarks.md` are marked `PendingLive` with zero
fabricated numbers. Physical audio/GPU/device captures remain
`[hardware-blocked: DAB-638]`.
