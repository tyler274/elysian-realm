# elysian-milestone-audits

Consolidated pure-safe (`#![forbid(unsafe_code)]`) Purple-Team security and clean-room license-isolation audit suite for `elysian-realm` (`M63.2`, `DAB-3494`).

## Modules

| Module | Replaces | Milestone |
| --- | --- | --- |
| `m32` | `elysian-m32-escape-audit` | M32 nested-SVM escape, virtiofsd RO CAS, auth isolation |
| `m34` | `elysian-m34-audit` | M34 multi-hop VFIO, nested AMD-Vi vIOMMU, control plane |
| `m35` | `elysian-m35-audit` | M35 security audit checks |
| `m36` | `elysian-m36-audit` | M36 DRM/syncobj, Wine/KVM MMIO, RT-Audio |
| `m37` | `elysian-m37-audit` | M37 PipeWire/JACK audio stack and ALSA mmap ring |
| `m38` | `elysian-m38-audit` | M38 PipeWire/JACK C-ABI and PulseAudio/ALSA compat |
| `m49` | `elysian-m49-audit` | M49 `elysian-sys` and ABI facades |
| `m50` | `elysian-m50-audit` | M50 cross-ISA and UEFI soundness |
| `m51` | `elysian-m51-audit` | M51 RISC-V64 and `simpipe-oracle` isolation |

## Verification

- Unit/integration tests: `cargo test -p elysian-milestone-audits`
- Kani (zero `kani::assume`): `cargo kani -p elysian-milestone-audits --solver cadical`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release -p elysian-milestone-audits --lib`
- Miri Tree Borrows: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-milestone-audits --lib`
- Colocated Verus/Lean 4 proofs live under `proofs/{verus,lean}/` and are bound by `proofs/manifest.toml`.
