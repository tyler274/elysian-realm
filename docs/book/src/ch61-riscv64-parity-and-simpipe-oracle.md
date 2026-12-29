# Chapter 61. RISC-V 64 Parity, Formal Machine Model, and Confined `simpipe` Oracle (`M51`)

Milestone M51 brings clean-room (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`)
RISC-V 64 architecture primitives, bootloader handoff validation, linker
relocation fixes, a formal RV64GC/RVV 1.0/Sv/PMP/SBI machine model, and a
confined black-box oracle harness to the Elysian Realm stack.

## 61.1 Milestone M51 Architecture (`M51.1`-`M51.7`)

| Track | Repository / PR | Highlight |
| --- | --- | --- |
| `M51.1` (`DAB-3439`) | `tyler274/Elysia#251` (`6b787e87`) | `crates/core/riscv64/` (`hwprobe`, PLIC/CLINT, S-mode trap, RVV 1.0, HSM latch) |
| `M51.1c` (`DAB-3447`) | `tyler274/Elysia#254` (`67f9602b`) | `crates/kernel/src/arch/riscv64/` facade wiring (all 11 net-new `unsafe` items audited) |
| `M51.2` (`DAB-3440`) | `tyler274/PhiLia093#64` (`d3d0aed8`) | `PL093RV6` handoff table, `PE_MACHINE_RISCV64 = 0x5064`, fail-closed `linux_direct.rs`, `rdtime()` |
| `M51.3` (`DAB-3441`) | `tyler274/ElyLD#46` (`65497c19`) | Signed 20/12 `EM_RISCV` relocations, `c.lui` relaxation fix, fail-closed `R_RISCV_ALIGN` |
| `M51.4` (`DAB-3442`) | `tyler274/elysian-realm#436` (`1609338d`) | Pure-safe `crates/elysian-riscv64-model/` (`RV64GC`, RVV 1.0, Sv39/48/57, PMP, SBI v2.0) |
| `M51.5` (`DAB-3443`) | `tyler274/elysian-realm#438` (`193f91b7`) | Clean-room `crates/elysian-simpipe-oracle/` (Mode 1 CI + confined Mode 2 subprocess runner) |
| `M51.6` (`DAB-3444`) | `tyler274/elysian-realm#440` (`cdbb2813`) | Independent Purple-Team security and license-isolation audit (`crates/elysian-m51-audit/`) |
| `M51.7` (`DAB-3445`) | This chapter | Zen 5 `--release` Mode 1 benchmarks, `DAB-638` reconciliation, and Chapter 61 |

## 61.2 Security & License Isolation Audit (`M51.6`)

The independent audit (`docs/security/m51-riscv64-and-simpipe-oracle-audit.md`)
passed with zero `CRITICAL`/`HIGH` findings and zero `GPL`/`LGPL` contamination
across all four repositories (`Elysia`, `PhiLia093`, `ElyLD`, `elysian-realm`).
Three non-blocking `LOW` follow-ups were logged:

1. `M51-01`: explicit 4 KiB `pa` alignment check in `build_validated_leaf_pte` (`crates/kernel/src/arch/riscv64/mmu.rs`).
2. `M51-02`: `mem_map_count > 0 => mem_map_phys != 0 && (mem_map_phys & 7) == 0` in `Riscv64BootHandoff::validate()` (`PhiLia093`).
3. `M51-03`: assert `wl_meta.file_type().is_file()` on workload paths in `run_external_oracle()` (`crates/elysian-simpipe-oracle/src/runner.rs`).

`leondavi/simpipe` (`GPL-3.0-or-later`) remains strictly isolated across an
optional Mode 2 confined black-box subprocess boundary (`env_clear()`,
canonical non-symlink allowlisted path, longest-prefix read-only mount check,
timeout kill/reap, and bounded output reads).

## 61.3 Zen 5 `--release` Snapshot and `DAB-638` Gates

Measured on `AMD Ryzen 9 9950X3D` (`iters = 100000`, `VmHWM = 2940 KiB`, see
`docs/benchmarks/m51-riscv64-simpipe-and-qemu.md`):

- `elysian_riscv64_model::mmu::translate_sv_leaf`: `9.06 ns` warm.
- `elysian_riscv64_model::pmp::check_pmp_access`: `3.02 ns` warm.
- `elysian_riscv64_model::trap::validate_sret`: `0.79 ns` warm.
- `elysian_riscv64_model::rvv::vsetvl`: `4.59 ns` warm.
- `elysian_simpipe_oracle::validate_binary_path_policy`: `31.91 ns` warm.
- `elysian_simpipe_oracle::parse_metrics_json`: `468.84 ns` warm.
- `elysian_simpipe_oracle::verify_full_parity`: `6.57 ns` warm.

Mode 2 external `simpipe` subprocess execution (`clap_complete = 4.6.12` not in
offline cache), fresh QEMU `virt` boot latency (`qemu-system-riscv64` not on
`PATH`), and `riscv64gc-unknown-uefi` compilation remain honestly unmeasured
here. Physical RV64GC/RVV 1.0 silicon boot, hardware PMP/TLB/coherence timings,
and `BOOTRISCV64.EFI` silicon tests remain **`[hardware-blocked: DAB-638]`**.
