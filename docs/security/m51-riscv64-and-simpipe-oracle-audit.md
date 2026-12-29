# M51 Independent Purple-Team Security & License Isolation Audit (`DAB-3444`)

- **Milestone**: `M51.6` (strict separation of duties per `DAB-1213`: auditor authored zero M51 implementation PRs)
- **Harness crate**: `crates/elysian-m51-audit/` (`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`, zero external dependencies)
- **Overall verdict**: **PASS (0 High/Blocking findings, 3 Low follow-ups, 0 GPL/LGPL contamination)**

## 1. Audited Merged Deliverables

| PR | Merge SHA | Scope Audited | Verdict |
| --- | --- | --- | --- |
| `tyler274/Elysia#251` | `6b787e87` | `crates/core/riscv64/` (Sv39/Sv48/Sv57, PMP, trap, RVV 1.0, SBI v2.0, `hwprobe`, HSM latch) | PASS |
| `tyler274/Elysia#254` | `67f9602b` | `crates/kernel/src/arch/riscv64/` + all 11 net-new `riscv64` `unsafe` items + `formal/unsafe-ratchet.json` | PASS (1 Low) |
| `tyler274/PhiLia093#64` | `d3d0aed8` | `crates/philia093/src/riscv64.rs` (`PL093RV6`), PE `0x5064`, `linux_direct.rs`, `rdtime()` | PASS (1 Low) |
| `tyler274/ElyLD#46` | `65497c19` | `EM_RISCV` relocations, relaxation bounds, fail-closed `R_RISCV_ALIGN`, `linker-diff` | PASS |
| `tyler274/elysian-realm#436` | `1609338d` | `crates/elysian-riscv64-model/` formal machine model | PASS |
| `tyler274/elysian-realm#438` | `193f91b7` | `crates/elysian-simpipe-oracle/` confined black-box subprocess harness | PASS (1 Low) |

## 2. Subsystem Findings

### 2.1 `Elysia#251` (`6b787e87`) and `Elysia#254` (`67f9602b`)

- **Sv39/Sv48/Sv57 `W^X` & Canonical VAs**: `crates/core/riscv64/src/sv_mmu.rs` validates `PTE_V`, reserved high bits `54..=60`, rejects reserved `R=0 && W=1`, enforces `!(W && X)`, validates non-leaf constraints at `L0_4K`, verifies hugepage `PPN` alignment (`9 * level`), and checks sign-extended canonical VAs via exact arithmetic shifts (`25`/`16`/`7`). `map_mmio` uses `checked_add(0xFFFF_FFC0_0000_0000)` followed by `validate_canonical_va`.
- **PMP Isolation**: `crates/core/riscv64/src/pmp.rs` rejects reserved `R=0 && W=1`, enforces Lock (`L`) immutability for both `idx` and `TOR`-paired `idx + 1`, decodes `NAPOT` in `u128` without shift overflow (`k <= 64`, `k + 3 <= 67 < 128`), applies lowest-index-wins with full-range coverage, defaults to deny for non-M-mode, and rejects `0`, `0xFFFF_FFFF`, and `u64::MAX` in `check_pmp_dma_range`.
- **S-mode Trap, Syscall, & RVV 1.0 Boundaries**: `crates/core/riscv64/src/trap.rs` clears `SPP`, `SIE`, and `SUM`, sets `SPIE`, and synchronizes `SD` from `FS`/`VS` dirty bits in `prepare_user_return()`. `rvv.rs` bounds `VLEN` (`64..=65536`, power of two), `ELEN` (`8..=64`, `<= vlen`), checks `context_bytes()` with `checked_mul`, and rejects illegal `vtype` encodings. `seccomp.rs` uses `AUDIT_ARCH_RISCV64`.
- **All 11 Net-New `unsafe` Items Verified (`formal/unsafe-ratchet.json`, `+0` `missing_safety`)**:
  1. `6` inline-asm blocks (`mod.rs`: `sbi_ecall`, `wait_for_interrupt`, `CpuOps::id`, `disable_interrupts`, `enable_interrupts`; `mmu.rs`: `write_satp_and_sfence`): minimal CSR/register-only instructions with accurate `options(...)` (`sbi_ecall` and `write_satp_and_sfence` omit `nomem`).
  2. `4` mandatory `Arch` trait `unsafe fn` stubs (`copy_from_user`, `try_copy_from_user`, `copy_to_user`, `copy_strn_from_user`): fail closed with `Err(KernelError::NotSupported)` and zero pointer dereferences.
  3. `1` `unsafe impl UserCopyable for Riscv64PtraceGPRegs` (`trap.rs:60`): `#[repr(C)]` POD (`pc: u64`, `regs: [u64; 31]`), 256 bytes, zero padding.
- **Finding `M51-01` (Low)**: `crates/kernel/src/arch/riscv64/mmu.rs:34` shifts `pa.value() >> 12` in `build_validated_leaf_pte` without explicitly rejecting non-4 KiB-aligned `pa`. Tighten when `M51.1d` maps real frames.

### 2.2 `PhiLia093#64` (`d3d0aed8`)

- **`PL093RV6` Handoff Validation**: `crates/philia093/src/riscv64.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`) enforces exact length (`64`), magic, schema version, zero reserved bytes, IEEE CRC-32, known flags mask, 8-byte alignment for `dtb_phys`/`acpi_rsdp_phys`, flag-to-pointer consistency, and `mem_map_count <= 64`.
- **Memory-Map Normalization**: Zero-alloc bounded scratch (`64`), checks non-empty, 4 KiB alignment, and `checked_add` overflow before sorting and non-overlap coalescing.
- **Secure Boot & Fail-Closed Arms**: `bls/src/pe.rs` and `eficore/src/uki_url.rs` recognize exact `PE_MACHINE_RISCV64 = 0x5064`. `boot/src/actions/linux_direct.rs` narrows `bzImage` fallback to `x86_64` and bails closed on `riscv64`. `eficore-abi/src/timer.rs` `rdtime()` is a read-only `csrr time` counter read, offset by consolidating two duplicate `unsafe` blocks so `crates/eficore-abi` stays below its CI ratchet.
- **Finding `M51-02` (Low)**: `Riscv64BootHandoff::validate()` (`crates/philia093/src/riscv64.rs:152-170`) does not yet enforce `mem_map_count > 0 => mem_map_phys != 0 && (mem_map_phys & 7) == 0`.

### 2.3 `ElyLD#46` (`65497c19`)

- **`EM_RISCV` Relocation & Relaxation Bounds**: `crates/linker-utils/src/riscv.rs` enforces 2-byte evenness in `JAL`/`CJAL` range checks, fixes arithmetic right shift in `riscv_hi20_signed`, and performs call-distance arithmetic in `i128` without overflow.
- **Fail-Closed `R_RISCV_ALIGN`**: `crates/elyld-elf/src/elf_writer/relocations/apply.rs:62-84` rejects negative `addend`, checks `usize::try_from(addend.saturating_sub(removed_bytes))`, and guards `offset_in_section.checked_add(padding_bytes).filter(|&end| end <= out.len())` before calling `fill_nop_padding`.

### 2.4 `elysian-realm#436` (`1609338d`) and `elysian-realm#438` (`193f91b7`)

- **`elysian-riscv64-model` (`#436`)**: Pure-safe `#![forbid(unsafe_code)]`, zero external deps; `translate_sv_leaf`, `check_pmp_access`, `validate_sret`, and `vsetvl` pass adversarial `W^X`, non-canonical VA, PMP default-deny, reserved `R=0/W=1`, privilege-escalation, and illegal `vtype` probes inside `elysian-m51-audit`.
- **`elysian-simpipe-oracle` (`#438`)**: Subprocess containment enforces `symlink_metadata`, `!is_symlink`, `is_file()`, `canonicalize() == path`, strict allowlisted directory + basename `simpipe`, denied prefixes (`/tmp`, `/var/tmp`, `/dev`, `/proc`, `/sys`, `/etc`, `/boot`, `/rpool`, `/home`, `/var/lib/sbctl`), `/proc/self/mountinfo` longest-prefix `ro` mount verification, `Command::new(bin_canonical)` (no shell), `current_dir("/")`, `env_clear()`, `stdin(null)`, wall-clock timeout with `kill()` + `wait()`, and bounded stdout/stderr reads. `nix/modules/elysian-simpipe-oracle.nix` defaults `enable = false` with zero IFD.
- **Finding `M51-03` (Low)**: `run_external_oracle` (`crates/elysian-simpipe-oracle/src/runner.rs:117-122`) does not assert `wl_meta.file_type().is_file()` on the workload path.

## 3. Automated License & Provenance Audit (`leondavi/simpipe` Isolation)

Automated case-insensitive scan across `.rs`, `.toml`, `.nix`, `.md`, `.lean`, `.sh`, `.py`, and `.ld` files for `leondavi|simpipe|GPL-3|GPL-2|LGPL|AGPL`:

| Repository | Commit | Total Repo Matches | M51-Scope Matches | Copyleft / Derived Code |
| --- | --- | --- | --- | --- |
| `tyler274/Elysia` | `67f9602b` | `5` (non-M51) | `0` | None (`0`) |
| `tyler274/PhiLia093` | `d3d0aed8` | `1` (non-M51) | `0` | None (`0`) |
| `tyler274/ElyLD` | `65497c19` | `2` (non-M51) | `0` | None (`0`) |
| `tyler274/elysian-realm` | `193f91b7` | `246` | `118` | None (`0`; isolation policy comments, docs, and allowlisted binary path strings only) |

All 4 `leondavi|GPL-3|GPL-2|LGPL|AGPL` lines inside `crates/elysian-simpipe-oracle/` are strictly isolation-policy doc comments (`README.md:9`, `src/lib.rs:5`, `src/preset.rs:5`, `src/runner.rs:7`). `elysian-m51-audit::tests::m51_elysian_realm_crates_are_clean_room_with_zero_copyleft_leaks` enforces this invariant automatically in CI with Miri isolation compatibility (`include_str!`).

## 4. Follow-Up Summary

- **`M51-01` (Low)**: Add explicit 4 KiB `pa` alignment check to `build_validated_leaf_pte` when `M51.1d` maps real frames.
- **`M51-02` (Low)**: Enforce `mem_map_count > 0 => mem_map_phys != 0 && (mem_map_phys & 7) == 0` in `Riscv64BootHandoff::validate()`.
- **`M51-03` (Low)**: Assert `wl_meta.file_type().is_file()` in `run_external_oracle()`.
