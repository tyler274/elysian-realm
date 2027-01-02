# Milestone M58.5 Purple-Team Security Audit: Core Wiring (`vsock`, `Mach-O`, `vGSP`/`vfio-mdev`, `VBS`/`bhyve`)

- **Ticket**: `DAB-3483` / `DAB-1213` (independent separation-of-duties review of Milestone `M58`)
- **Audited Snapshots**:
  - `tyler274/Elysia` `master@af53bdacfb230c2bd83dddfad526739cb22ecff2`
  - `tyler274/elysian-realm` `main@2e71d05723c8760899097ea11350682c4e8c20eb`
- **Verdict**: Zero Critical or High vulnerabilities, zero actual `kani::assume` calls across `100` Kani harnesses, zero `TODO`/`FIXME`/`unimplemented!` markers, and `#![forbid(unsafe_code)]` enforced on all `10/10` library roots. Four Low-severity hygiene/hardening items (`M58-1`..`M58-4`) and live-execution items (`M58-6`) are documented below.

## 1. Audited Crate Inventory

| Repo | Crate / Path | License | `forbid(unsafe_code)` | Actual `unsafe` Sites | `kani::proof` | `kani::assume` | `loom::model` | `TODO`/`FIXME` | Raw `.unwrap(` in `src/` |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `Elysia` | `crates/drivers/virtio-vsock` | `MIT OR Apache-2.0` | Yes (`lib.rs:5`) | `0` | `4` | `0` | `1` | `0` | `12` |
| `Elysia` | `crates/core/macho` | `MIT` | Yes (`lib.rs:9`) | `0` | `19` | `0` | `7` | `0` | `101` |
| `Elysia` | `crates/drivers/vgsp` | `MIT OR Apache-2.0` | Yes | `0` | `5` | `0` | `3` | `0` | `10` |
| `Elysia` | `crates/drivers/vfio-mdev` | `MIT OR Apache-2.0` | Yes (`lib.rs:9`) | `0` | `5` | `0` | `2` | `0` | `5` |
| `Elysia` | `crates/virt/vbs` | `MIT` | Yes | `0` | `46` | `0` | `2` | `0` | `348` |
| `Elysia` | `crates/virt/elysia-bhyve` | `MIT` | Yes (`lib.rs:13`) | `14` (`main.rs` only) | `2` | `0` | `0` | `0` | `11` |
| `elysian-realm` | `crates/compat/elysian-bt-macho` | `MIT OR Apache-2.0` | Yes | `0` | `7` | `0` | `2` | `0` | `17` |
| `elysian-realm` | `crates/virt/elysian-vgsp-ctl` | `MIT OR Apache-2.0` | Yes | `0` | `4` | `0` | `2` | `0` | `15` |
| `elysian-realm` | `crates/virt/elysian-vgsp-audit` | `MIT OR Apache-2.0` | Yes | `0` | `3` | `0` | `2` | `0` | `4` |
| `elysian-realm` | `crates/virt/elysian-multihop-vfio` | `MIT OR Apache-2.0` | Yes | `0` | `5` | `0` | `2` | `0` | `26` |
| **Total** | **10 crates + kernel `vsock.rs`** | Permissive | **10/10 libs** | **`14` (`main.rs`)** | **`100`** | **`0`** | **`23`** | **`0`** | Note: includes inline tests |

Additional kernel wiring audited:
- `Elysia/crates/kernel/src/drivers/virtio/vsock.rs` (`54` lines): calls `virtio_vsock::validate_guest_cid(raw_cid)` at line `34`; `0` `unsafe`, `0` `TODO`/`FIXME`, `0` `.unwrap(`.
- `Elysia/crates/kernel/src/net/vsock.rs` (`281` lines): uses RAII `WaitTokenGuard` (`:44-62`) inside `wait_vsock` (`:64-65`) for `accept` (`:158`), `recv` (`:172`), and connect/poll (`:258`); `0` `unsafe`, `0` `TODO`/`FIXME`, `0` `.unwrap(`.

Note on scan accuracy: `crates/core/macho` matched `\bunsafe\b` twice only in doc comments (`chained_fixups.rs:5`, `lib.rs:6`). All `kani::assume` regex matches across the 10 crates were doc-comment statements declaring zero `kani::assume` usage. Raw `.unwrap(` counts include inline `#[cfg(test)]` and proof modules inside `src/`.

## 2. Findings Matrix

| ID | Severity | Location | Finding | Recommended Remediation |
| --- | --- | --- | --- | --- |
| `M58-1` | Low | `Elysia/crates/virt/elysia-bhyve/src/main.rs:146-245` | On early error returns after `libc::open("/dev/kvm")` (`:148`), `KVM_CREATE_VM` (`:159`), `libc::mmap` (`:167`, `:206`), or `KVM_CREATE_VCPU` (`:203`), raw fds and mappings are not closed/unmapped via RAII drop guards. Benign in this one-shot sandbox binary (exits on error), but leaks resources if refactored into a long-lived runner. | Wrap `kvm`, `vm`, `vcpu` in small RAII `OwnedFd` and `ram`/`run` in `Mmap` guards if reused across multiple VMs. |
| `M58-2` | Low | `Elysia/crates/virt/elysia-bhyve/src/main.rs:160-163,300-310` | `KVM_GET_VCPU_MMAP_SIZE` return value is cast `as usize` after `check(...)` ensures non-negative; `validate_io_data_offset` delegates bounds checks to `validate_io_exit` before `vm.run.add(offset)` (`:305`). | Prefer `usize::try_from` for explicit checked conversion when touching `setup()`. |
| `M58-3` | Low | `Elysia/crates/{core/macho,virt/vbs,virt/elysia-bhyve}/Cargo.toml` | Declare `license = "MIT"`, whereas the other seven M58 crates declare `license = "MIT OR Apache-2.0"`. Both are permissive and clean-room. | Optionally align to `MIT OR Apache-2.0` if uniform dual-licensing is required across all M58 crates. |
| `M58-4` | Low | `Elysia/crates/virt/vbs/src/` (`348`), `Elysia/crates/core/macho/src/` (`101`), `elysian-realm/crates/virt/elysian-multihop-vfio/src/` (`26`) | Raw `src/` `.unwrap(` counts are high (largely concentrated in inline unit tests / proof modules). | Audit non-test library paths periodically so untrusted guest/binary inputs always return `Result` instead of panicking. |
| `M58-5` | Info | `Elysia/crates/virt/elysia-bhyve/src/main.rs:102-370` | All `14` `unsafe` blocks are isolated to the standalone `elysia-bhyve` binary (`Cargo.toml` declares `libc = "0.2"`), each documented with `// SAFETY:`, and exercise `/dev/kvm`, `mmap`, `ioctl`, Capsicum `prctl`, volatile `kvm_run` accesses, and negative escape self-tests (`Probe::OpenHostFile`, `OpenCwdRelative`, `OpenKvm`, `InetSocket`, `UnixSocket`, `LookupBeneathVcpu`, `SetVcpuRegs`, `ReadStdout`, `KillInit`, `Exec`). | Pass; add a `loom` concurrency test if multi-vCPU shared state is added to `elysia-bhyve`. |
| `M58-6` | Info | Live L1/L2 hardware & guest matrix | End-to-end live `virtio-vsock` streaming, `Mach-O` guest execution, multi-tenant `vGSP`/`vfio-mdev` GPU isolation, and `VBS`/`bhyve` nested-VM escape testing on hardware are not executed in this offline audit. | Track under `#4318` benchmark spec (`docs/benchmarks/m58-core-wiring-benchmarks.md`) and hardware gates (`DAB-638`). |

## 3. Verified Security Defenses

- **`virtio-vsock`**: Pure-safe `#![forbid(unsafe_code)]` header codec (`VSOCK_HDR_LEN = 44`), bounded payload cap (`MAX_VSOCK_PKT_BYTES = 65_536`), split-ring size validation (`[2, 32_768]`), kernel `validate_guest_cid`, and RAII `WaitTokenGuard` preventing leaked waiter registrations on task cancellation.
- **`Mach-O`**: Pure-safe parsing in both `Elysia/crates/core/macho` (`19` Kani proofs, `7` Loom tests) and `elysian-realm/crates/compat/elysian-bt-macho` (`7` Kani proofs, `2` Loom tests) with zero actual `unsafe` code.
- **`vGSP` / `vfio-mdev`**: Pure-safe kernel cores (`vgsp`, `vfio-mdev`) paired with control/audit/multi-hop crates (`elysian-vgsp-ctl`, `elysian-vgsp-audit`, `elysian-multihop-vfio`), all `#![forbid(unsafe_code)]` with `0` `kani::assume`. See `docs/book/src/ch54-clean-room-rust-vgsp-gpu-sharing.md` for M40 VRAM scrub-before-reuse and FLR-before-rebind details.
- **`VBS` / `bhyve`**: `crates/virt/vbs` enforces `#![forbid(unsafe_code)]` with `46` zero-`kani::assume` proofs; `elysia-bhyve` library root enforces `#![forbid(unsafe_code)]` while confining `/dev/kvm` + Capsicum sandbox syscalls to `src/main.rs`.
