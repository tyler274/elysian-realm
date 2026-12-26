# Chapter 14. Virtualization, Nested VMM & Confidential Computing

> **Status:** `[Shipped]` (`vmm`, `nested-svm`, `vbs`, and L1/L2 containment); bare-metal nested Hyper-V remains `[hardware-blocked: DAB-638]`.

Elysia spans three complementary virtualization models: lightweight
Firecracker microVMs, a Capsicum-sandboxed `bhyve`-heritage userspace VMM
(`elysia-bhyve`), and multi-architecture nested virtualization (`vmm`,
`nested-svm`, `vbs`), all structured around `#![forbid(unsafe_code)]` policy
state machines.

## 14.1. Hypervisor & Nested Virtualization Crates

| Crate | Scope |
| --- | --- |
| `vmm` | Exact AMD APM Vol. 2 `VMCB` layout, `VMEXIT` decoding, 4-level Nested Page Table (`NPT`) containment + `W^X` checks, L0→L1→L2 `Vmcb12`/`Vmcb02` + `ShadowNptTable`, Linux KVM ABI descriptors |
| `nested-svm` | Hardware-independent nested SVM policy over `NestedSvmState`, `NptPerm`, `Vmcb`, and `VmExitReason` |
| `vbs` | Architecture-neutral VBS / VSM (`VTL0` vs. `VTL1`) thin-hypervisor isolation (`AMD SVM NPT`, `Intel EPT`, `ARM64 EL2 Stage-2`) |
| `elysia-bhyve` | One-process-per-VM userspace VMM for `/dev/kvm` that drops global authority via Capsicum before executing guest code |

## 14.2. Dual-VTL Isolation (`vbs`)

The `vbs` crate models Virtualization-Based Security across five focused
submodules:

- **`backend`:** Architecture-neutral `VsmBackend` trait, `VsmArch`, `VtlId`,
  `TrapReason`, and typed `VbsError`.
- **`npt`:** Dual independent `Vtl0Npt` and `Vtl1Npt` maps inside
  `VsmMemoryMap`, guaranteeing that `L0Private` and `Vtl1Private` frames are
  **never mapped into `VTL0`** and enforcing an explicit L0 wipe state
  (`Wiping -> Free`) before frame reclaim.
- **`vmcall`:** Bounded, schema-validated `VMCALL` VTL-switch ABI paired with
  a single-fetch `BounceChannel` outside `VTL1` private pages (immune to
  TOCTOU / double-fetch attacks).
- **`pinned`:** `PinnedRegGuard` locking `CR0.WP`, `CR4.SMEP`, `CR4.SMAP`,
  `CR4.CET`, `EFER.NXE`, `MSR_LSTAR`, and `MSR_CSTAR` against weakening writes.
- **`hvci`:** Pure-safe HVCI/KMCI policy engine modeling NPT `W^X` and AMD
  Zen 5 `GMET` (Guest Mode Execute Trap) semantics.

Disjointness invariants across `VTL0`/`VTL1` frames and `2 MiB` hugepage
split/coalesce operations are proved directly in Verus
{{cite:lattuada2023verus}}.

## 14.3. Multi-Architecture Parity & `elysia-bhyve`

Beyond AMD SVM, Elysia's unified state-machine approach models Intel `VMCS12`,
ARM64 `HCR_EL2.NV2`, and RISC-V `H`-extension transitions alongside bounded
paravirtual guest-host channels.

In userspace, `elysia-bhyve` embodies classic least-privilege VMM design:
setup runs with full privileges to allocate guest memory and devices, then the
process narrows every retained descriptor and enters irreversible Capsicum
capability mode {{cite:watson2010capsicum}} before running a single guest
instruction. A guest that escapes and compromises the VMM gains only the
narrow descriptor rights allowed by `policy`.

Headless nested-SVM and Firecracker/QEMU checks run in virtualized harnesses;
bare-metal Zen 5 SVM/GMET performance and confidential-compute attestation
remain pending physical hardware runs. For host transition safety,
`nix/packages/rpool-dualboot-gate/` (`tyler274/elysian-realm#56`, `DAB-684`,
documented in `docs/runbooks/rpool-dualboot-migration.md`) provides a strictly
read-only (`read_only: true`, `writes_performed: 0`, `nvram_modified: false`)
`rpool` dual-boot readiness gate and Hyper-V/KVM/SVM parity runner. It keeps
NixOS fallback as the primary default boot target (`BootNext` one-shot only)
and requires both a valid Tier D scratch soak certificate and a valid Tier C
`agents` read-only certificate before setting `dualboot_authorized: true`.
