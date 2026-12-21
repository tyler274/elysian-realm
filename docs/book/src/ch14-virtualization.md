# Chapter 14. Virtualization, Nested VMM & Confidential Computing

Elysia supports lightweight Firecracker microVMs, full `bhyve`-heritage
guests, and multi-architecture nested virtualization under strict TCB
discipline.

## Architecture

- **AMD SVM / GMET & Intel VMX:** Hardware-assisted page tables split and
  coalesce `2 MiB` hugepages with execute-trap enforcement and strict
  `VTL0`/`VTL1` frame disjointness proved in Verus {{cite:lattuada2023verus}}.
- **Multi-Arch Parity:** Unified state machines model Intel `VMCS12`,
  ARM64 `HCR_EL2.NV2`, and RISC-V `H`-extension transitions alongside
  bounded paravirtual guest-host channels.
