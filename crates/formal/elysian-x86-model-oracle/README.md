# elysian-x86-model-oracle

Clean-room (`MIT OR Apache-2.0`), `#![forbid(unsafe_code)]`, zero-external-dependency
oracle modeling the `x86-model` MMIO/PAT/DMA extension and Elysia kernel boot/SVM
invariants (`M50.3`, `DAB-3415`).

## Modules

- `runner`: Mode 2 `x86-run` invocation and configuration validator with bounded step,
  memory, timeout, vCPU, and argument limits plus separator-bounded `--box` path
  confinement that rejects traversal, prefix spoofing, control/DEL bytes, and
  sensitive host roots (`/boot`, `/dev`, `/etc`, `/proc`, `/sys`, `/rpool`,
  `/var/lib/sbctl`).
- `memory_bus`: IA32_PAT MSR decoder, MTRR+PAT effective memory-type combination matrix
  (`UC`, `WC`, `WT`, `WP`, `WB`, `UC-`), PCIe BAR / MMIO region alignment and overlap
  validation, unconditional `M28.6` PCI denylist (`144d:a80a`, `144d:a80c`), and DMA
  bus-transaction state machine with IOMMU domain enforcement.
- `svm_paging`: AMD SVM VMCB entry consistency checks, nested-paging (`NPT`) exit
  classification and transition validation, and CR3 paging-switch invariants (alignment,
  PCID bounds, canonical VA width, and strict W^X).
- `latch`: Single-word lock-free absorbing `AtomicX86OracleLatch` verified under Loom.

## Scope & Current Status

Mode 1 deterministic modeling and formal proofs run offline without invoking `x86-run`.
Live `x86-run` execution against Elysia kernel images is explicitly gated behind opt-in
and recorded as pending in `tests/x86-model-elysia-baseline.json`.
