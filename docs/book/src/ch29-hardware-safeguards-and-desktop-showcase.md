# Chapter 29. Hardware Safeguards and Desktop Showcase

> **Status:** `[Shipped]` (threat-model invariants, oracle checks, and QEMU/KVM showcase harness); bare-metal fault injection remains `[hardware-blocked: DAB-638]`.

This chapter closes the gap between [Chapter 28](ch28-zfs-agent-sandboxes-and-purple-team.md)
(agent sandboxes, purple-team audits, and hardware threat modeling) and
[Chapter 30](ch30-proof-narration-and-ecosystem-matrix.md) (proof narration and
citation tooltips). It consolidates the canonical concepts tracked in
`crates/elysian-book-citations/src/proof_narration.rs`:
`malicious_hw_dma_bounce` and `desktop_showcase_68l`.

## 29.1. Faulty and Malicious Hardware Safeguards (`DAB-1213`)

Every external or peripheral device attached over PCIe, USB, or Thunderbolt, as
well as every firmware table consumed during boot, is treated as potentially
faulty or actively malicious. Under the `malicious_hw_dma_bounce` contract,
five invariants govern hardware-facing boundaries across `Elysia` and
`PhiLia093`:

1. **Bounded MMIO polling and bus-fault rejection:** Register polling loops
   carry explicit iteration limits and fail closed on all-ones sentinel reads
   (`0xFFFF_FFFF` for 32-bit registers and `0xFFFF_FFFF_FFFF_FFFF` for 64-bit
   registers) indicating hot-unplug or bus faults.
2. **Copy-once DMA descriptor validation (`CWE-367`):** Descriptor headers and
   lengths read from device-accessible memory are copied once into private
   kernel storage before bounds checking, preventing rogue-device double-fetch
   TOCTOU mutations between validation and dispatch.
3. **Overflow-free, half-open disjointness checks:** IOMMU aperture mappings,
   PCIe BAR ranges, ECAM windows, ACPI tables, and FDT `mem_rsvmap` entries
   undergo default-deny alignment and non-overlap validation (such as
   `is_region_triple_disjoint` in `PhiLia093#46` and
   `validate_l1_l2_npt_disjoint` in `Elysia#124`).
4. **IRQ storm rate-limiting:** Interrupt handlers enforce bounded per-vector
   rates so a wedged or malicious endpoint cannot starve scheduling or hard
   real-time partitions.
5. **Fail-closed poison-page quarantine:** Machine-check exceptions (MCE) and
   uncorrectable ECC errors isolate affected physical frames permanently rather
   than returning poisoned pages to kernel or userspace allocators.

These invariants rely on `#![forbid(unsafe_code)]` validation crates backed
by Verus {{cite:lattuada2023verus}}, Kani (zero `kani::assume`)
{{cite:kroening2014cbmc}}, Loom DPOR, and Miri strict-provenance Tree Borrows
{{cite:villani2025treeborrows}}.

## 29.2. Purple-Team Hardware Audits (Waves 69-72)

Following the PT-1 through PT-4 sweep summarized in
[Section 28.5](ch28-zfs-agent-sandboxes-and-purple-team.md#285-m21-purple-team-audit-sweep-pt-1-through-pt-4-and-8-vector-audit),
authorized local-sandbox audits extended coverage across device tables,
bootloader handoff spans, linkers, and forge endpoints. Cross-repository
findings and hardening commits are indexed in
[Chapter 31](ch31-formal-telemetry-and-hardening-w68-73.md) and
[Appendix B](appendix-b-verification.md).

Core audit rule: every defect fix is paired with a targeted regression test and
must pass the monotonic safe-code and proof ratchets before merge, keeping
trusted-computing-base growth at zero {{cite:chen2025asterinas}}
{{cite:klein2009sel4}}.

## 29.3. Reproducible Zero-Overlayfs Desktop Showcase (`desktop_showcase_68l`)

The `desktop_showcase_68l` concept tracks reproducible, unmocked QEMU/KVM
boot-to-desktop capture without overlayfs masking or synthetic frame injection
(`DAB-1214`, `DAB-586`). The harness under `scripts/desktop-showcase-video/`
verifies four live scenes:

1. **Boot to desktop:** `PhiLia093` UEFI Secure Boot into OpenZFS, SDDM, and
   KDE Plasma 6 Wayland.
2. **Video playback:** `mpv` over Wayland, OpenGL, and PipeWire.
3. **Music playback:** KDE Elisa audio output verified for non-silent signal
   energy.
4. **Developer loop:** `zed-editor`, Konsole, and offline `cargo test`.

Exact scene timestamps, stream properties, and SHA-256 artifact digests are
recorded in [Section 32.3](ch32-zero-touch-redeploy-and-desktop-showcase.md#323-unmocked-qemukvm-boot-to-desktop-showcase-dab-1214)
and `assets/demos/elysian-desktop-showcase-manifest.json`.

## 29.4. Assurance Status and Open Hardware Gates

| Surface | Status | Reference |
| --- | --- | --- |
| MMIO / DMA bounce validation & disjointness invariants | `[Shipped]` | `DAB-1213`, Ch. 28.6 |
| Unmocked QEMU/KVM desktop showcase manifest & tests | `[Shipped]` | `DAB-1214`, Ch. 32.3 |
| Proof-narration citation & tooltip coverage | `[Shipped]` | `elysian-book-citations`, Ch. 30 |
| Live bare-metal fault injection on Cyrene, ThinkPad P16 Gen 2, Surface Pro 11 | `[hardware-blocked: DAB-638]` | Appendix B.5 |
