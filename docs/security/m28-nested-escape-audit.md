# Milestone M28 Nested Sub-Host Escape-Surface Audit (`DAB-1479`, `DAB-1213`)

Independent Purple-Team security model and audit checklist for the
`L0 (Host) -> L1 (Elysian sub-host VM) -> L2 (nested guest)` laboratory.
Implemented in pure-safe `crates/elysian-subhost-audit` (`#![forbid(unsafe_code)]`,
`#![no_std]`) composing directly with `crates/elysian-nested-virt-oracle`.

## Threat Model & Escape Surfaces

| Boundary | Attack Vector | Fail-Closed Control |
| --- | --- | --- |
| VM disk / CoW clones | Path traversal (`..`), NUL/control bytes, symlink escape into `/tmp`, `/etc/nixos`, `/boot`, `/var/lib/sbctl`, `/dev/sdd`, or repo checkouts | `validate_vm_disk_path()` requires canonical `/agents/elysian/vms/` prefix and rejects all dot/empty/control segments and protected prefixes. |
| QMP control socket | World/group-writable Unix socket allowing local privilege escalation or host VM injection | `validate_qmp_socket_path()` requires `/run/elysian-subhost/` prefix and owner-only permissions (`(mode & 0o077) == 0 && (mode & 0o600) == 0o600`). |
| VFIO passthrough | Binding host `rpool`/`agents`/`boot` backing NVMe (`144d:a80a`, `144d:a80c`) or non-isolated IOMMU/ACS groups | `check_vfio_device_policy()` denies host storage IDs and pool backing unconditionally, enforces explicit opt-in, IOMMU group isolation, and ACS. Zero drive serials are stored. |
| `virtio-vsock` bridge | Unauthenticated L1 or L2 caller reaching host `CID 2` or abusing reserved CIDs (`0`, `1`, `u32::MAX`) | `check_vsock_policy()` rejects reserved CIDs and blocks `CID 2` unless both `allow_host_bridge` and `host_mcp_authenticated` hold. |
| Architectural MSRs | Direct guest read/write of `IA32_EFER`, `STAR`/`LSTAR`, `IA32_VMX_BASIC`, `AMD VM_CR`, `VM_HSAVE_PA`, `APIC_BASE`, `PAT`, `MTRR_DEF_TYPE`, `DEBUGCTL` | `check_msr_passthrough()` enforces denylist-first default-deny; denylisted MSRs are rejected even if marked allowlisted. |
| MCP bridge scope | Missing/invalid token, privilege escalation beyond granted bitmask, or L2 invoking host-only ops (`HOST_CTRL`, `VFIO_BIND`, `ZFS_MUTATE`) | `check_mcp_capability_scope()` requires valid token, non-empty strict subset of granted mask, and denies `MCP_HOST_ONLY_MASK` to L2 callers. |
| Virtual TPM2 (`swtpm`) | Cross-VM shared TPM2 state file or missing SHA-256 PCR bank | `check_tpm2_isolation()` requires enabled, dedicated per-VM state with SHA-256 PCRs. |
| Nested MMIO / DMA | `0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF` hot-unplug poison or overlapping L0/L1/L2 DMA ranges | `audit_nested_oracle_boundary()` delegates directly to `elysian_nested_virt_oracle::{negotiate_l2_caps, check_l1_l2_dma_isolation, check_nested_mmio_read_u32, check_nested_mmio_read_u64}`. |
| Audit verdict race | Concurrent `seal_clean()` masking an in-flight security violation | `AtomicAuditLatch` packs `violations`, `TRIPPED`, and `SEALED_CLEAN` in one `u64` word verified under Loom DPOR. |

## Cross-PR Security Review Queue (`80A`-`80F`)

This document is authored independently prior to reviewing companion Wave 80
PRs (`80A` `elysian-subhost-vm.nix` + `elysian-subhost-ctl`, `80B`
`elysian-fault-lab`, `80C` `elysian-subhost-mcp`, `80D`
`elysian-dogfood-harness`, `80F` `elysian-cutover-gate` +
`elysian-vfio-passthrough.nix`). Each PR receives an independent board audit
checking these invariants before merge.

## Honest `DAB-638` Bare-Metal Blocker Burn-Down

No emulated result is claimed as real silicon verification.

| Blocker Class | Disposition | Rationale |
| --- | --- | --- |
| `NestedSvmExit` | `NestedLabReproducible` | Verified via nested KVM/SVM exit interception and MSR intercept tests inside L1/L2. |
| `NvmeBlkdebugChaos` | `NestedLabReproducible` | Reproduced via QMP `blkdebug` fault injection and I/O timeout replay. |
| `PcieSurprisePull` | `NestedLabReproducible` | Reproduced via hot-unplug simulation and all-ones MMIO poison checks. |
| `SwtpmPcrLock` | `NestedLabReproducible` | Reproduced via per-VM `swtpm` SHA-256 PCR sealing and reboot cycles. |
| `MultiFsCrashReplay` | `NestedLabReproducible` | Reproduced via `dm-flakey`/torn-write replay across ZFS, XFS, F2FS, and bcachefs. |
| `QmpFaultInjection` | `NestedLabReproducible` | Reproduced against owner-only UDS QMP sockets in `/run/elysian-subhost/`. |
| `RealZen5PmuIbs` | `BareMetalOnly` | Requires physical AMD Zen 5 silicon PMU/IBS hardware counters. |
| `PhysicalRtx4090BarP2p` | `BareMetalOnly` | Requires physical RTX 4090 BAR layout and GPUDirect P2P DMA timings. |
| `PhysicalUsb3Rtl9210` | `BareMetalOnly` | Requires physical USB3 RTL9210 bridge enumeration and UAS quirks. |
| `PhysicalWifiBtRadio` | `BareMetalOnly` | Requires physical `0e8d:0717` Wi-Fi/BT firmware load and DMA rings. |
| `ColdPowerLossCapacitor` | `BareMetalOnly` | Requires physical power-cut capacitor discharge and NVMe flash retention. |
| `RealDisplayEdidHdr` | `BareMetalOnly` | Requires physical display EDID/HDR/VRR link training. |

## Verification Matrix

- Standalone Verus proof: `formal/verus/nested_escape_invariants.rs` (`fn main() {}`, zero escapes).
- Manifest binding: `formal/proof-manifest.d/m28-5-escape-audit.toml` (`unbound=0`).
- Zero-`kani::assume` CBMC harnesses: `crates/elysian-subhost-audit/src/kani_proofs.rs`.
- Loom DPOR concurrency tests: `crates/elysian-subhost-audit/src/loom_tests.rs`.
- Miri Tree Borrows strict-provenance leak-ON host tests: `crates/elysian-subhost-audit/src/lib.rs`.
