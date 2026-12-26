# M23 Hot-Swap Chaos and Rust `uutils` Security Audit (`DAB-1430`)

Independent Purple-Team security audit baseline for Wave 83 (`M23.3`,
`DAB-1213`) covering dynamic CPU hot-plug, PCIe/NVMe/USB4/CXL hot-unplug,
IOMMU/IOTLB revocation ordering, FPGA partial reconfiguration boundaries, and
tiered Rust `uutils` coreutils replacement.

## Threat Model and Chaos Matrix

| Scenario | Threat / Failure Mode | Mandatory Invariant | Automated Gate |
| --- | --- | --- | --- |
| Surprise-pull mid-DMA | Use-after-free / silent DMA corruption if buffer recycled before device stops | Reuse forbidden while `dma_inflight == true`, or when `!device_present` and either `!iommu_unmapped` or `!iotlb_flushed` | `audit_dma_reuse_gate`, `AtomicHotswapLatch`, Verus, Kani, Loom |
| MMIO poison (`0xFFFF_FFFF` / 64-bit) | Driver trusts all-ones BAR read as valid length, offset, or IRQ status | Immediate poison detection via `elysian-fault-lab::evaluate_mmio_fault_injection`; absorbing `LATCH_POISONED` blocks new DMA | `audit_mmio_poison_u32`, `audit_mmio_poison_u64`, `AtomicHotswapLatch`, Verus, Kani, Loom |
| IRQ storm during hot-remove | Stack/queue exhaustion or livelock under continuous spurious interrupts | Any window rate above `MAX_HOTPLUG_IRQ_STORM_RATE` (`10_000`) requires `irq_masked == true` | `audit_irq_storm`, Verus, Kani |
| CPU offline mid-IPI / RCU | System hang, lost IPI ack, or RCU use-after-free during AP teardown | Last online CPU (`online_cpus <= 1`) protected; offline blocked while `ipi_pending`, `rcu_gp_active`, or `!rq_drained` | `audit_cpu_offline_gate`, Verus, Kani |
| Hard power-cut replay | Lost committed checkpoint or fabricated sequence replay | `checkpoint_seq <= replayed_seq <= seq_id` delegated to `elysian-fault-lab::validate_power_cut_replay` | `run_hotswap_chaos_audit` |

## Rust `uutils` and `fallbackToGnu` Security Invariants (`83H` Review Criteria)

1. **No `stdenv` override**: replacing GNU coreutils must be scoped to
   `lib.hiPrio pkgs.uutils-coreutils-noprefix` inside explicit opt-in modes
   (`path-override`, `elysian-services`, `strict-l1-vm`).
2. **Nix-store-only `fallbackToGnu`**: fallback targets must live strictly
   under `/nix/store/`, reject symlinks (TOCTOU redirection), disallow `.`/`..`
   traversal, `//`, trailing `/`, and control bytes, and fail closed when
   disabled (`audit_uutils_fallback_path`).
3. **`PATH` hijack prevention**: reject empty, relative, traversal-containing,
   and world-writable temporary directories (`/tmp`, `/var/tmp`, `/dev/shm`) in
   privileged runner and service `PATH` entries (`audit_path_env_entry`).
4. **Symlink/TOCTOU parity**: differential GNU vs `uutils` tests must verify
   exact exit codes, stdout/stderr, symlink handling, and non-UTF-8 paths.

## Honest Verification Scope

- All invariants above are verified offline in pure-safe Rust (`#![forbid(unsafe_code)]`),
  Verus (`formal/verus/w83c_hotswap_chaos_audit.rs`), Kani (`0` `kani::assume`),
  Loom DPOR, and Miri Tree Borrows strict-provenance leak-ON.
- Physical PCIe surprise-removal, Thunderbolt/USB4 tunnel teardown, CXL
  hot-swap, and Ultra96-V2 (`ZU3EG`) CSU/PCAP silicon execution remain
  `[hardware-blocked]` pending physical hardware benches.
