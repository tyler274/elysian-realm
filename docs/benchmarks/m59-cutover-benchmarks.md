# Milestone M59.4 Live Cutover Benchmark Specification (`#4318`)

- **Ticket**: `DAB-3478` (`M59.4`, aligned with `#4318` benchmark methodology)
- **Audit companion**: [m59-cutover-purple-team-audit.md](../security/m59-cutover-purple-team-audit.md)
- **Status**: **Specification only (`PendingLive`).** Zero live cutover measurements are recorded here; every unmeasured live metric is explicitly tagged `PendingLive` so no numbers are fabricated before L1/L2 capture.

## 1. Measurement Methodology (`#4318`)

When executed inside the target environment, every benchmark pair must record:

- Host/guest kernel SHA, CPU model, governor, RAM size, storage backend, and exact CLI invocation.
- Paired A/B sampling (`>= 31` rounds for microbenchmarks, `>= 5` cold boots for VM cutover runs) with `p50`, `p95`, and `p99` latencies, peak RSS (`VmHWM`), and allocation counts where applicable.
- Honest provenance tag on every row: `MeasuredHost`, `MeasuredL1`, `MeasuredL2`, `ModeledBudget`, or `PendingLive`.
- Physical audio/GPU/hardware captures remain tagged `[hardware-blocked: DAB-638]` until measured directly on target silicon.

## 2. Hypervisor Cutover Matrix (`qemu` vs `elysian-vmm`)

| Metric | Baseline (`qemu`) | Candidate (`elysian-vmm`) | Target Gate | Status |
| --- | --- | --- | --- | --- |
| Cold boot to guest serial ready (`ms`) | Unmeasured | Unmeasured | `<=` baseline | `PendingLive` |
| Host VMM peak RSS `VmHWM` (`MiB`) | Unmeasured | Unmeasured | `<=` baseline (ex-guest RAM) | `PendingLive` |
| Authenticated RPC `PING` / `STATUS` RTT (`us`, p50/p95/p99) | Unmeasured (QMP) | Unmeasured (Unix RPC) | `< 1,000 us` p99 | `PendingLive` |
| `NVME_POISON` -> `0xFFFF_FFFF` read latency (`us`) | Unmeasured | Unmeasured | Deterministic single-step | `PendingLive` |
| `NVME_SURPRISE_PULL` zero post-detach DMA writes | Unmeasured | Unmeasured | `0` post-detach writes | `PendingLive` |
| Graceful `SHUTDOWN` + `flush_devices()` duration (`ms`) | Unmeasured | Unmeasured | `< 5,000 ms` p99 | `PendingLive` |

## 3. PipeWire Drop-In Audio & Video Matrix

| Metric | Baseline (stock PipeWire) | Candidate (`elysian-pipewire-daemon`) | Target Gate | Status |
| --- | --- | --- | --- | --- |
| Quantum callback wakeup jitter at `48 kHz / 64 frames` (`us`, p99) | Unmeasured | Unmeasured | `< 150 us` p99 | `PendingLive` |
| Control frame round-trip (`protocol-native`, 16 B hdr + 256 B body, `us`) | Unmeasured | Unmeasured | `< 500 us` p99 | `PendingLive` |
| Daemon peak RSS with `32` connected clients (`MiB`) | Unmeasured | Unmeasured | `< 64 MiB` | `PendingLive` |
| Xrun count across `60 s` sustained load (`32` and `64` frame quantums) | Unmeasured | Unmeasured | `0` xruns | `PendingLive` |
| DMA-BUF `4K BGRA8888` descriptor validation + negotiation latency (`us`) | Unmeasured | Unmeasured | `< 50 us` p99 | `PendingLive` |
| Physical Focusrite Scarlett 4i4 Gen 4 / ALC408x RT audio latency (`ms`) | Unmeasured | Unmeasured | `[hardware-blocked: DAB-638]` | `PendingLive` |

## 4. NixOS Cutover & World-Rebuild Matrix

| Metric | Baseline | Candidate | Target Gate | Status |
| --- | --- | --- | --- | --- |
| `nixos-rebuild switch` activation time (PipeWire + Subhost VM units, `s`) | Unmeasured | Unmeasured | No regression / zero failed units | `PendingLive` |
| `elysian-subhost-vm` restart latency with `swtpm` + `virtiofsd` (`ms`) | Unmeasured | Unmeasured | Zero socket-race failures | `PendingLive` |
| `world-rebuild.nix` (`cachedPackages = []`) closure purity audit | Unmeasured | Unmeasured | `0` forbidden cached core packages | `PendingLive` |
| Post-cutover clean boot to `multi-user.target` (`s`) | Unmeasured | Unmeasured | `0` failed systemd units | `PendingLive` |

## 5. Blocking Pre-Conditions Before Live Capture

1. Resolve High findings `M59-PW-1`, `M59-PW-2`, and `M59-PW-3` before enabling `elysian-pipewire-daemon` on multi-user systems.
2. Resolve `M59-VMM-1` (forwarding device flags, socket-wait `ExecStartPre`, and opt-in fault budget) before switching `services.elysianSubhostVm.backend` from `"qemu"` to `"elysian-vmm"`.
3. Resolve `M59-PW-4`, `M59-PW-5`, and `M59-PW-6` before accepting untrusted local client DMA-BUF descriptors or C-ABI string inputs.
