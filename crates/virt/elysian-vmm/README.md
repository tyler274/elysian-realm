# `elysian-vmm`

Pure-safe (`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`) Cloud Hypervisor VMM
backend for the Elysian L1 sub-host VM (`M46.5`, `DAB-1947`).

Composes the shared `M46` virtual device crates with zero C/GPL/LGPL
dependencies:

- `elysian-vmm-nvme`: NVMe 2.0 PCIe controller model with `0xFFFF_FFFF` MMIO
  poison reads and surprise-pull DMA abort.
- `elysian-vmm-faultblk`: deterministic block fault injector (`EIO`, lost
  flush, torn sector, power-cut snapshot rollback) bridged via
  `FaultBlkBackendAdapter`.
- `elysian-vmm-seedfat`: read-only GPT + FAT32 seed disk synthesizer for strict
  `ssh-ed25519`-only `authorized_keys`.
- `elysian-vmm-usernet`: unprivileged userspace NAT and loopback `hostfwd`
  switch (`127.0.0.1:<port> -> 10.0.2.15:22`).
- `devices`: pure-safe host-side `FileBlockDisk` (read/write/flush/discard),
  `PflashStore` (read-only code + writable NVRAM), `SerialConsole` (bounded
  TX/RX rings + append-only log file), `SwtpmChannel` (bounded Unix-socket
  frame transport), `UsernetLoopbackBridge` (non-blocking `127.0.0.1`
  listener), `VhostVsockConfig`, and QEMU-compatible `IsaDebugExit`.

Exposes an authenticated, `0600` Unix-socket control RPC interface supporting
`PING`, `STATUS`, `NVME_POISON`, `NVME_CLEAR_POISON`, `NVME_SURPRISE_PULL`,
`NVME_HOT_UNPLUG`, `FAULT_POWER_CUT`, and `SHUTDOWN`.
