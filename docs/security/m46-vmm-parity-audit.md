# M46 Pure-Rust VMM Parity & Security Audit (`DAB-1948`)

Independent 4-point security and parity audit covering the `M46` virtual
machine stack (`elysian-vmm-faultblk`, `elysian-vmm-seedfat`,
`elysian-vmm-usernet`, `elysian-vmm-nvme`, `elysian-fc-ext`, `elysian-vmm`, and
`elysian-vmm-parity`).

## Audit Scope and Evidence

- All `M46` crates are clean-room `MIT OR Apache-2.0` with
  `#![forbid(unsafe_code)]` across library, binary, and integration-test targets,
  and zero external runtime or C dependencies.
- Formal verification binds model invariants through `formal/proof-manifest.d/`
  with `unbound=0` across Verus, Lean 4 (Core-only axioms), Loom DPOR,
  assume-free Kani (`--solver cadical`), and Miri (Tree Borrows,
  strict-provenance, leak-ON).

## 4-Point Audit Matrix

| ID | Domain | Status | Evidence & Notes |
| --- | --- | --- | --- |
| `M46-A1` | Storage denylist, RPC socket confinement, and loopback `hostfwd` | `PASS` | `144d:a80a` and `144d:a80c` denied case-insensitively; `/run/elysian-subhost/` and `/agents/elysian/vms/` socket prefixes enforced; `0600` socket with `(mode & 0o007) == 0` parent; `O_NOFOLLOW | O_NONBLOCK` + post-open `(dev, ino)` verification on token and seed files; `SHUTDOWN` exits cleanly after detach while preserving absorbing `VmmPhase::Detached`. |
| `M46-A2` | GPU capset allowlist, overflow checks, and xHCI DMA bounds | `PASS` | `GfxCapset::UnsafeHostRaw` (`99`) unconditionally denied; `MAX_GFX_RESOURCES = 128`, `MAX_GFX_RESOURCE_BYTES = 256 MiB`, checked 2D multiplication; xHCI enforces `MAX_XHCI_SLOTS = 32`, `MAX_TRB_RING_LEN = 256` cycle-bit wrap, `dma_range_valid` overflow rejection, and `0xFFFF_FFFF` poison reads after detach. |
| `M46-A3` | SMM `pflash` write gating and absorbing lock-down latch | `PASS` | `FlashLockMode::SmmOnly` rejects non-SMM writes; `read_only` rejects all writes; `lock_down()` transitions irreversibly to `LockedDown` denying even SMM writes; `AtomicVmmParityState` packs disjoint bits with monotonic saturating epoch. |
| `M46-A4` | Live KVM vCPU ioctl boot, real GPU passthrough, and host USB silicon | `DEFERRED_HARDWARE` | Requires a live KVM vCPU loop and physical bare-metal silicon testbed (not exercised inside host-only CI or pure-safe device models). |

## CLI Reproduction

```sh
cargo run --release -p elysian-vmm-parity -- --audit
```

Recorded output on `AMD Ryzen 9 9950X3D 16-Core Processor`:

```text
[PASS] M46-A1 Storage denylist, RPC socket confinement, and loopback hostfwd (144d:a80a/144d:a80c denied; /run/elysian-subhost/ enforced)
[PASS] M46-A2 GPU capset allowlist, overflow checks, and xHCI DMA bounds (UnsafeHostRaw denied; checked_mul and checked_add reject wraps)
[PASS] M46-A3 SMM pflash write gating and absorbing lock-down latch (Non-SMM writes and post-lockdown SMM writes fail closed)
[DEFERRED_HARDWARE] M46-A4 Live KVM vCPU ioctl boot, real GPU passthrough, and host USB silicon (Requires live KVM loop and target bare-metal silicon testbed)
```
