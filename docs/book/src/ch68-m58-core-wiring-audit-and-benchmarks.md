# Chapter 68. M58 Core-Wiring Purple-Team Audit & Live Benchmark Spec (`M58.5`)

Milestone `M58.5` (`DAB-3483`) delivers an independent separation-of-duties
Purple-Team audit (`DAB-1213`) across the ten core-wiring crates spanning
`tyler274/Elysia` (`master@af53bdac`) and `tyler274/elysian-realm`
(`main@2e71d057`), alongside the `#4318` live L1/L2 benchmark specification.

## 68.1 Scope & Coverage

| Domain | `Elysia` Crates / Files | `elysian-realm` Crates |
| --- | --- | --- |
| `vsock` | `crates/drivers/virtio-vsock`, `crates/kernel/src/drivers/virtio/vsock.rs`, `crates/kernel/src/net/vsock.rs` | (userland bridge via kernel AF_VSOCK) |
| `Mach-O` | `crates/core/macho` | `crates/compat/elysian-bt-macho` |
| `vGSP` / `vfio-mdev` | `crates/drivers/vgsp`, `crates/drivers/vfio-mdev` | `crates/virt/elysian-vgsp-ctl`, `crates/virt/elysian-vgsp-audit`, `crates/virt/elysian-multihop-vfio` |
| `VBS` / `bhyve` | `crates/virt/vbs`, `crates/virt/elysia-bhyve` | (orchestrated by L1/L2 VM tooling) |

## 68.2 Audit Highlights

Full per-crate metrics and line-cited findings are recorded in
`docs/security/m58-core-wiring-purple-team-audit.md`:

- **Zero Critical/High findings**, zero `TODO`/`FIXME`/`unimplemented!` markers,
  and **zero actual `kani::assume` calls** across `100` Kani proofs and `23`
  Loom tests.
- **`10/10` library roots** enforce `#![forbid(unsafe_code)]`; all `14`
  `unsafe` blocks in the M58 surface live solely in
  `Elysia/crates/virt/elysia-bhyve/src/main.rs` with `// SAFETY:` comments.
- **Four Low-severity hygiene items**:
  - `M58-1`: wrap raw `/dev/kvm`, VM, vCPU fds and `mmap` pointers in RAII
    guards inside `elysia-bhyve/src/main.rs:146-245` if reused long-term.
  - `M58-2`: prefer `usize::try_from` on `KVM_GET_VCPU_MMAP_SIZE`
    (`main.rs:160-163`).
  - `M58-3`: align `license = "MIT"` crates (`macho`, `vbs`, `elysia-bhyve`)
    to `MIT OR Apache-2.0` if uniform dual-licensing is required.
  - `M58-4`: keep non-test `.unwrap(` usage out of untrusted parsing paths
    (`vbs`, `macho`, `elysian-multihop-vfio`).

## 68.3 Live L1/L2 Benchmark Specification (`#4318`)

No fabricated live numbers are recorded in this chapter. All live L1/L2
`virtio-vsock`, `Mach-O`, `vGSP`/`vfio-mdev`, and `VBS`/`elysia-bhyve`
throughput, latency, and peak-memory measurements are specified as
`PendingLive` in `docs/benchmarks/m58-core-wiring-benchmarks.md`, cross-linked
to the existing M40 Zen 5 unit-benchmark report (`m40-vgsp-gpu-sharing.md`) and
Chapter 54 (`ch54-clean-room-rust-vgsp-gpu-sharing.md`).

## 68.4 Cross-References

- Security audit: `docs/security/m58-core-wiring-purple-team-audit.md`
- Benchmark specification: `docs/benchmarks/m58-core-wiring-benchmarks.md`
- Prior M40 vGSP chapter: [Chapter 54](ch54-clean-room-rust-vgsp-gpu-sharing.md)
- Prior M46 VMM parity chapter: [Chapter 56](ch56-pure-rust-vmm-parity-and-audit.md)
- Prior M55.3 systemd audit chapter: [Chapter 65](ch65-systemd-purple-team-and-ram-gates.md)
