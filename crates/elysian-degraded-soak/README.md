# elysian-degraded-soak

Pure-safe (`#![forbid(unsafe_code)]`), MIT/Apache-2.0 degraded-mode soak engine
composing `elysian-fault-lab` and `elysian-multihop-vfio` across:

- 4-FS crash replay (`elysia-zfs`, `fs-xfs`, `fs-f2fs`, `fs-bcachefs`)
- Surprise PCIe/NVMe hot-unplug and MMIO poison detection
- Multi-hop `L0 -> L1 -> L2` VFIO denylist and nested vIOMMU revocation checks
- Bounded OOM memory-pressure quota enforcement
- NFSv4.2 / RDMA link-flap retry and fail-closed fencing
- Epoch-bounded fault-campaign budgeting and non-regressing baseline ratchets

## Commands

```text
elysian-degraded-soak self-test
elysian-degraded-soak run
elysian-degraded-soak check-baseline <b_pass> <c_pass> <b_bps> <c_bps>
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
