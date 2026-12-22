# elysian-uring74-dmabuf

Pure-safe (`#![forbid(unsafe_code)]`), zero-runtime-dependency,
`#![no_std]`-compatible models for Linux 7.4 `io_uring` data-path extensions:

- **Registered `DMA-BUF` <-> NVMe P2P Zero-Copy** (`src/dmabuf_nvme.rs`):
  scatter-gather alignment, non-overlap, checked 64-bit overflow safety, IOMMU
  aperture containment, and NVMe PRP/SGL transfer-size limits.
- **Synchronous Ring-Close SQE/CQE Cancellation** (`src/ring_close.rs`):
  lock-free `SyncCloseRing` state machine guaranteeing zero new submissions
  after close begins, monotonic drain of in-flight SQEs to zero, and zero
  double-complete/reclaim races (verified under Loom DPOR).
- **`vsock` RX Buffer-Hint Credit Controller** (`src/vsock_hint.rs`):
  bounded credit accounting with checked arithmetic and replenishment floor
  clamping.

## License

Dual-licensed under `MIT OR Apache-2.0`.

## Verification

- Host tests: `cargo +1.100.1 test --target x86_64-unknown-linux-gnu`
- Miri (Tree Borrows, strict provenance, leaks enabled):
  `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --target x86_64-unknown-linux-gnu`
- Loom DPOR:
  `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release --target x86_64-unknown-linux-gnu --lib loom_tests`
- Kani (zero `kani::assume`):
  `RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu cargo kani --solver cadical`
- Verus: `verus/uring74_dmabuf_invariants.rs`
