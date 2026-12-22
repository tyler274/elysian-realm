# elynix-store

Clean-room Nix store metadata database, ZFS-native copy-on-write (CoW) storage
backend abstraction, multi-user daemon wire protocol codec (`1.35` and `1.37`),
and formally verified cycle-safe mark-and-sweep garbage collector.

## Design

- Zero external runtime dependencies beyond sibling crate `elynix-compat`.
- `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]`.
- `StoreDb`: in-memory ACID valid-path database supporting input- and
  content-addressed entries, reference graphs, derivers, CA realizations,
  snapshot-copy transactions (`begin_tx` / `commit` / `rollback`), and
  SHA-256-authenticated binary snapshot serialization.
- `ZfsStoreBackend`: abstract CoW cloning, snapshot, and deduplication trait
  with a pure in-memory reference model (`MemoryZfsBackend`) requiring no live
  ZFS pools.
- `daemon`: Nix multi-user worker wire codec supporting protocol versions
  `1.35` (`0x0123`) and `1.37` (`0x0125`), `STDERR_NEXT`/`STDERR_LAST`/
  `STDERR_ERROR` framing, and `wopIsValidPath`, `wopQueryPathInfo`,
  `wopAddToStoreNar`, `wopBuildDerivation`, and `wopCollectGarbage`.
- `gc`: iterative, cycle-safe mark-and-sweep garbage collector backed by a
  bounded zero-allocation `GcGraphModel<N>` verified with zero-`kani::assume`
  CBMC proofs ensuring zero live GC roots or reachable paths are ever swept.

## License

Dual-licensed under `MIT OR Apache-2.0`.
