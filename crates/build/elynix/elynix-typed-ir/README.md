# elynix-typed-ir

Clean-room, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` typed module
and derivation IR for `elynix` with deterministic, policy-enforced lowering to
`elynix-drv::Derivation` (`DAB-3292`, Milestone M48.1).

## Features

- Typed structures: `TypedModule`, `TypedDrv`, `TargetTriple`, `LicenseTag`,
  `InputRef` (zero-IFD tagging), `PolicyConstraint`, and `LoweringError`.
- Canonical deterministic lowering to `elynix_drv::Derivation` with sorted
  outputs, input derivations, input sources, and environment variables, lossless
  with `elynix_drv::to_aterm` and `parse_drv`.
- Fail-closed policy enforcement: zero-IFD gate, `M28.6` PCI storage denylist
  (`144d:a80a`, `144d:a80c`), strict path confinement (rejecting traversal,
  double slashes, control/DEL bytes, and protected host mounts case-insensitively),
  capability mask checks, optional permissive license enforcement, and 3-color
  DFS DAG cycle detection.
- Lock-free absorbing `AtomicLoweringLatch` verified under Loom DPOR.

## License

Dual-licensed under `MIT OR Apache-2.0`.
