# elynix-rs-dsl

Clean-room, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` typed Rust
derivation DSL targeting `elynix-typed-ir` and `elynix-drv` (`DAB-3293`,
Milestone M48.2).

## Features

- **Stable default core**: `Drv<A, O, L, I>` builder using zero-cost marker
  types for target architecture (`X86_64`, `Aarch64`), OS (`Linux`, `Elysia`),
  license (`Mit`, `Apache2`, `MitOrApache2`, `Bsd2`, `Bsd3`, `Isc`,
  `Restricted`), and IFD typestate (`ZeroIfd`, `HasIfd`).
- **Typestate zero-IFD gate**: `lower_zero_ifd()` is implemented only for
  `Drv<A, O, L, ZeroIfd>`, making IFD-tainted derivations un-lowerable in
  zero-IFD mode at compile time (verified by a `compile_fail` doctest).
- **Compile-time PCI and storage denylist**: `pci_device::<VENDOR, DEVICE>()`
  rejects `144d:a80a` and `144d:a80c` at compile time via `const` assertions;
  `is_storage_path_allowed` rejects bare `"/"`, traversal, double slashes,
  control/DEL bytes, and protected host mounts (`boot`, `dev`, `etc`, `proc`,
  `sys`, `rpool`, `/var/lib/sbctl`) case-insensitively.
- **Argument bound**: caps `args.len()` at `MAX_DRV_ARGS = 128`.
- **Optional `nightly-dsl` feature**: showcases `adt_const_params` and
  `const_trait_impl` (RFC 3762 `const impl` syntax, verified on `rustc 1.102.0-nightly`).
- **Example**: `cargo run --manifest-path crates/elynix/Cargo.toml -p elynix-rs-dsl --example basic_elysia_drv`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
