# elynix-drv

Clean-room, `#![forbid(unsafe_code)]` parser, canonical serializer, and DAG
validator for Nix ATerm derivation (`.drv`) files.

Features:

- Exact `Derive([outputs], [inputDrvs], [inputSrcs], platform, builder, [args], [env])`
  parsing and lossless roundtrip serialization.
- Strict string escape handling (`\\`, `\"`, `\n`, `\r`, `\t`).
- Fixed-output derivation (`is_fixed_output`) and `__structuredAttrs` detection.
- Derivation DAG validator rejecting cycles, missing inputs, and unsorted keys.

## License

Dual-licensed under `MIT OR Apache-2.0`.
