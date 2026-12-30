# elysian-zed-fpga

Clean-room `MIT OR Apache-2.0`, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`
extension manifest, sandbox capability validator, Tree-sitter grammar specs,
and zero-config project discovery crate for Elysian FPGA Studio in Zed
(`DAB-1448`, `[M27.4]`).

## Capabilities

- **Sandboxed extension manifest (`extension`)**: Fail-closed capability
  allowlist permitting only `ReadProjectFiles`, `SpawnDeclaredLsp`,
  `RegisterGrammars`, and `RenderViewport`. Ambient secrets, unrestricted host
  filesystem access, and arbitrary shell execution are rejected unconditionally.
- **Grammar registry (`grammars`)**: Language specifications and safe extension
  detection for `SV-2023`, `Verilog-2005`, `VHDL-2019`, `SDC`, `XDC`, and
  `FASM`.
- **Zero-config discovery (`discovery`)**: Bounded parser and relative-path
  validator for `elysian-fpga.toml`, FuseSoC (`.core`), Edalize (`.eda.yml`),
  and `.f` filelists, rejecting traversal (`..`), absolute paths, control bytes,
  and shell metacharacters.
- **Monotonic lifecycle latch (`latch`)**: Single-word `AtomicExtensionLatch`
  with absorbing `Revoked` and `Failed` states.

## Status

Live WASM host packaging into a running Zed binary is honestly marked
`env_blocked` pending a Zed extension runtime host session.

## License

Dual-licensed under `MIT OR Apache-2.0`.
