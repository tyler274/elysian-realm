# elynix-compat

Clean-room, zero-dependency, `#![forbid(unsafe_code)]` Rust primitives for the
published Nix wire formats used by ElyNix:

- **Nix-Base32 codec** (`base32`): exact 32-character Nix alphabet
  (`0123456789abcdfghijklmnpqrsvwxyz`, omitting `e`, `o`, `u`, `t`) and
  strict decoding with non-zero trailing bit rejection.
- **Base64 & Hex codecs** (`encoding`): RFC 4648 padded Base64 and lowercase
  hexadecimal helpers used for Ed25519 keys, signatures, and store digests.
- **SHA-256** (`sha256`): pure-Rust FIPS 180-4 streaming SHA-256 hasher.
- **Store paths** (`store_path`): strict `StorePath` parser/validator and
  canonical output hash calculators (`source`, `text`, `fixed`, `fixed:r`,
  `output:<name>`).

## License

Dual-licensed under `MIT OR Apache-2.0`.
