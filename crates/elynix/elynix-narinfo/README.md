# elynix-narinfo

Clean-room, zero-external-dependency, `#![forbid(unsafe_code)]` parser,
fingerprint canonicalizer, and RFC 8032 Ed25519 signature verifier for Nix
`.narinfo` binary cache metadata.

Includes:

- Pure-Rust **SHA-512** (`sha512`) and **Ed25519** (`ed25519`) verifier with
  canonical scalar (`S < L`) and canonical field-element (`y < p`) checks.
- Strict `.narinfo` parser (`StorePath`, `URL`, `Compression`, `FileHash`,
  `FileSize`, `NarHash`, `NarSize`, `References`, `Deriver`, `Sig`, `CA`).
- Canonical fingerprint generator
  `1;<StorePath>;<NarHash>;<NarSize>;<comma-joined full reference paths>`.
- Fail-closed `verify_signature` rejecting empty trust sets, missing or
  unknown keys, invalid Base64, non-canonical signatures, and tampered fields.

## License

Dual-licensed under `MIT OR Apache-2.0`.
