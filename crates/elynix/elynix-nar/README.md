# elynix-nar

Clean-room, `#![forbid(unsafe_code)]` streaming encoder, strict decoder, and
SHA-256 hasher for the canonical Nix Archive (`nix-archive-1`) format.

Guarantees enforced on both encode and decode:

- Exact 8-byte little-endian length framing with zero-padding verification.
- Strict bytewise lexicographical ordering and uniqueness of directory entries.
- Rejection of path traversal (`.`, `..`, `/`, NUL, empty names).
- Checked length arithmetic with configurable node, entry, and depth bounds.
- Rejection of trailing bytes after the root node.

## License

Dual-licensed under `MIT OR Apache-2.0`.
