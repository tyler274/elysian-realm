# elysian-sandbox-policy

Pure-safe, `#![no_std]`, `#![forbid(unsafe_code)]` application sandboxing
policy evaluator for Elysian Realm OS covering Flatpak, Snap, AppImage,
Firejail, and Bubblewrap (`bwrap`).

## Overview

`elysian-sandbox-policy` encodes fail-closed invariants so untrusted profiles
cannot acquire host `/` read-write access, `~/.ssh`, `/etc/shadow`,
`/var/lib/sbctl`, or classic unconfined Snap execution without an explicit
caller allowlist.

## Quick Usage

```rust
use elysian_sandbox_policy::{
    Allowlist, FsAccess, SandboxProfile, evaluate_fs_grant, evaluate_profile,
};

let flatpak = SandboxProfile::hardened_flatpak();
assert!(evaluate_profile(&flatpak, &Allowlist::STRICT).is_allow());

let ssh_grant = evaluate_fs_grant("~/.ssh:ro", FsAccess::None, &Allowlist::STRICT);
assert!(!ssh_grant.is_allow());
```

## Safety & Verification

- `#![no_std]`, `#![forbid(unsafe_code)]`, zero runtime dependencies.
- Host unit tests covering hardened defaults, sensitive-path denial, path
  normalization evasion variants, and Flatpak override tokens.
- Miri strict-provenance Tree Borrows clean.
- Zero-`kani::assume` Kani bounded model checking proofs verifying host root RW,
  `~/.ssh`, `/etc/shadow`, and classic Snap denial invariants alongside
  non-vacuous allow witnesses for all hardened defaults.

## Links

- Repository: <https://github.com/tyler274/elysian-realm>
- Book (Chapter 13, Security Architecture): <https://github.com/tyler274/elysian-realm/blob/main/docs/book/src/ch13-security-architecture.md>

## License

MIT.
