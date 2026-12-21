# Governance

`elysian-realm` is maintained as part of the five-repository **Elysian Realm OS
Stack**:

| Repository | Scope |
| --- | --- |
| `tyler274/elysian-realm` | OS stack CLI, LiveUSB/ZFS provisioning, rootless OCI, post-quantum SSH, NixOS modules, oracles, book, papers, and release tooling |
| `tyler274/Elysia` | Multi-architecture Linux-ABI-compatible Rust kernel (`x86_64`, `aarch64`, `riscv64`) |
| `tyler274/PhiLia093` | `no_std` UEFI Secure Boot & Boot-on-ZFS bootloader |
| `tyler274/ElyLD` | Fast Rust ELF linker |
| `tyler274/ElyMalloc` | Hardened `no_std` Rust memory allocator |

## Maintainer Model

- **Project Lead & Code Owner:** Tyler Port (`@tyler274`, see `.github/CODEOWNERS`).
- **Decision Process:** Architectural and breaking-API decisions are discussed
  publicly in GitHub Issues and Pull Requests tracked on
  [Project V2 #1](https://github.com/users/tyler274/projects/1).
- **Merge Requirements:** All default branches are PR-only protected. Changes
  require:
  1. DCO 1.1 sign-off on every non-merge commit (`.github/workflows/dco.yml`).
  2. Passing CI checks (tests, formatting, Clippy, RustDoc, SemVer, naming hygiene).
  3. Honest verification reporting covering any unverified or hardware-blocked
     scope.

## Releases & Supply Chain

- Releases follow [SemVer 2.0.0](https://semver.org/) and are published strictly
  via tagged GitHub Releases using SHA-pinned GitHub Actions and `crates.io`
  OIDC Trusted Publishing.
- Upstream mirror repositories track upstream revisions via automated
  `upstream-sync.yml` workflows.

## Security & Conduct

Security vulnerabilities follow [SECURITY.md](SECURITY.md). Community standards
follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
