# elysian-systemd-audit

Independent Purple-Team security audit harness, clean-room provenance checker,
and Zen 5 differential benchmark driver for the Milestone M47 pure-Rust
systemd stack (`DAB-2007`, `DAB-1213`).

- `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`
- Dual-licensed under `MIT OR Apache-2.0`
- Zero external runtime or C dependencies; zero copied LGPL-2.1 C `systemd` code
- Covers all 12 crates delivered in `M47.1`-`M47.6`:
  - `elysian-systemd-core`, `elysian-init` (`M47.1`)
  - `elysian-journald`, `elysian-logind`, `elysian-sysdaemons` (`M47.2`)
  - `elysian-udevd`, `elysian-libudev-abi` (`M47.3`)
  - `elysian-systemd-client`, `elysian-libsystemd-abi` (`M47.4`)
  - `elysian-systemd-cli`, `elysian-systemd-nss-pam` (`M47.5`)
  - `elysian-systemd-oracle` (`M47.6`)

## Usage

```sh
cargo test -p elysian-systemd-audit
cargo run --release -p elysian-systemd-audit --example bench_systemd_zen5
```
