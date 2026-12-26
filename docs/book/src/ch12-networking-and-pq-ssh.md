# Chapter 12. Networking, Netfilter, WireGuard & PQ SSH

> **Status:** `[Shipped]` (netfilter, WireGuard, PQ SSH, and NIC models); physical `rtl8126`/Wi-Fi hardware checks remain `[hardware-blocked: DAB-638]`.

Elysia treats encrypted, authenticated transport and stateful packet filtering
as core `#![forbid(unsafe_code)]` subsystems rather than brittle post-hoc
wrappers. Packet parsers, connection trackers, firewall evaluators, tunnel
handshakes, and post-quantum SSH negotiation all execute outside `unsafe` and
are validated differentially against real Linux networking interfaces.

## 12.1. Stateful Firewall (`net-fw`)

The zero-dependency, allocation-free `net-fw` crate implements an
`nftables`-compatible packet-filtering core:

- **`packet`:** Malformed-safe IPv4/IPv6 + TCP/UDP/ICMP(v6) parsing, CIDR
  matching, and RFC 1071 checksum helpers.
- **`conntrack`:** Quota-bounded 5-tuple connection tracking (TCP/UDP/ICMP state
  machines, per-source and SYN-flood quotas, unassured-entry eviction).
- **`rules`:** Table, chain, rule, and set evaluation across all five hooks
  (`prerouting`, `input`, `forward`, `output`, `postrouting`) with `accept`,
  `drop`, `reject`, `jump`, `goto`, `return`, and `continue` verdicts, bounded
  depth/step limits, and Cyrene per-interface presets.
- **`nat` & `rpfilter`:** SNAT, DNAT, and masquerading with in-place checksum
  rewrites alongside `strict`/`loose`/`disabled` reverse-path filtering.
- **`netlink`:** Bounds-checked `NFNL_SUBSYS_NFTABLES` wire codec framing
  atomic batches (`BATCH_BEGIN` / `NEWTABLE` / `NEWCHAIN` / `NEWRULE` /
  `BATCH_END`) so rule commits either apply wholly or roll back cleanly.

## 12.2. Pure-Safe WireGuard (`net-wg`)

Implementing the WireGuard protocol design {{cite:donenfeld2017wireguard}},
`net-wg` provides a `#![no_std]` `#![forbid(unsafe_code)]` control and data
plane parameterized over pluggable crypto traits:

- **`noise`:** `Noise_IKpsk2` handshake state machine, key-slot rotation, and
  rekey/keepalive timers (`REKEY-AFTER-MESSAGES`, `REJECT-AFTER-TIME`,
  `KEEPALIVE-TIMEOUT`).
- **`cookie`:** Stateless `MAC1`/`MAC2` DoS mitigation with token-bucket rate
  limiting under handshake floods.
- **`replay`:** RFC 6479 64-bit sliding anti-replay window guaranteeing
  monotonic progression and duplicate rejection.
- **`allowed_ips`:** Dual-stack IPv4/IPv6 compressed radix trie performing
  deterministic longest-prefix lookup.
- **`crypto` & `wire`:** Explicit key zeroization on drop and strict
  wire-format message codecs.
- **`netlink`:** Generic Netlink (`genetlink`) WireGuard family, `RTNETLINK`
  `wg*` attribute codecs, and `tailscale0` coexistence metadata.

## 12.3. Post-Quantum SSH (`elysian-sshd`)

Remote administration inside `elysian-realm` pairs classical elliptic-curve
ephemerals (`X25519`) with standardized lattice-based **ML-KEM-768**
{{cite:nist2024fips203}} (or `sntrup761x25519-sha512@openssh.com` fallback),
protecting recorded sessions against harvest-now/decrypt-later adversaries.
End-to-end interoperation with unmodified OpenSSH clients (covering hybrid
key exchange, key-only authentication, and sandboxed SFTP) is exercised on
every push by `tests/openssh_interop.rs`.

## 12.4. Differential Network Assurance

`elysian-net-oracle` cross-checks Netlink batch framing, `genetlink` WireGuard
dump/ACK sequencing, and RFC 4253 / PQ SSH framing against unmodified Linux
networking stacks with fail-closed accounting, complementing host-side Kani
{{cite:kroening2014cbmc}} and Miri Tree Borrows {{cite:villani2025treeborrows}}
checks. Physical NIC throughput and
multi-host encrypted WAN soak runs remain pending bare-metal deployment.
