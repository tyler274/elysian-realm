# Chapter 12. Networking, Netfilter, WireGuard & PQ SSH

Elysia treats encrypted, authenticated transport and stateful packet
filtering as first-class kernel and userspace primitives.

## Sovereign Network Stack

1. **Stateful Firewall (`NETLINK_NETFILTER`):** Atomic `nftables` batch
   framing (`BATCH_BEGIN` / `NEWTABLE` / `NEWCHAIN` / `NEWRULE` / `BATCH_END`)
   guarantees rule commits either succeed completely or roll back cleanly.
2. **WireGuard (`wg0`):** Pure-safe `Noise_IKpsk2` handshake state machine,
   RFC 6479 anti-replay sliding window, longest-prefix `AllowedIPs` trie,
   cookie DoS mitigation, and key zeroization {{cite:donenfeld2017wireguard}}.
3. **Post-Quantum SSH (`elysian-sshd`):** Hybrid key exchange combining
   classical X25519 with standardized ML-KEM-768 {{cite:nist2024fips203}}
   (or `sntrup761x25519-sha512@openssh.com`) verified over RFC 4253 framing
   by `.#curie-net-oracle`.
