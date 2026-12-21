# Chapter 4. Memory Management & ElyMalloc

Elysia structures virtual and physical memory around strict ownership, explicit
provenance, and hardened allocation metadata.

## Allocator & Provenance Discipline

Kernel heap allocations run through **ElyMalloc**, a `no_std` allocator
designed with encoded freelists, guard metadata, and explicit zeroization
hooks. Pure-safe VM data structures are continuously exercised under Miri
using both Tree Borrows {{cite:villani2025treeborrows}} and strict provenance
checking, building on the aliasing foundations of Stacked Borrows
{{cite:jung2020stackedborrows}}.

## Virtual Memory Lifecycle

- **Address Spaces & VMAs:** Each process owns a bounded virtual memory area
  map enforcing `W^X`, guard pages, and `mseal(2)` immutability.
- **Copy-on-Write & Reclamation:** Private mappings share read-only backing
  frames until fault-time split; swap compression (`zswap`) bounds resident
  memory pressure without leaking zero-filled pages.
- **Hardware Enforcement:** Where available, PKU execute-only memory (`XOM`),
  shadow stacks (`SHSTK`), and ARM `PAC`/`BTI` harden user and kernel edges.
