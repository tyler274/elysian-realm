# Chapter 16. Rootless Containers, Delegation & elysian-realm

Unprivileged container execution eliminates setuid binaries and ambient
host root access.

## Rootless OCI & ZFS Leases

- **Zero-SUID Sandboxes:** Per-user control sockets verify peer credentials
  (`SO_PEERCRED`) and select between namespace, microVM, and VTL1 isolation
  tiers.
- **Crash-Safe Storage Leases:** Delegated Elysia-ZFS datasets are bound to
  kernel `DatasetLease` handles that atomically reclaim ephemeral snapshots
  and clones if a container exits abnormally.
- **Declarative Tooling:** `elysian-realm` provides unified CLI workflows
  for LiveUSB provisioning, ZFS setup, CPU profile inspection, and
  container lifecycle administration.
