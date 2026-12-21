# Chapter 9. Virtual File System, Naming & Access Control

The Virtual File System (VFS) unifies persistent storage (`Elysia-ZFS`,
`ext4`, `FAT32`), read-only images (`SquashFS`), and pseudo-filesystems
(`procfs`, `sysfs`, `devfs`, `cgroup2`) behind safe trait boundaries
{{cite:mckusick2014freebsd}}.

## Path Resolution & ACLs

- **Traversal Containment:** Resolution primitives enforce `RESOLVE_BENEATH`
  and descriptor-relative confinement without TOCTOU races.
- **ACL & Extended Attribute Policy:** Pure-safe codecs implement both
  POSIX.1e (`system.posix_acl_*`) and NFSv4 (`ace_t`) ACLs with strict
  earlier-`DENY` precedence, immutable `casesensitivity`/`normalization`/
  `utf8only` dataset policies, and inline SA spillover to directory xattrs.
