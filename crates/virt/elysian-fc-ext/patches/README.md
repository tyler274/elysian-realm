# Firecracker Surgical Extension Seams

This directory intentionally contains no vendored upstream Firecracker or C/GPL
source code. Integration with upstream Firecracker microVM builds uses three
minimal, opt-in seams described below and parameterized strictly by the JSON
manifest emitted from `elysian_fc_ext::render_extension_manifest_json`:

1. **Opt-in nested virtualization CPUID/MSR gate**:
   - Default builds keep `AMD Fn8000_0001_ECX[2]` (`SVM`) and
     `Intel CPUID.1:ECX[5]` (`VMX`) cleared.
   - When `nested_virt.enabled == true`, apply only the exact `ecx_and`/`ecx_or`
     and `edx_and`/`edx_or` masks and explicit MSR allowlist from
     `elysian_fc_ext::cpuid`.
2. **In-memory `virtio-blk` fault & seed seams**:
   - Route test block drives through `elysian_vmm_faultblk::FaultBlkDevice` for
     deterministic `EIO`, lost-flush, torn-sector, and power-cut rollback tests.
   - Attach read-only seed disks synthesized by `elysian_vmm_seedfat::SeedDiskImage`
     (protective MBR, CRC32-verified primary/backup GPT, FAT32 with strict
     `ssh-ed25519`-only `authorized_keys`).
3. **Loopback `gdbstub` & userspace NAT transport seams**:
   - Bind `gdbstub` only when `gdb.mode != "disabled"`, strictly on
     `127.0.0.1:<1024..=65535>` or a `0600` Unix socket under
     `/agents/elysian/vms/` or `/run/elysian-`.
   - Attach `virtio-net` queues to `elysian_vmm_usernet::UsernetSwitch` using
     validated loopback `hostfwd` rules only (zero root `TAP`).
