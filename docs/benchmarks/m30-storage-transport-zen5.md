# M30.6 Storage Transport Benchmarks on AMD Zen 5

- **Track:** Wave 82 Track `82F` (`DAB-1492`, `[M30.6]`)
- **Role:** Independent performance benchmark and security-invariant preservation audit
- **Host:** `AMD Ryzen 9 9950X3D 16-Core Processor` (32 threads), `Linux 7.3.8 x86_64`
- **Backing Dataset:** `agents/elysian/host` (`zfs`, `compression=zstd`, `recordsize=128K`, `1.74 TiB` available)
- **Toolchain:** `rustc -O` (`std::hint::black_box`), scratch strictly under `/agents/elysian/host/tmp` (zero `/tmp` or `rpool` writes)

> All numbers below are real measured runs on this host. Transports whose kernel
> modules, userspace daemons, or physical devices are absent in this
> unprivileged session are explicitly marked `[env-blocked]` or
> `[hardware-blocked: DAB-638]` with `null` timings. Zero numbers are estimated
> or fabricated.

## 1. Host ZFS Storage Baseline (`agents/elysian/host`)

Measured with `rustc -O` (`64 MiB` sequential transfers, `3` warmup + `15` timed
rounds; `20` warmup + `200` timed random `4 KiB` `fdatasync` ops over an
`8 MiB` file; `1,000` files per metadata phase):

| Benchmark | Samples | p50 (ns) | p95 (ns) | p99 (ns) | p50 Throughput (GB/s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `zfs_host_seq_write_4096b_64m` | `15` | `44,999,092` | `54,701,021` | `54,701,021` | `1.491` |
| `zfs_host_seq_write_sync_4096b_64m` | `15` | `101,383,992` | `142,992,735` | `142,992,735` | `0.662` |
| `zfs_host_seq_read_4096b_64m` | `15` | `22,496,951` | `26,669,829` | `26,669,829` | `2.983` |
| `zfs_host_seq_write_65536b_64m` | `15` | `11,586,007` | `15,115,603` | `15,115,603` | `5.792` |
| `zfs_host_seq_write_sync_65536b_64m` | `15` | `23,816,134` | `26,731,639` | `26,731,639` | `2.818` |
| `zfs_host_seq_read_65536b_64m` | `15` | `7,805,953` | `14,233,843` | `14,233,843` | `8.597` |
| `zfs_host_seq_write_1048576b_64m` | `15` | `10,510,610` | `15,473,018` | `15,473,018` | `6.385` |
| `zfs_host_seq_write_sync_1048576b_64m` | `15` | `21,759,160` | `29,744,181` | `29,744,181` | `3.084` |
| `zfs_host_seq_read_1048576b_64m` | `15` | `8,124,869` | `12,839,881` | `12,839,881` | `8.260` |
| `zfs_host_rand_4k_write_fdatasync` | `200` | `2,015,316` | `4,349,526` | `5,645,470` | `0.002` (~496 IOPS) |
| `zfs_host_meta_create_1b` | `1,000` | `18,140` | `30,850` | `44,770` | N/A |
| `zfs_host_meta_stat` | `1,000` | `2,040` | `2,720` | `3,200` | N/A |
| `zfs_host_meta_unlink` | `1,000` | `16,330` | `22,440` | `31,019` | N/A |

Note: `zfs_host_seq_read_*` hits warm host ZFS ARC and reflects cached copy
throughput. `p50` GB/s uses decimal `bytes / p50_seconds`.

## 2. Loopback TCP Payload Framing Proxy (`127.0.0.1`, `TCP_NODELAY`)

Models round-trip userspace TCP RPC payload transfer overhead (TX + RX) as a
lower-bound transport proxy for `NFSv4.2-TCP` (`5` warmup + `31` timed rounds):

| Benchmark | Samples | p50 (ns) | p95 (ns) | p99 (ns) | p50 Throughput (GB/s, TX+RX) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `loopback_tcp_rtt_4096b` | `31` | `8,440` | `14,549` | `26,909` | `0.971` |
| `loopback_tcp_rtt_65536b` | `31` | `17,210` | `49,970` | `150,158` | `7.616` |
| `loopback_tcp_rtt_1048576b` | `31` | `279,896` | `815,670` | `841,139` | `7.493` |

## 3. Transport Comparison Matrix (Honest Availability Status)

| Transport | Status | p50 / p95 / p99 | Reason / Gate |
| --- | --- | --- | --- |
| Direct Host ZFS (`agents/elysian/host`) | `measured` | See Section 1 | Live ZFS `zstd`, `recordsize=128K` |
| Loopback TCP RPC proxy (`127.0.0.1`) | `measured` | See Section 2 | Lower-bound socket framing proxy, not live `knfsd` |
| `virtiofs` (`virtiofsd` + KVM guest mount) | `[env-blocked]` | `null` | No live guest VM or `virtiofsd` daemon in session |
| `NFSv4.2-TCP` (`knfsd` + `mount.nfs`) | `[env-blocked]` | `null` | `mount.nfs` / `exportfs` absent; `nfs` module unloaded |
| `NFSv4.2-RDMA` (`rpcrdma` / `rdma_rxe` / `siw` / `uverbs0`) | `[hardware-blocked: DAB-638]` | `null` | `rdma link show` empty; `/dev/infiniband` absent |
| Direct-passthrough NVMe ZFS (`0bda:9210` L1) | `[hardware-blocked: DAB-638]` | `null` | Requires `M28.6` denylist + explicit sentinel (never touch `144d:a80a` / `144d:a80c`) |
| `blkdebug` fault-injection resilience | `[env-blocked]` | `null` | `qemu-system-x86_64` absent from unprivileged session PATH |

## 4. Key Engineering Findings

1. **Block-size sensitivity on `recordsize=128K` ZFS**: Moving sequential
   writes from `4 KiB` to `64 KiB` reduces p50 latency **`3.88x`**
   (`45.00 ms -> 11.59 ms`, `1.491 -> 5.792 GB/s`) and synced sequential writes
   **`4.26x`** (`101.38 ms -> 23.82 ms`, `0.662 -> 2.818 GB/s`). Moving to
   `1 MiB` reaches **`6.385 GB/s`** buffered and **`3.084 GB/s`** synced.
2. **RPC batching threshold for `NFSv4.2-TCP`**: At `4 KiB`, loopback TCP
   round-trip latency (`8.44 us`) is **`4.14x`** higher than direct ZFS `stat`
   (`2.04 us`) and plateaus at `0.971 GB/s`. At `64 KiB`, throughput jumps
   **`7.84x`** to `7.616 GB/s`, making `>= 64 KiB` coalesced read/write RPCs
   (or `virtiofs` / `NFSoRDMA` bypass) essential for build-farm workloads.
3. **Sync latency floor**: Random `4 KiB` `fdatasync` latency (`p50 2.02 ms`,
   `p99 5.65 ms`, ~`496` IOPS) is dominated by ZFS ZIL commit latency rather
   than CPU overhead.

## 5. Security-Invariant Preservation Audit (`#4318`)

1. **Guard equivalence**: The benchmark binary performs strictly local,
   unprivileged file I/O inside `/agents/elysian/host/tmp/w82f-bench` and
   loopback `127.0.0.1:0` TCP echo; it never opens `/dev/*`, never invokes
   privileged mounts, and never alters any kernel or crate guard.
2. **Concurrent fast-path ordering**: Single client-server thread pair using
   blocking `TcpStream::read_exact` / `write_all` with `TCP_NODELAY`; zero
   custom lock-free atomics or unsafe memory sharing.
3. **Bounded caches/pools**: Fixed allocation sizes (`4 KiB`, `64 KiB`,
   `1 MiB`), bounded round counts (`15`, `31`, `200`, `1,000`), and capped
   working-set size (`64 MiB` sequential, `8 MiB` random).
4. **In-place reuse hygiene**: Buffers are allocated outside timed loops, zero
   `unsafe` blocks are used, and the entire scratch directory is removed
   immediately after measurement.

## 6. Reproducing Unrun Transports (Once Provisioned)

- **`virtiofs` vs `NFSv4.2-TCP` vs `blkdebug`**: Execute inside a Wave 82
  `cyrene-kvm` guest provisioned with `virtiofsd`, `nfs-utils` (`knfsd` +
  `root_squash`, zero `rpool` exports), and QEMU `blkdebug` fault rules
  against VM disks strictly under `/agents/elysian/vms`.
- **`NFSv4.2-RDMA` (`NFSoRDMA` / `uverbs0`)**: Run with `crates/elysian-nfs-rdma-harness`
  (Track `82D`, `DAB-1490`) over `rdma_rxe`/`siw` or live RNIC hardware
  (`DAB-638`).
- **Direct-passthrough L1 NVMe ZFS (`0bda:9210`)**: Run strictly after
  Track `82C` (`DAB-1489`) verifies the `M28.6` denylist and explicit sentinel.
