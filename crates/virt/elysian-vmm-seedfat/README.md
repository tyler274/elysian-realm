# elysian-vmm-seedfat

Pure-safe `#![no_std]` (`+ alloc`) in-memory read-only **GPT + FAT32** seed
disk synthesizer replacing QEMU `fat:ro:` MBR/FAT16 `vvfat` for Milestone M46.1
(`DAB-1943`).

## Modules

- `policy`: strict `ssh-ed25519`-only `authorized_keys` validator (`<= 65536`
  bytes, zero control bytes, zero forced options, exact 51-byte SSH wire blob),
  symlink rejection, and 8.3 DOS short-name validation.
- `crc32`: IEEE 802.3 CRC-32 (`0xEDB8_8320`) used for primary and backup GPT
  header and entry-array checksums.
- `seal`: lock-free single-byte `AtomicSeedSeal` (`Open -> Sealed -> Dropped`)
  preventing mutation after seal and reads after retire.
- `synth`: sparse, sector-addressable `SeedDiskImage` synthesizing a valid
  protective MBR, CRC32-verified primary/backup GPT, FAT32 BPB/FSInfo/backup
  boot sector, mirrored FAT tables (`>= 65,525` data clusters), and root
  directory entries, plus `materialize()` for flat raw disk output.

## Verification

- Verus: `formal/verus/vmm_faultblk_seedfat.rs` (standalone `fn main() {}`,
  zero escapes) bound by `formal/proof-manifest.d/m46-1-vmm-blk-seedfat.toml`.
- Lean 4: `formal/lean/VmmFaultBlkSeedFat.lean` (Core-only, zero `sorry`).
- Kani: `cargo +1.100.1 kani -p elysian-vmm-seedfat --solver cadical`.
- Loom: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +1.100.1 test --release -p elysian-vmm-seedfat --lib`.
- Miri: `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-vmm-seedfat --lib`.
