# elysian-sass-ir

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` intermediate representation for SM75 (Turing), SM80 (Ampere), SM89 (Ada), and SM90 (Hopper) shader instruction structures.

Provides typed representations for:

- `SassArch` (`Sm75`, `Sm80`, `Sm89`, `Sm90`)
- Register operands: `R*` (`0..=255` including `RZ`), `UR*` (`0..=63` including `URZ`), `P*` (`0..=7` including `PT`), `UP*` (`0..=7` including `UPT`), and `SR*` special registers (`TID`, `CTAID`, `NTID`, `LANEID`, `CLOCK_LO`)
- 64-bit scheduling `ControlWord` (`stall`, `yield_hint`, `write_barrier`, `read_barrier`, `wait_mask`, `reuse_mask`)
- Structural opcode enum covering ALU, FMA, INT, LDG, STG, LDS, STS, ATOM, SHFL, VOTE, BAR, BRA, BSSY, BSYNC, EXIT, and WMMA
- `SassInstruction` container with predicate guard, opcode, destination/source operands, and control word
- Zero NVIDIA decrypted opcode tables or proprietary vendor blobs.
