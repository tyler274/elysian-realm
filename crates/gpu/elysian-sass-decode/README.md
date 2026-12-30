# elysian-sass-decode

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` 128-bit instruction container decoder targeting SM75 (Turing), SM80 (Ampere), SM89 (Ada), and SM90 (Hopper), producing typed `elysian-sass-ir` instructions.

Properties:

- Fixed 16-byte (`SASS_INST_BYTES = 16`) container framing with alignment, truncation, and maximum-instruction (`MAX_DECODE_INSTS = 65536`) bounds checks
- Clean-room synthetic/structural opcode dispatch covering ALU, FMA, INT, LDG, STG, LDS, STS, ATOM, SHFL, VOTE, BAR, BRA, BSSY, BSYNC, EXIT, and WMMA
- Fail-closed `SassDecodeError::UnsupportedOpcode { arch, opcode_tag }`, `InvalidRegisterIndex`, and `InvalidControlWord`
- Zero NVIDIA decrypted opcode tables or proprietary vendor blobs
- Loom-verified `AtomicDecodeLatch` tracking decode session transitions.
