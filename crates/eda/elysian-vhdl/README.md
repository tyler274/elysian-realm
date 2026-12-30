# elysian-vhdl

Clean-room pure-Rust `#![no_std]` (`+ alloc`, `#![forbid(unsafe_code)]`)
VHDL (`1993-2019`) frontend lowering into `elysian-eda-ir`
(`MIT OR Apache-2.0`). Zero GPL source copied.

## Capabilities

- Case-insensitive VHDL keywords and `--` line comments.
- `library` / `use` clauses, `entity` declarations with `port (...)`
  (`in`/`out`/`inout`, `std_logic`, `std_logic_vector`, `unsigned`, `signed`
  with `downto`/`to` ranges), and `architecture` bodies with `signal`
  declarations.
- Concurrent signal assignments (`<=`), combinational and sequential
  `process` blocks (`rising_edge(clk)` / `falling_edge(clk)`),
  `if`/`elsif`/`else`/`end if`, and `case`/`when`/`when others`/`end case`.
- Bit/vector literals (`'0'`, `'1'`, `'X'`, `'Z'`, `"1010"`, `x"FF"`,
  `b"1010"`, `o"77"`, decimal integers) and operators (`or`, `xor`, `xnor`,
  `and`, `nand`, `nor`, `=`, `/=`, `<`, `<=`, `>`, `>=`, `&`, `+`, `-`, `*`,
  unary `not`, `-`).
- Enforces all `elysian-eda-ir::limits` DoS, token, recursion, width, and
  allocation caps with source-spanned diagnostics and zero panics.

## Verification

- Host unit tests covering VHDL counter/entity/process lowering, literal
  parsing, and recursion/depth bomb rejections.
- Zero-`kani::assume` Kani harnesses and Miri Tree Borrows strict-provenance
  leak-ON checks.

## License

Dual-licensed under `MIT OR Apache-2.0`.
