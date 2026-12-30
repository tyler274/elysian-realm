# elysian-sv

Clean-room pure-Rust `#![no_std]` (`+ alloc`, `#![forbid(unsafe_code)]`)
SystemVerilog / Verilog (`2005-2023`) frontend lowering into
`elysian-eda-ir` (`MIT OR Apache-2.0`). Zero GPL source copied.

## Capabilities

- Comments (`//`, `/* ... */` with unclosed-comment rejection).
- Sized/unsized 4-state literals (`8'hFF`, `4'b1010`, `16'd42`, `8'o77`, `x`/`z`,
  underscores).
- Modules with optional `#(parameter ...)` list, ANSI/port-direction lists
  (`input`/`output`/`inout`, `logic`/`wire`/`reg`, `signed`/`unsigned`,
  packed `[MSB:LSB]` with simple constant arithmetic).
- Continuous `assign`, `always_comb` / `always @(*)`, `always_ff @(posedge clk
  [or posedge/negedge rst])`, `if`/`else if`/`else`, `case`/`default`/`endcase`,
  blocking (`=`) and non-blocking (`<=`) assignments, full expression precedence
  (`?:`, `||`, `&&`, `|`, `^`, `&`, `==`/`!=`, `<`/`<=`/`>`/`>=`, `<<`/`>>`,
  `+`/`-`, `*`, unary, `{a, b}` concat, `sig[msb:lsb]` slice).
- Enforces all `elysian-eda-ir::limits` DoS, token, recursion, width, and
  allocation caps with source-spanned diagnostics and zero panics.

## Verification

- Host unit tests covering ALU/counter/FSM parsing, comments, DoS bombs,
  unclosed comments, and width/depth rejections.
- Zero-`kani::assume` Kani harnesses and Miri Tree Borrows strict-provenance
  leak-ON checks.

## License

Dual-licensed under `MIT OR Apache-2.0`.
