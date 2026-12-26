# elysian-jack-shim

Clean-room `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` JACK1/JACK2 compatibility core (`DAB-1687`).

Provides bounded client/port registration, typed Audio/MIDI port direction validation, duplicate- and self-connection rejection, ordered MIDI event framing per process cycle, and a monotonic/Loom-verified JACK transport state machine (`Stopped -> Starting -> Rolling`). Zero external or C dependencies.
