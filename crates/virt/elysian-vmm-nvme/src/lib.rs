//! Clean-room, pure-safe `#![no_std]` virtual NVMe 2.0 PCIe controller model.
//!
//! Provides:
//! - [`regs`]: NVMe 2.0 `BAR0` register offsets, bitmasks, doorbell math, and
//!   validation helpers.
//! - [`lifecycle`]: Single-word atomic controller lifecycle state machine with
//!   absorbing `DETACHED` surprise-pull abort and MMIO poison bits.
//! - [`dma`]: `GuestMemory` trait plus strict overflow-checked PRP1/PRP2/PRP-list
//!   and SGL descriptor parsers.
//! - [`block`]: Pluggable [`BlockBackend`] trait (compatible with fault-injection
//!   wrappers such as `elysian-vmm-faultblk`) and [`MemBlockBackend`].
//! - [`cmd`]: NVMe 2.0 64-byte SQE decoder, 16-byte CQE encoder, status codes,
//!   and bounded DSM range descriptor parsing.
//! - [`controller`]: [`NvmeController`] implementing `BAR0` MMIO, Admin/I/O
//!   submission and completion queues, `Read`/`Write`/`Flush`/`DSM`, poison
//!   reads (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`), and surprise-pull abort.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod block;
pub mod cmd;
pub mod controller;
pub mod dma;
pub mod lifecycle;
pub mod regs;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use block::{BlockBackend, BlockError, MemBlockBackend};
pub use cmd::{Cqe, DsmRange, Sqe};
pub use controller::{NvmeController, NvmeError};
pub use dma::{DmaRegion, GuestMemory, SglDescriptor, SglType, VecGuestMemory};
pub use lifecycle::{AtomicNvmeLifecycle, DmaGuard, LifecycleSnapshot, LifecycleState};
