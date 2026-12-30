//! Unified re-exports of core ABI types and descriptor handles.

pub use crate::abi::{ClockId, OpenHow, Timespec};
pub use crate::core::{Fd, RawFd};
pub use crate::elysia_ext::{ElysiaNtsyncDesc, ElysiaVehDesc};
pub use crate::errno::Errno;
