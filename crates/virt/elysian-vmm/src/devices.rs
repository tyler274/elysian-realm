//! Pure-safe file-backed block, UEFI `pflash`, serial UART, `swtpm` channel,
//! loopback `usernet`, `vhost-vsock`, and `isa-debug-exit` device wiring
//! (`M59.1`, `DAB-3470`).

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use elysian_vmm_faultblk::{BlockDevice, FaultBlkError, SECTOR_SIZE};
use elysian_vmm_nvme::{BlockBackend, BlockError};

use crate::backend::{MIN_SSH_PORT, MIN_VSOCK_CID, is_safe_abs_path, is_safe_rpc_socket_path};

/// Maximum UEFI `pflash` image size (16 MiB).
pub const MAX_PFLASH_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum bytes retained in the in-memory serial ring buffer.
pub const MAX_SERIAL_RING_BYTES: usize = 64 * 1024;
/// Maximum single `swtpm` control frame size in bytes.
pub const MAX_SWTPM_FRAME_BYTES: usize = 4096;
/// Default QEMU-compatible `isa-debug-exit` I/O port.
pub const DEFAULT_DEBUG_EXIT_PORT: u16 = 0x00F4;
/// Default `vhost-vsock` character device path.
pub const DEFAULT_VHOST_VSOCK_DEV: &str = "/dev/vhost-vsock";

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0o100_000 | 0o4000;
#[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0o400_000 | 0o4000;
#[cfg(not(target_os = "linux"))]
const OPEN_NOFOLLOW_NONBLOCK: i32 = 0;

/// Errors produced by pure-safe host-side device backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceError {
    /// Path failed `is_safe_abs_path` or `is_safe_rpc_socket_path` validation.
    InvalidPath,
    /// Target was missing, a symlink, or not a regular file.
    InvalidFile,
    /// Image size was zero, unaligned, or exceeded the device cap.
    InvalidSize,
    /// Write attempted on a read-only device or image.
    ReadOnly,
    /// Requested offset plus length overflowed or exceeded capacity.
    OutOfBounds,
    /// Buffer length was not a multiple of sector size.
    Unaligned,
    /// Port number or `iosize` violated device constraints.
    InvalidPort,
    /// `vhost-vsock` CID was below [`MIN_VSOCK_CID`].
    InvalidVsockCid,
    /// Frame exceeded [`MAX_SWTPM_FRAME_BYTES`].
    FrameTooLarge,
    /// Underlying host I/O operation failed.
    Io,
}

fn open_verified_regular_file(
    path: &Path,
    writable: bool,
    append: bool,
    create: bool,
) -> Result<(File, u64), DeviceError> {
    let path_str = path.to_str().ok_or(DeviceError::InvalidPath)?;
    if !is_safe_abs_path(path_str) {
        return Err(DeviceError::InvalidPath);
    }
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_file() {
                return Err(DeviceError::InvalidFile);
            }
            Some(m)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => None,
        Err(_) => return Err(DeviceError::InvalidFile),
    };

    let mut opts = OpenOptions::new();
    opts.read(!append)
        .write(writable || append)
        .append(append)
        .create(create)
        .custom_flags(OPEN_NOFOLLOW_NONBLOCK);
    if create && pre_meta.is_none() {
        opts.mode(0o600);
    }
    let file = opts.open(path).map_err(|_| DeviceError::Io)?;
    let post_meta = file.metadata().map_err(|_| DeviceError::Io)?;
    if !post_meta.file_type().is_file() {
        return Err(DeviceError::InvalidFile);
    }
    if let Some(pre) = pre_meta
        && (post_meta.dev() != pre.dev() || post_meta.ino() != pre.ino())
    {
        return Err(DeviceError::InvalidFile);
    }
    Ok((file, post_meta.len()))
}

/// File-backed synchronous block disk implementing both `FaultBlk` and `NVMe`
/// backend traits without `unsafe`.
#[derive(Debug)]
pub struct FileBlockDisk {
    file: File,
    capacity_sectors: u64,
    read_only: bool,
    discard_count: u64,
}

impl FileBlockDisk {
    /// Opens an existing sector-aligned regular disk image file.
    pub fn open(path: &Path, read_only: bool) -> Result<Self, DeviceError> {
        let (file, len) = open_verified_regular_file(path, !read_only, false, false)?;
        if len == 0 || !len.is_multiple_of(SECTOR_SIZE as u64) {
            return Err(DeviceError::InvalidSize);
        }
        Ok(Self {
            file,
            capacity_sectors: len / (SECTOR_SIZE as u64),
            read_only,
            discard_count: 0,
        })
    }

    /// Returns whether the backing disk was opened read-only.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns the number of successful discard operations performed.
    #[must_use]
    pub const fn discard_count(&self) -> u64 {
        self.discard_count
    }

    /// Flushes buffered writes to durable storage (no-op for read-only disks).
    pub fn flush_data(&self) -> Result<(), DeviceError> {
        self.flush_checked()
    }

    fn checked_offset(&self, lba: u64, byte_len: usize) -> Result<u64, DeviceError> {
        if !byte_len.is_multiple_of(SECTOR_SIZE) {
            return Err(DeviceError::Unaligned);
        }
        let sectors = (byte_len / SECTOR_SIZE) as u64;
        let end = lba.checked_add(sectors).ok_or(DeviceError::OutOfBounds)?;
        if end > self.capacity_sectors {
            return Err(DeviceError::OutOfBounds);
        }
        lba.checked_mul(SECTOR_SIZE as u64)
            .ok_or(DeviceError::OutOfBounds)
    }

    fn read_checked(&self, lba: u64, buf: &mut [u8]) -> Result<(), DeviceError> {
        let off = self.checked_offset(lba, buf.len())?;
        self.file
            .read_exact_at(buf, off)
            .map_err(|_| DeviceError::Io)
    }

    fn write_checked(&self, lba: u64, buf: &[u8]) -> Result<(), DeviceError> {
        if self.read_only {
            return Err(DeviceError::ReadOnly);
        }
        let off = self.checked_offset(lba, buf.len())?;
        self.file
            .write_all_at(buf, off)
            .map_err(|_| DeviceError::Io)
    }

    fn flush_checked(&self) -> Result<(), DeviceError> {
        if self.read_only {
            return Ok(());
        }
        self.file.sync_data().map_err(|_| DeviceError::Io)
    }
}

impl BlockDevice for FileBlockDisk {
    fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), FaultBlkError> {
        self.read_checked(lba, buf).map_err(|e| match e {
            DeviceError::Unaligned => FaultBlkError::UnalignedLength,
            DeviceError::OutOfBounds => FaultBlkError::OutOfBounds,
            _ => FaultBlkError::InjectedIoError { errno: 5 },
        })
    }

    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), FaultBlkError> {
        self.write_checked(lba, buf).map_err(|e| match e {
            DeviceError::Unaligned => FaultBlkError::UnalignedLength,
            DeviceError::OutOfBounds => FaultBlkError::OutOfBounds,
            DeviceError::ReadOnly => FaultBlkError::InjectedIoError { errno: 30 },
            _ => FaultBlkError::InjectedIoError { errno: 5 },
        })
    }

    fn flush(&mut self) -> Result<(), FaultBlkError> {
        self.flush_checked()
            .map_err(|_| FaultBlkError::InjectedIoError { errno: 5 })
    }
}

impl BlockBackend for FileBlockDisk {
    fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    fn sector_size(&self) -> u32 {
        SECTOR_SIZE as u32
    }

    fn read_at(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.read_checked(lba, buf).map_err(|e| match e {
            DeviceError::Unaligned => BlockError::Unaligned,
            DeviceError::OutOfBounds => BlockError::OutOfBounds,
            _ => BlockError::Io,
        })
    }

    fn write_at(&mut self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.write_checked(lba, buf).map_err(|e| match e {
            DeviceError::Unaligned => BlockError::Unaligned,
            DeviceError::OutOfBounds => BlockError::OutOfBounds,
            _ => BlockError::Io,
        })
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.flush_checked().map_err(|_| BlockError::Io)
    }

    fn discard(&mut self, lba: u64, num_sectors: u32) -> Result<(), BlockError> {
        if self.read_only {
            return Err(BlockError::Io);
        }
        let end = lba
            .checked_add(u64::from(num_sectors))
            .ok_or(BlockError::OutOfBounds)?;
        if end > self.capacity_sectors {
            return Err(BlockError::OutOfBounds);
        }
        // Cap stack buffer to 8 KiB (16 * 512 B) for small-stack worker threads.
        const CHUNK_SECTORS: u64 = 16;
        let zeros = [0u8; (CHUNK_SECTORS as usize) * SECTOR_SIZE];
        let mut remaining = u64::from(num_sectors);
        let mut offset = lba
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(BlockError::OutOfBounds)?;
        while remaining > 0 {
            let batch_sectors = remaining.min(CHUNK_SECTORS);
            let batch_bytes = (batch_sectors as usize) * SECTOR_SIZE;
            self.file
                .write_all_at(&zeros[..batch_bytes], offset)
                .map_err(|_| BlockError::Io)?;
            offset = offset
                .checked_add(batch_bytes as u64)
                .ok_or(BlockError::OutOfBounds)?;
            remaining -= batch_sectors;
        }
        self.discard_count = self.discard_count.saturating_add(1);
        Ok(())
    }
}

/// File-backed UEFI `pflash` store supporting read-only firmware code and
/// writable NVRAM variable images.
#[derive(Debug)]
pub struct PflashStore {
    file: File,
    len_bytes: u64,
    read_only: bool,
}

impl PflashStore {
    /// Opens an existing `pflash` image bounded by [`MAX_PFLASH_BYTES`].
    pub fn open(path: &Path, read_only: bool) -> Result<Self, DeviceError> {
        let (file, len_bytes) = open_verified_regular_file(path, !read_only, false, false)?;
        if len_bytes == 0 || len_bytes > MAX_PFLASH_BYTES {
            return Err(DeviceError::InvalidSize);
        }
        Ok(Self {
            file,
            len_bytes,
            read_only,
        })
    }

    /// Image size in bytes.
    #[must_use]
    pub const fn len_bytes(&self) -> u64 {
        self.len_bytes
    }

    /// Returns whether this `pflash` store forbids writes.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Reads `dst.len()` bytes starting at `offset`.
    pub fn read_at(&self, offset: u64, dst: &mut [u8]) -> Result<(), DeviceError> {
        let end = offset
            .checked_add(dst.len() as u64)
            .ok_or(DeviceError::OutOfBounds)?;
        if end > self.len_bytes {
            return Err(DeviceError::OutOfBounds);
        }
        self.file
            .read_exact_at(dst, offset)
            .map_err(|_| DeviceError::Io)
    }

    /// Writes `src` starting at `offset` if writable.
    pub fn write_at(&mut self, offset: u64, src: &[u8]) -> Result<(), DeviceError> {
        if self.read_only {
            return Err(DeviceError::ReadOnly);
        }
        let end = offset
            .checked_add(src.len() as u64)
            .ok_or(DeviceError::OutOfBounds)?;
        if end > self.len_bytes {
            return Err(DeviceError::OutOfBounds);
        }
        self.file
            .write_all_at(src, offset)
            .map_err(|_| DeviceError::Io)
    }

    /// Flushes writable `pflash` updates to durable storage.
    pub fn flush(&self) -> Result<(), DeviceError> {
        if self.read_only {
            return Ok(());
        }
        self.file.sync_data().map_err(|_| DeviceError::Io)
    }
}

/// Bounded pure-safe 16550 serial console with optional append-only log sink.
#[derive(Debug)]
pub struct SerialConsole {
    tx_ring: VecDeque<u8>,
    rx_ring: VecDeque<u8>,
    log_file: Option<File>,
    dropped_tx_bytes: u64,
}

impl Default for SerialConsole {
    fn default() -> Self {
        Self::new()
    }
}

impl SerialConsole {
    /// Creates an in-memory bounded serial console with no backing log file.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tx_ring: VecDeque::new(),
            rx_ring: VecDeque::new(),
            log_file: None,
            dropped_tx_bytes: 0,
        }
    }

    /// Creates a serial console teeing TX bytes to an append-only regular log file.
    pub fn with_log_file(path: &Path) -> Result<Self, DeviceError> {
        let (file, _) = open_verified_regular_file(path, true, true, true)?;
        Ok(Self {
            tx_ring: VecDeque::new(),
            rx_ring: VecDeque::new(),
            log_file: Some(file),
            dropped_tx_bytes: 0,
        })
    }

    /// Writes guest TX bytes into the bounded ring and optional log file.
    pub fn write_tx(&mut self, data: &[u8]) -> Result<usize, DeviceError> {
        for &b in data {
            if self.tx_ring.len() == MAX_SERIAL_RING_BYTES {
                let _ = self.tx_ring.pop_front();
                self.dropped_tx_bytes = self.dropped_tx_bytes.saturating_add(1);
            }
            self.tx_ring.push_back(b);
        }
        if let Some(ref mut f) = self.log_file {
            f.write_all(data).map_err(|_| DeviceError::Io)?;
            f.flush().map_err(|_| DeviceError::Io)?;
        }
        Ok(data.len())
    }

    /// Queues host-to-guest RX bytes up to [`MAX_SERIAL_RING_BYTES`].
    pub fn queue_rx(&mut self, data: &[u8]) -> usize {
        let mut accepted = 0usize;
        for &b in data {
            if self.rx_ring.len() >= MAX_SERIAL_RING_BYTES {
                break;
            }
            self.rx_ring.push_back(b);
            accepted += 1;
        }
        accepted
    }

    /// Reads queued RX bytes into `dst`.
    pub fn read_rx(&mut self, dst: &mut [u8]) -> usize {
        let mut count = 0usize;
        for slot in dst.iter_mut() {
            let Some(b) = self.rx_ring.pop_front() else {
                break;
            };
            *slot = b;
            count += 1;
        }
        count
    }

    /// Drains all buffered TX bytes in FIFO order.
    pub fn drain_tx(&mut self) -> Vec<u8> {
        self.tx_ring.drain(..).collect()
    }

    /// Count of oldest TX bytes evicted due to ring saturation.
    #[must_use]
    pub const fn dropped_tx_bytes(&self) -> u64 {
        self.dropped_tx_bytes
    }

    /// Flushes and syncs the backing append-only serial log file, if attached.
    pub fn flush_log(&mut self) -> Result<(), DeviceError> {
        if let Some(ref mut f) = self.log_file {
            f.flush().map_err(|_| DeviceError::Io)?;
            f.sync_data().map_err(|_| DeviceError::Io)?;
        }
        Ok(())
    }
}

/// Bounded Unix-domain control channel speaking to a `swtpm` emulator socket.
#[derive(Debug)]
pub struct SwtpmChannel {
    stream: UnixStream,
}

impl SwtpmChannel {
    /// Connects to a validated non-symlink `swtpm` Unix-domain socket with bounded timeouts.
    pub fn connect(socket_path: &Path, timeout: Duration) -> Result<Self, DeviceError> {
        let path_str = socket_path.to_str().ok_or(DeviceError::InvalidPath)?;
        if !is_safe_rpc_socket_path(path_str) {
            return Err(DeviceError::InvalidPath);
        }
        if let Some(parent) = socket_path.parent() {
            let pmeta = fs::symlink_metadata(parent).map_err(|_| DeviceError::InvalidPath)?;
            if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
                return Err(DeviceError::InvalidPath);
            }
            if (pmeta.permissions().mode() & 0o007) != 0 {
                return Err(DeviceError::InvalidPath);
            }
        }
        let meta = fs::symlink_metadata(socket_path).map_err(|_| DeviceError::InvalidFile)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(DeviceError::InvalidFile);
        }
        let stream = UnixStream::connect(socket_path).map_err(|_| DeviceError::Io)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|_| DeviceError::Io)?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|_| DeviceError::Io)?;
        Ok(Self { stream })
    }

    /// Exchanges one bounded TPM2/`swtpm` request/response frame.
    pub fn transact(&mut self, req: &[u8], resp: &mut [u8]) -> Result<usize, DeviceError> {
        if req.is_empty() || req.len() > MAX_SWTPM_FRAME_BYTES {
            return Err(DeviceError::FrameTooLarge);
        }
        if resp.is_empty() || resp.len() > MAX_SWTPM_FRAME_BYTES {
            return Err(DeviceError::FrameTooLarge);
        }
        self.stream.write_all(req).map_err(|_| DeviceError::Io)?;
        self.stream.flush().map_err(|_| DeviceError::Io)?;
        let n = self.stream.read(resp).map_err(|_| DeviceError::Io)?;
        Ok(n)
    }
}

/// Non-blocking loopback TCP listener backing `elysian-vmm-usernet` `hostfwd`.
#[derive(Debug)]
pub struct UsernetLoopbackBridge {
    listener: TcpListener,
    bound_addr: SocketAddrV4,
}

impl UsernetLoopbackBridge {
    /// Binds a non-blocking TCP listener strictly on `127.0.0.1:<port>`.
    /// Pass `port = 0` for an ephemeral port in tests, or `port >= 1024`.
    pub fn bind_loopback(port: u16) -> Result<Self, DeviceError> {
        if port != 0 && port < MIN_SSH_PORT {
            return Err(DeviceError::InvalidPort);
        }
        let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let listener = TcpListener::bind(addr).map_err(|_| DeviceError::Io)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| DeviceError::Io)?;
        let local = match listener.local_addr().map_err(|_| DeviceError::Io)? {
            std::net::SocketAddr::V4(v4) => v4,
            std::net::SocketAddr::V6(_) => return Err(DeviceError::InvalidPort),
        };
        Ok(Self {
            listener,
            bound_addr: local,
        })
    }

    /// Returns the concrete loopback address bound by the listener.
    #[must_use]
    pub const fn bound_addr(&self) -> SocketAddrV4 {
        self.bound_addr
    }

    /// Borrows the underlying non-blocking TCP listener.
    #[must_use]
    pub const fn listener(&self) -> &TcpListener {
        &self.listener
    }
}

/// Validated `vhost-vsock` device descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhostVsockConfig {
    /// Guest vsock CID (`>= MIN_VSOCK_CID`).
    pub guest_cid: u32,
    /// Host `vhost-vsock` device node (strictly `/dev/vhost-vsock`).
    pub device_path: String,
}

impl VhostVsockConfig {
    /// Validates a `vhost-vsock` CID and device path.
    pub fn new(guest_cid: u32, device_path: &str) -> Result<Self, DeviceError> {
        if guest_cid < MIN_VSOCK_CID {
            return Err(DeviceError::InvalidVsockCid);
        }
        if device_path != DEFAULT_VHOST_VSOCK_DEV {
            return Err(DeviceError::InvalidPath);
        }
        Ok(Self {
            guest_cid,
            device_path: device_path.to_string(),
        })
    }
}

/// QEMU-compatible `isa-debug-exit` I/O port model returning `(val << 1) | 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsaDebugExit {
    port: u16,
    iosize: u8,
    latched_exit_code: Option<u32>,
}

impl Default for IsaDebugExit {
    fn default() -> Self {
        Self {
            port: DEFAULT_DEBUG_EXIT_PORT,
            iosize: 4,
            latched_exit_code: None,
        }
    }
}

impl IsaDebugExit {
    /// Creates an `isa-debug-exit` device on `port` with width `1`, `2`, or `4`.
    pub const fn new(port: u16, iosize: u8) -> Result<Self, DeviceError> {
        if port == 0 || !matches!(iosize, 1 | 2 | 4) {
            return Err(DeviceError::InvalidPort);
        }
        Ok(Self {
            port,
            iosize,
            latched_exit_code: None,
        })
    }

    /// Configured x86 I/O port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Configured register width in bytes.
    #[must_use]
    pub const fn iosize(&self) -> u8 {
        self.iosize
    }

    /// Handles a guest `OUT` write to `port`, returning the mapped host exit code.
    pub const fn write_port(&mut self, port: u16, val: u32) -> Option<u32> {
        if port != self.port {
            return None;
        }
        let code = (val << 1) | 1;
        self.latched_exit_code = Some(code);
        Some(code)
    }

    /// Returns the latched host exit code if the guest triggered debug-exit.
    #[must_use]
    pub const fn latched_exit_code(&self) -> Option<u32> {
        self.latched_exit_code
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "elysian-vmm-dev-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn file_block_disk_rw_bounds_and_symlink_refusal() {
        let dir = temp_dir("blk");
        let img = dir.join("disk.raw");
        fs::write(&img, vec![0u8; SECTOR_SIZE * 4]).expect("write img");

        let mut disk = FileBlockDisk::open(&img, false).expect("open rw");
        assert_eq!(BlockDevice::capacity_sectors(&disk), 4);
        let payload = vec![0xA5u8; SECTOR_SIZE];
        BlockDevice::write_sectors(&mut disk, 1, &payload).expect("write sector 1");
        BlockDevice::flush(&mut disk).expect("flush");

        let mut readback = vec![0u8; SECTOR_SIZE];
        BlockDevice::read_sectors(&mut disk, 1, &mut readback).expect("read sector 1");
        assert_eq!(readback, payload);

        assert_eq!(
            BlockDevice::read_sectors(&mut disk, 4, &mut readback),
            Err(FaultBlkError::OutOfBounds)
        );
        assert_eq!(
            BlockDevice::read_sectors(&mut disk, 0, &mut [0u8; 10]),
            Err(FaultBlkError::UnalignedLength)
        );

        let mut ro = FileBlockDisk::open(&img, true).expect("open ro");
        assert!(ro.is_read_only());
        assert!(BlockDevice::write_sectors(&mut ro, 0, &payload).is_err());
        assert!(BlockBackend::discard(&mut ro, 0, 1).is_err());

        BlockBackend::discard(&mut disk, 1, 1).expect("discard sector 1");
        assert_eq!(disk.discard_count(), 1);
        assert_eq!(
            BlockBackend::discard(&mut disk, 4, 1),
            Err(BlockError::OutOfBounds)
        );
        disk.flush_data().expect("flush data");
        BlockDevice::read_sectors(&mut disk, 1, &mut readback).expect("read discarded sector");
        assert_eq!(readback, vec![0u8; SECTOR_SIZE]);

        let link = dir.join("disk-link.raw");
        symlink(&img, &link).expect("symlink");
        assert_eq!(
            FileBlockDisk::open(&link, true).unwrap_err(),
            DeviceError::InvalidFile
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pflash_store_enforces_ro_and_bounds() {
        let dir = temp_dir("pflash");
        let vars = dir.join("vars.fd");
        fs::write(&vars, vec![0u8; 4096]).expect("write vars");

        let ro = PflashStore::open(&vars, true).expect("open ro");
        assert!(ro.is_read_only());
        let mut ro_mut = ro;
        assert_eq!(ro_mut.write_at(0, b"EFI"), Err(DeviceError::ReadOnly));

        let mut rw = PflashStore::open(&vars, false).expect("open rw");
        rw.write_at(16, b"UEFI").expect("write");
        rw.flush().expect("flush");
        let mut buf = [0u8; 4];
        rw.read_at(16, &mut buf).expect("read");
        assert_eq!(&buf, b"UEFI");
        assert_eq!(rw.read_at(4094, &mut buf), Err(DeviceError::OutOfBounds));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn serial_console_rings_and_log_file() {
        let dir = temp_dir("serial");
        let log = dir.join("serial.log");
        let mut con = SerialConsole::with_log_file(&log).expect("open log");
        con.write_tx(b"boot\n").expect("write tx");
        assert_eq!(con.drain_tx(), b"boot\n");
        assert_eq!(fs::read(&log).expect("read log"), b"boot\n");

        assert_eq!(con.queue_rx(b"ok"), 2);
        let mut rx = [0u8; 4];
        assert_eq!(con.read_rx(&mut rx), 2);
        assert_eq!(&rx[..2], b"ok");
        con.flush_log().expect("flush log");

        let overflow = vec![b'x'; MAX_SERIAL_RING_BYTES + 4];
        con.write_tx(&overflow).expect("write overflow tx");
        assert_eq!(con.dropped_tx_bytes(), 4);
        assert_eq!(con.drain_tx().len(), MAX_SERIAL_RING_BYTES);
        assert_eq!(con.queue_rx(&overflow), MAX_SERIAL_RING_BYTES);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn swtpm_channel_usernet_vsock_and_debug_exit() {
        let bridge = UsernetLoopbackBridge::bind_loopback(0).expect("bind ephemeral");
        assert_eq!(bridge.bound_addr().ip(), &Ipv4Addr::LOCALHOST);
        assert_eq!(
            UsernetLoopbackBridge::bind_loopback(22).unwrap_err(),
            DeviceError::InvalidPort
        );

        assert!(VhostVsockConfig::new(2, DEFAULT_VHOST_VSOCK_DEV).is_err());
        assert!(VhostVsockConfig::new(3, "/dev/null").is_err());
        assert!(VhostVsockConfig::new(3, DEFAULT_VHOST_VSOCK_DEV).is_ok());

        let mut dbg = IsaDebugExit::default();
        assert_eq!(dbg.write_port(0x80, 0), None);
        assert_eq!(dbg.write_port(DEFAULT_DEBUG_EXIT_PORT, 0), Some(1));
        assert_eq!(dbg.write_port(DEFAULT_DEBUG_EXIT_PORT, 0x10), Some(0x21));
        assert_eq!(dbg.latched_exit_code(), Some(0x21));
        assert_eq!(
            IsaDebugExit::new(0, 4).unwrap_err(),
            DeviceError::InvalidPort
        );
        assert_eq!(
            SwtpmChannel::connect(Path::new("/tmp/bad.sock"), Duration::from_secs(1)).unwrap_err(),
            DeviceError::InvalidPath
        );

        let dir =
            Path::new("/agents/elysian/vms").join(format!("swtpm-test-{}", std::process::id()));
        if fs::create_dir_all(&dir).is_ok() {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .expect("chmod 0700 swtpm dir");
            let sock = dir.join("swtpm.sock");
            let _ = fs::remove_file(&sock);
            let listener = UnixListener::bind(&sock).expect("bind swtpm mock");
            let t = thread::spawn(move || {
                let (mut s, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4];
                let n = s.read(&mut buf).expect("read");
                s.write_all(&buf[..n]).expect("echo");
            });
            let mut ch = SwtpmChannel::connect(&sock, Duration::from_secs(2)).expect("connect");
            let mut resp = [0u8; 4];
            let n = ch.transact(b"TPM2", &mut resp).expect("transact");
            assert_eq!(&resp[..n], b"TPM2");
            t.join().expect("join");

            let sock_link = dir.join("swtpm.link");
            symlink(&sock, &sock_link).expect("symlink swtpm");
            assert_eq!(
                SwtpmChannel::connect(&sock_link, Duration::from_secs(1)).unwrap_err(),
                DeviceError::InvalidFile
            );
            let regular = dir.join("not-a-socket");
            fs::write(&regular, b"nope").expect("write regular");
            assert_eq!(
                SwtpmChannel::connect(&regular, Duration::from_secs(1)).unwrap_err(),
                DeviceError::InvalidFile
            );
            let world_dir = dir.join("world-readable");
            fs::create_dir(&world_dir).expect("mkdir world");
            fs::set_permissions(&world_dir, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
            assert_eq!(
                SwtpmChannel::connect(&world_dir.join("swtpm.sock"), Duration::from_secs(1))
                    .unwrap_err(),
                DeviceError::InvalidPath
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
