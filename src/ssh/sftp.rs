//! Sandboxed, fail-closed SFTP v3 server handler built on `russh-sftp`.
//!
//! Security invariants:
//! - Every virtual path is validated by [`is_safe_sftp_virtual_path`] (rejects
//!   `..`, NUL, control bytes, and backslashes) and canonicalized strictly under
//!   the configured sandbox root directory.
//! - Read-only by default (`allow_write = false`): mutating operations fail with
//!   [`StatusCode::PermissionDenied`].
//! - Open file/directory handles and single read chunk sizes are bounded.
//! - Host filesystem paths are never leaked by `realpath`.

use crate::ssh::policy::is_safe_sftp_virtual_path;
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, SftpString,
    Status, StatusCode, Version,
};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

/// Maximum concurrent open file and directory handles per SFTP session.
pub const MAX_OPEN_HANDLES: usize = 64;

/// Maximum bytes served in a single `SSH_FXP_READ` response.
pub const MAX_READ_LEN: u32 = 256 * 1024;

/// Maximum directory entries returned by a single `opendir` snapshot.
pub const MAX_DIR_ENTRIES: usize = 4096;

enum OpenHandle {
    File { file: fs::File, writable: bool },
    Dir { entries: Vec<File>, sent: bool },
}

/// Sandboxed SFTP server handler rooted at a canonical directory.
pub struct SandboxedSftpHandler {
    canonical_root: PathBuf,
    allow_write: bool,
    next_id: u64,
    handles: HashMap<Vec<u8>, OpenHandle>,
}

impl SandboxedSftpHandler {
    /// Create a handler confined strictly to `root`.
    ///
    /// Fails closed if `root` does not exist or is not a directory.
    pub fn new(root: &Path, allow_write: bool) -> Result<Self, String> {
        let canonical_root =
            fs::canonicalize(root).map_err(|e| format!("failed to canonicalize SFTP root: {e}"))?;
        let meta =
            fs::metadata(&canonical_root).map_err(|e| format!("failed to stat SFTP root: {e}"))?;
        if !meta.is_dir() {
            return Err("SFTP root path is not a directory".to_string());
        }
        Ok(Self {
            canonical_root,
            allow_write,
            next_id: 1,
            handles: HashMap::new(),
        })
    }

    fn alloc_handle(&mut self, handle: OpenHandle) -> Result<SftpHandle, StatusCode> {
        if self.handles.len() >= MAX_OPEN_HANDLES {
            return Err(StatusCode::Failure);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let key = format!("h{id:x}").into_bytes();
        self.handles.insert(key.clone(), handle);
        Ok(SftpHandle::from(key))
    }

    /// Resolve a client-supplied virtual path strictly within `canonical_root`.
    fn resolve_path(&self, raw: &str, must_exist: bool) -> Result<PathBuf, StatusCode> {
        if !is_safe_sftp_virtual_path(raw) {
            return Err(StatusCode::PermissionDenied);
        }

        let trimmed = raw.trim_start_matches('/');
        let mut candidate = self.canonical_root.clone();
        if !trimmed.is_empty() && trimmed != "." {
            for comp in Path::new(trimmed).components() {
                match comp {
                    Component::Normal(part) => candidate.push(part),
                    Component::CurDir => {}
                    Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                        return Err(StatusCode::PermissionDenied);
                    }
                }
            }
        }

        if must_exist || candidate.exists() {
            let canonical = fs::canonicalize(&candidate).map_err(map_io_error)?;
            if !canonical.starts_with(&self.canonical_root) {
                return Err(StatusCode::PermissionDenied);
            }
            return Ok(canonical);
        }

        // For non-existent paths (only used when allow_write is true), confirm
        // the symlink itself does not exist and parent resolves inside root.
        if fs::symlink_metadata(&candidate).is_ok_and(|sym_meta| sym_meta.file_type().is_symlink())
        {
            return Err(StatusCode::PermissionDenied);
        }
        let parent = candidate.parent().ok_or(StatusCode::PermissionDenied)?;
        let parent_canon = fs::canonicalize(parent).map_err(map_io_error)?;
        if !parent_canon.starts_with(&self.canonical_root) {
            return Err(StatusCode::PermissionDenied);
        }
        let file_name = candidate.file_name().ok_or(StatusCode::PermissionDenied)?;
        Ok(parent_canon.join(file_name))
    }

    fn resolve_lstat_path(&self, raw: &str) -> Result<PathBuf, StatusCode> {
        if !is_safe_sftp_virtual_path(raw) {
            return Err(StatusCode::PermissionDenied);
        }

        let trimmed = raw.trim_start_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            return Ok(self.canonical_root.clone());
        }

        let mut candidate = self.canonical_root.clone();
        for comp in Path::new(trimmed).components() {
            match comp {
                Component::Normal(part) => candidate.push(part),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(StatusCode::PermissionDenied);
                }
            }
        }
        let parent = candidate.parent().ok_or(StatusCode::PermissionDenied)?;
        let parent_canon = fs::canonicalize(parent).map_err(map_io_error)?;
        if !parent_canon.starts_with(&self.canonical_root) {
            return Err(StatusCode::PermissionDenied);
        }
        let file_name = candidate.file_name().ok_or(StatusCode::PermissionDenied)?;
        Ok(parent_canon.join(file_name))
    }

    fn to_virtual_path(&self, canonical: &Path) -> Result<String, StatusCode> {
        let rel = canonical
            .strip_prefix(&self.canonical_root)
            .map_err(|_| StatusCode::PermissionDenied)?;
        if rel.as_os_str().is_empty() {
            return Ok("/".to_string());
        }
        let mut out = String::from("/");
        let rel_str = rel.to_str().ok_or(StatusCode::Failure)?;
        out.push_str(rel_str);
        Ok(out)
    }
}

fn map_io_error(err: std::io::Error) -> StatusCode {
    if is_eloop(&err) {
        return StatusCode::PermissionDenied;
    }
    match err.kind() {
        std::io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        std::io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k"
    )
))]
const UNIX_O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64",
        target_arch = "csky"
    )
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "m68k",
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64",
        target_arch = "csky"
    ))
))]
compile_error!("UNIX_O_NOFOLLOW is not defined for this Linux/Android target_arch");
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn open_nofollow(opts: &mut OpenOptions, path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    opts.custom_flags(UNIX_O_NOFOLLOW).open(path)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
fn open_nofollow(opts: &mut OpenOptions, path: &Path) -> std::io::Result<fs::File> {
    opts.open(path)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_eloop(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(40)
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn is_eloop(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(62)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
fn is_eloop(_err: &std::io::Error) -> bool {
    false
}

fn status_ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

impl russh_sftp::server::Handler for SandboxedSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let resolved = self.resolve_path(&path, true)?;
        let virt = self.to_virtual_path(&resolved)?;
        Ok(Name {
            id,
            files: vec![File::dummy(virt)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let resolved = self.resolve_path(&path, true)?;
        let meta = fs::metadata(&resolved).map_err(map_io_error)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let resolved = self.resolve_lstat_path(&path)?;
        let meta = fs::symlink_metadata(&resolved).map_err(map_io_error)?;
        Ok(Attrs {
            id,
            attrs: FileAttributes::from(&meta),
        })
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let entry = self
            .handles
            .get(handle.as_bytes())
            .ok_or(StatusCode::BadMessage)?;
        match entry {
            OpenHandle::File { file, .. } => {
                let meta = file.metadata().map_err(map_io_error)?;
                Ok(Attrs {
                    id,
                    attrs: FileAttributes::from(&meta),
                })
            }
            OpenHandle::Dir { .. } => Ok(Attrs {
                id,
                attrs: FileAttributes::dummy(),
            }),
        }
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, Self::Error> {
        let resolved = self.resolve_path(&path, true)?;
        let meta = fs::metadata(&resolved).map_err(map_io_error)?;
        if !meta.is_dir() {
            return Err(StatusCode::Failure);
        }

        let read_dir = fs::read_dir(&resolved).map_err(map_io_error)?;
        let mut entries = Vec::new();
        for item in read_dir {
            if entries.len() >= MAX_DIR_ENTRIES {
                break;
            }
            let dirent = item.map_err(map_io_error)?;
            let name = match dirent.file_name().into_string() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let entry_path = dirent.path();
            let entry_meta = fs::symlink_metadata(&entry_path).map_err(map_io_error)?;
            entries.push(File::new(name, FileAttributes::from(&entry_meta)));
        }
        entries.sort_by(|a, b| a.filename.cmp(&b.filename));

        let handle = self.alloc_handle(OpenHandle::Dir {
            entries,
            sent: false,
        })?;
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let entry = self
            .handles
            .get_mut(handle.as_bytes())
            .ok_or(StatusCode::BadMessage)?;
        match entry {
            OpenHandle::Dir { entries, sent } => {
                if *sent {
                    Err(StatusCode::Eof)
                } else {
                    *sent = true;
                    Ok(Name {
                        id,
                        files: std::mem::take(entries),
                    })
                }
            }
            OpenHandle::File { .. } => Err(StatusCode::BadMessage),
        }
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let wants_write = pflags.intersects(
            OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::CREATE | OpenFlags::TRUNCATE,
        );
        if wants_write && !self.allow_write {
            return Err(StatusCode::PermissionDenied);
        }
        if self.handles.len() >= MAX_OPEN_HANDLES {
            return Err(StatusCode::Failure);
        }

        let must_exist = !pflags.contains(OpenFlags::CREATE);
        let resolved = self.resolve_path(&filename, must_exist)?;

        let mut opts: OpenOptions = pflags.into();
        if !wants_write {
            opts.read(true);
        }
        // Pass O_NOFOLLOW to close the check-then-open symlink swap window, and
        // inspect metadata on the opened descriptor rather than by path.
        let file = open_nofollow(&mut opts, &resolved).map_err(map_io_error)?;
        let meta = file.metadata().map_err(map_io_error)?;
        if !meta.is_file() {
            return Err(StatusCode::PermissionDenied);
        }
        let handle = self.alloc_handle(OpenHandle::File {
            file,
            writable: wants_write,
        })?;
        Ok(Handle { id, handle })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let entry = self
            .handles
            .get_mut(handle.as_bytes())
            .ok_or(StatusCode::BadMessage)?;
        let file = match entry {
            OpenHandle::File { file, .. } => file,
            OpenHandle::Dir { .. } => return Err(StatusCode::BadMessage),
        };
        let to_read = len.min(MAX_READ_LEN) as usize;
        let mut buf = vec![0u8; to_read];
        file.seek(SeekFrom::Start(offset)).map_err(map_io_error)?;
        let n = file.read(&mut buf).map_err(map_io_error)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        if !self.allow_write {
            return Err(StatusCode::PermissionDenied);
        }
        let entry = self
            .handles
            .get_mut(handle.as_bytes())
            .ok_or(StatusCode::BadMessage)?;
        let (file, writable) = match entry {
            OpenHandle::File { file, writable } => (file, *writable),
            OpenHandle::Dir { .. } => return Err(StatusCode::BadMessage),
        };
        if !writable {
            return Err(StatusCode::PermissionDenied);
        }
        file.seek(SeekFrom::Start(offset)).map_err(map_io_error)?;
        file.write_all(&data).map_err(map_io_error)?;
        Ok(status_ok(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        if self.handles.remove(handle.as_bytes()).is_none() {
            return Err(StatusCode::BadMessage);
        }
        Ok(status_ok(id))
    }

    async fn setstat(
        &mut self,
        _id: u32,
        _path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied)
    }

    async fn fsetstat(
        &mut self,
        _id: u32,
        _handle: SftpHandle,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied)
    }

    async fn remove(&mut self, _id: u32, _filename: SftpString) -> Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied)
    }

    async fn mkdir(
        &mut self,
        _id: u32,
        _path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied)
    }

    async fn rmdir(&mut self, _id: u32, _path: SftpString) -> Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied)
    }

    async fn rename(
        &mut self,
        _id: u32,
        _oldpath: SftpString,
        _newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied)
    }

    async fn readlink(&mut self, _id: u32, _path: SftpString) -> Result<Name, Self::Error> {
        Err(StatusCode::OpUnsupported)
    }

    async fn symlink(
        &mut self,
        _id: u32,
        _linkpath: SftpString,
        _targetpath: SftpString,
    ) -> Result<Status, Self::Error> {
        Err(StatusCode::PermissionDenied)
    }

    async fn extended(
        &mut self,
        _id: u32,
        _request: String,
        _data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        Err(StatusCode::OpUnsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::server::Handler as SftpHandler;

    #[tokio::test]
    async fn sandbox_rejects_symlink_escape_and_write_by_default() {
        let base = std::env::temp_dir().join(format!(
            "elysian-sftp-sandbox-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let root = base.join("root");
        let outside = base.join("outside.txt");
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, b"secret-outside").unwrap();
        fs::write(root.join("ok.txt"), b"inside").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();

        let mut handler = SandboxedSftpHandler::new(&root, false).unwrap();

        assert_eq!(
            handler.realpath(1, "/ok.txt".into()).await.unwrap().files[0].filename,
            "/ok.txt"
        );
        assert_eq!(
            handler
                .realpath(2, "../outside.txt".into())
                .await
                .unwrap_err(),
            StatusCode::PermissionDenied
        );

        #[cfg(unix)]
        {
            assert_eq!(
                handler.realpath(3, "/escape".into()).await.unwrap_err(),
                StatusCode::PermissionDenied
            );
            assert_eq!(
                handler
                    .open(
                        4,
                        "/escape".into(),
                        OpenFlags::READ,
                        FileAttributes::default()
                    )
                    .await
                    .unwrap_err(),
                StatusCode::PermissionDenied
            );
            assert_eq!(
                handler.stat(5, "/escape".into()).await.unwrap_err(),
                StatusCode::PermissionDenied
            );
            // Direct open_nofollow check verifies the kernel refuses a symlink with ELOOP.
            let mut opts = OpenOptions::new();
            opts.read(true);
            let err = open_nofollow(&mut opts, &root.join("escape")).unwrap_err();
            assert_eq!(map_io_error(err), StatusCode::PermissionDenied);
        }

        assert_eq!(
            handler
                .open(
                    6,
                    "/new.txt".into(),
                    OpenFlags::WRITE | OpenFlags::CREATE,
                    FileAttributes::default()
                )
                .await
                .unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            handler.remove(7, "/ok.txt".into()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );

        let _ = fs::remove_dir_all(&base);
    }
}
