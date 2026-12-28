//! Pure-safe handle table and runtime state backing `elysian-libsystemd-abi`.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use elysian_systemd_client::{
    AtomicClientState, ClientError, JournalClient, LoginSnapshot, NotifyClient, SdBus, SdEvent,
};

/// Maximum concurrent handles per kind (`journal`, `bus`, `event`) (`CWE-400`).
pub const MAX_ABI_HANDLES: usize = 256;
/// Negative POSIX `EINVAL` return value matching `libsystemd`.
pub const SD_ERR_INVAL: i32 = -22;
/// Negative POSIX `ENOMEM` / limit-exceeded return value matching `libsystemd`.
pub const SD_ERR_NOMEM: i32 = -12;
/// Negative POSIX `ENOENT` return value matching `libsystemd`.
pub const SD_ERR_NOENT: i32 = -2;
/// Negative POSIX `ENOBUFS` return value matching `libsystemd`.
pub const SD_ERR_NOBUFS: i32 = -105;
/// Negative POSIX `EFAULT` return value matching `libsystemd`.
pub const SD_ERR_FAULT: i32 = -14;
/// Negative POSIX `EBADF` return value matching `libsystemd`.
pub const SD_ERR_BADF: i32 = -9;

/// Maps a [`ClientError`] into a negative Linux errno value.
#[must_use]
pub const fn client_err_to_errno(err: ClientError) -> i32 {
    match err {
        ClientError::InvalidInput(_) => SD_ERR_INVAL,
        ClientError::LimitExceeded(_) => SD_ERR_NOMEM,
        ClientError::Closed(_) => SD_ERR_BADF,
    }
}

/// Global safe runtime backing the `libsystemd.so.0` C-ABI handle IDs.
pub struct AbiRuntime {
    /// Active `sd_notify` state tracker.
    pub notify: NotifyClient,
    /// Active `sd_login` snapshot.
    pub login: LoginSnapshot,
    /// Open `sd_journal` handles keyed by non-zero integer ID.
    pub journals: BTreeMap<usize, JournalClient>,
    /// Open `sd_bus` handles keyed by non-zero integer ID.
    pub buses: BTreeMap<usize, SdBus>,
    /// Open `sd_event` handles keyed by non-zero integer ID.
    pub events: BTreeMap<usize, SdEvent>,
    /// Monotonic non-zero handle allocator.
    pub next_id: usize,
    /// Last `get_data` string cached for safe `const char*` borrow across one call.
    pub last_journal_data: Vec<u8>,
}

impl Default for AbiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl AbiRuntime {
    /// Creates an empty ABI runtime starting handle IDs at `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            notify: NotifyClient {
                sent_count: 0,
                last_message: None,
                last_pid: 0,
                barrier_seq: 0,
                socket_env: None,
            },
            login: LoginSnapshot::new(),
            journals: BTreeMap::new(),
            buses: BTreeMap::new(),
            events: BTreeMap::new(),
            next_id: 1,
            last_journal_data: Vec::new(),
        }
    }

    /// Allocates the next non-zero integer handle ID.
    pub fn alloc_id(&mut self) -> Result<usize, ClientError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(ClientError::LimitExceeded("handle id overflow"))?;
        Ok(id)
    }

    /// Opens a new `sd_journal` handle and returns its ID (`>= 1`).
    pub fn open_journal(&mut self) -> Result<usize, ClientError> {
        if self.journals.len() >= MAX_ABI_HANDLES {
            return Err(ClientError::LimitExceeded("journal handle limit reached"));
        }
        let id = self.alloc_id()?;
        self.journals.insert(id, JournalClient::new());
        GLOBAL_LATCH.acquire_handle();
        Ok(id)
    }

    /// Closes a `sd_journal` handle ID (idempotent on invalid/closed IDs).
    pub fn close_journal(&mut self, id: usize) -> bool {
        let removed = self.journals.remove(&id).is_some();
        if removed {
            GLOBAL_LATCH.release_handle();
        }
        removed
    }

    /// Opens a new `sd_bus` handle and returns its ID (`>= 1`).
    pub fn open_bus(&mut self) -> Result<usize, ClientError> {
        if self.buses.len() >= MAX_ABI_HANDLES {
            return Err(ClientError::LimitExceeded("bus handle limit reached"));
        }
        let id = self.alloc_id()?;
        self.buses.insert(id, SdBus::new_open());
        GLOBAL_LATCH.acquire_handle();
        Ok(id)
    }

    /// Opens a new `sd_event` handle and returns its ID (`>= 1`).
    pub fn new_event(&mut self) -> Result<usize, ClientError> {
        if self.events.len() >= MAX_ABI_HANDLES {
            return Err(ClientError::LimitExceeded("event handle limit reached"));
        }
        let id = self.alloc_id()?;
        self.events.insert(id, SdEvent::new());
        GLOBAL_LATCH.acquire_handle();
        Ok(id)
    }
}

/// Global atomic handle/epoch latch shared across ABI calls.
pub static GLOBAL_LATCH: AtomicClientState = AtomicClientState::new(0, 0);

static GLOBAL_RUNTIME: OnceLock<Mutex<AbiRuntime>> = OnceLock::new();

/// Returns the process-global synchronized [`AbiRuntime`].
pub fn global_runtime() -> &'static Mutex<AbiRuntime> {
    GLOBAL_RUNTIME.get_or_init(|| Mutex::new(AbiRuntime::new()))
}
