//! Remote development daemon for [Atto Studio](https://github.com/atto-studio).
//!
//! Owns remote workspace transport and lifecycle:
//!
//! * Host identity is pinned. A client handshake carries the expected host
//!   fingerprint; a mismatch fails closed with [`RemoteError::HostIdentityMismatch`]
//!   and never silently connects to another host.
//! * Workspace tokens are stored only as SHA-256 digests and compared in
//!   constant time. Every operation is authorized against both the ticket and
//!   the session's owning workspace.
//! * Reconnecting with a live session increments its epoch; tickets from the
//!   old epoch are fenced with [`RemoteError::StaleSession`], and stale PTYs
//!   and transfers are cleaned up.
//! * File access is resolved beneath the canonical workspace root; absolute
//!   paths, `..`, and symlink escapes are rejected.
//! * File writes and chunked transfers use compare-and-swap on a monotonically
//!   increasing revision and SHA-256 digests. Interrupted or failed transfers
//!   leave the existing file untouched.
//! * Remote PTYs are argv-only child processes with bounded counts and sizes;
//!   they are killed and reaped on close, reconnect, disconnect and drop.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// Maximum file size read or transferred, in bytes.
pub const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum chunk size for chunked transfer, in bytes.
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum relative path length, in bytes.
pub const MAX_PATH_BYTES: usize = 512;
/// Maximum concurrent PTYs per session.
pub const MAX_PTYS_PER_SESSION: usize = 4;
/// Maximum concurrent transfers per session.
pub const MAX_TRANSFERS_PER_SESSION: usize = 4;
/// Maximum sessions tracked by one daemon.
pub const MAX_SESSIONS: usize = 128;
/// Maximum argv entries for a PTY command (program plus arguments).
pub const MAX_ARGV: usize = 33;
/// Maximum length of one argument, in bytes.
pub const MAX_ARG_BYTES: usize = 1024;

/// Structured remote daemon errors. No variant carries tokens, file contents
/// or host secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteError {
    /// Missing, malformed or unknown workspace token.
    Unauthorized,
    /// The presented host pin does not match this daemon's host identity.
    HostIdentityMismatch,
    /// A ticket presented an epoch that was fenced by reconnect or disconnect.
    StaleSession {
        /// Current epoch.
        expected: u64,
        /// Presented epoch.
        provided: u64,
    },
    /// The ticket names a session that does not exist.
    UnknownSession,
    /// A field failed validation.
    InvalidInput {
        /// Field label.
        field: &'static str,
    },
    /// A tenant identifier, path or transfer identifier was not found.
    NotFound,
    /// The path would escape the workspace root or traverse a forbidden link.
    PathEscape,
    /// A file revision check failed.
    RevisionConflict {
        /// Revision the caller expected.
        expected: u64,
        /// Revision currently stored.
        actual: u64,
    },
    /// A transfer finished with a digest that did not match the declared one.
    DigestMismatch,
    /// An operation exceeded a configured bound.
    LimitExceeded {
        /// The bound that was exceeded.
        limit: usize,
    },
    /// The operation or transfer was cancelled.
    Cancelled,
    /// A registered workspace root conflicts with an existing registration.
    Conflict,
    /// Local filesystem or process handling failed.
    Io,
}

impl RemoteError {
    /// Stable snake_case error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::HostIdentityMismatch => "host_identity_mismatch",
            Self::StaleSession { .. } => "stale_session",
            Self::UnknownSession => "unknown_session",
            Self::InvalidInput { .. } => "invalid_input",
            Self::NotFound => "not_found",
            Self::PathEscape => "path_escape",
            Self::RevisionConflict { .. } => "revision_conflict",
            Self::DigestMismatch => "digest_mismatch",
            Self::LimitExceeded { .. } => "limit_exceeded",
            Self::Cancelled => "cancelled",
            Self::Conflict => "conflict",
            Self::Io => "io",
        }
    }
}

impl fmt::Display for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleSession { expected, provided } => {
                write!(f, "stale session epoch {provided}, expected {expected}")
            }
            Self::InvalidInput { field } => write!(f, "invalid input for {field}"),
            Self::RevisionConflict { expected, actual } => {
                write!(f, "revision conflict: expected {expected}, actual {actual}")
            }
            Self::LimitExceeded { limit } => write!(f, "limit exceeded: {limit}"),
            other => f.write_str(match other {
                Self::Unauthorized => "unauthorized",
                Self::HostIdentityMismatch => "host identity mismatch",
                Self::StaleSession { .. } => "stale session",
                Self::UnknownSession => "unknown session",
                Self::InvalidInput { .. } => "invalid input",
                Self::NotFound => "not found",
                Self::PathEscape => "path escapes workspace",
                Self::RevisionConflict { .. } => "revision conflict",
                Self::DigestMismatch => "digest mismatch",
                Self::LimitExceeded { .. } => "limit exceeded",
                Self::Cancelled => "cancelled",
                Self::Conflict => "conflict",
                Self::Io => "io error",
            }),
        }
    }
}

impl std::error::Error for RemoteError {}

fn io(_error: std::io::Error) -> RemoteError {
    RemoteError::Io
}

fn valid_id(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Validated workspace identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// Validate a workspace identifier.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::InvalidInput`] for empty, oversized or
    /// out-of-alphabet identifiers.
    pub fn new(value: impl Into<String>) -> Result<Self, RemoteError> {
        let value = value.into();
        if !valid_id(&value, 128) {
            return Err(RemoteError::InvalidInput {
                field: "workspace_id",
            });
        }
        Ok(Self(value))
    }

    /// Borrow as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for WorkspaceId {
    type Error = RemoteError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<WorkspaceId> for String {
    fn from(value: WorkspaceId) -> Self {
        value.0
    }
}

/// Validated host identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostId(String);

impl HostId {
    /// Validate a host identifier.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::InvalidInput`] for invalid identifiers.
    pub fn new(value: impl Into<String>) -> Result<Self, RemoteError> {
        let value = value.into();
        if !valid_id(&value, 128) {
            return Err(RemoteError::InvalidInput { field: "host_id" });
        }
        Ok(Self(value))
    }

    /// Borrow as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for HostId {
    type Error = RemoteError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<HostId> for String {
    fn from(value: HostId) -> Self {
        value.0
    }
}

/// SHA-256 fingerprint pinning a host identity.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostPin([u8; 32]);

impl fmt::Debug for HostPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostPin({})", self.to_hex())
    }
}

impl HostPin {
    /// Parse a 64-character hex pin.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::InvalidInput`] for malformed hex.
    pub fn from_hex(value: &str) -> Result<Self, RemoteError> {
        let bytes = decode_hex(value).ok_or(RemoteError::InvalidInput { field: "host_pin" })?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| RemoteError::InvalidInput { field: "host_pin" })?;
        Ok(Self(array))
    }

    /// Lowercase hex representation.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Constant-time pin comparison.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

/// A host identity: an id plus secret identity material whose fingerprint is
/// pinned by clients.
pub struct HostIdentity {
    id: HostId,
    fingerprint: HostPin,
}

impl fmt::Debug for HostIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostIdentity")
            .field("id", &self.id)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl HostIdentity {
    /// Derive a host identity and its pin from identity material.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::InvalidInput`] when the material is shorter than
    /// 16 bytes or longer than 4096 bytes.
    pub fn new(id: HostId, material: &[u8]) -> Result<Self, RemoteError> {
        if material.len() < 16 || material.len() > 4096 {
            return Err(RemoteError::InvalidInput {
                field: "identity_material",
            });
        }
        let mut hasher = Sha256::new();
        hasher.update(b"atto-remote-host-v1:");
        hasher.update(&id.0);
        hasher.update(b":");
        hasher.update(material);
        let fingerprint: [u8; 32] = hasher.finalize().into();
        Ok(Self {
            id,
            fingerprint: HostPin(fingerprint),
        })
    }

    /// Host identifier.
    #[must_use]
    pub fn id(&self) -> &HostId {
        &self.id
    }

    /// Public fingerprint pin.
    #[must_use]
    pub fn fingerprint(&self) -> &HostPin {
        &self.fingerprint
    }
}

/// Validated session identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionId(String);

impl SessionId {
    fn new(value: impl Into<String>) -> Result<Self, RemoteError> {
        let value = value.into();
        if !valid_id(&value, 128) {
            return Err(RemoteError::InvalidInput {
                field: "session_id",
            });
        }
        Ok(Self(value))
    }

    /// Borrow as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SessionId {
    type Error = RemoteError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SessionId> for String {
    fn from(value: SessionId) -> Self {
        value.0
    }
}

/// Proof of an authorized session epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionTicket {
    /// Owning workspace.
    pub workspace_id: WorkspaceId,
    /// Session identifier.
    pub session_id: SessionId,
    /// Current epoch. Old epochs are fenced.
    pub epoch: u64,
}

/// Login credentials for [`RemoteDaemon::connect`]. Debug output redacts the
/// token.
pub struct ConnectRequest<'a> {
    /// Workspace to access.
    pub workspace_id: &'a WorkspaceId,
    /// Bearer token issued for that workspace.
    pub token: &'a str,
    /// Expected host pin.
    pub host_pin: &'a HostPin,
}

impl fmt::Debug for ConnectRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectRequest")
            .field("workspace_id", &self.workspace_id)
            .field("token", &"<redacted>")
            .field("host_pin", &self.host_pin)
            .finish()
    }
}

/// Content and revision of a read file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContent {
    /// Current file revision.
    pub revision: FileRevision,
    /// File bytes.
    pub bytes: Vec<u8>,
}

/// Revision number and SHA-256 digest of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRevision {
    /// Monotonic revision within this daemon's lifetime.
    pub revision: u64,
    /// SHA-256 digest of the current bytes.
    pub digest: [u8; 32],
}

impl FileRevision {
    /// Lowercase hex digest.
    #[must_use]
    pub fn digest_hex(&self) -> String {
        encode_hex(&self.digest)
    }
}

/// A spawned remote PTY child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyInfo {
    /// Opaque PTY identifier.
    pub pty_id: String,
    /// Owning session.
    pub session_id: SessionId,
    /// Operating-system process id.
    pub pid: u32,
}

/// A transfer in progress, returned by [`RemoteDaemon::begin_transfer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferInfo {
    /// Opaque transfer identifier.
    pub transfer_id: String,
    /// Total declared size.
    pub total_size: usize,
    /// Bytes received so far.
    pub received: usize,
}

struct WorkspaceEntry {
    root: PathBuf,
    token_hash: [u8; 32],
}

struct Transfer {
    path: String,
    expected_revision: u64,
    total_size: usize,
    digest: [u8; 32],
    bytes: Vec<u8>,
    cancelled: bool,
}

struct SessionRecord {
    workspace_id: WorkspaceId,
    epoch: u64,
    ptys: Vec<String>,
    transfers: BTreeMap<String, Transfer>,
    closed: bool,
}

struct PtyEntry {
    session_id: SessionId,
    child: Child,
}

impl PtyEntry {
    fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for PtyEntry {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Remote development daemon for one host identity and its workspaces.
pub struct RemoteDaemon {
    host: HostIdentity,
    workspaces: HashMap<WorkspaceId, WorkspaceEntry>,
    revisions: HashMap<WorkspaceId, BTreeMap<String, u64>>,
    sessions: HashMap<SessionId, SessionRecord>,
    ptys: HashMap<String, PtyEntry>,
    next_session: u64,
    next_pty: u64,
    next_transfer: u64,
}

impl fmt::Debug for RemoteDaemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteDaemon")
            .field("host", &self.host)
            .field("workspaces", &self.workspaces.len())
            .field("sessions", &self.sessions.len())
            .field("ptys", &self.ptys.len())
            .finish_non_exhaustive()
    }
}

impl RemoteDaemon {
    /// Create a daemon for a host identity.
    #[must_use]
    pub fn new(host: HostIdentity) -> Self {
        Self {
            host,
            workspaces: HashMap::new(),
            revisions: HashMap::new(),
            sessions: HashMap::new(),
            ptys: HashMap::new(),
            next_session: 1,
            next_pty: 1,
            next_transfer: 1,
        }
    }

    /// Host identity used for pinning.
    #[must_use]
    pub fn host(&self) -> &HostIdentity {
        &self.host
    }

    /// Register a workspace root and its bearer token.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::InvalidInput`] for weak tokens, missing roots or
    /// non-directories, and [`RemoteError::Conflict`] when the workspace id or
    /// canonical root is already registered.
    pub fn register_workspace(
        &mut self,
        workspace_id: WorkspaceId,
        root: impl AsRef<Path>,
        token: &str,
    ) -> Result<(), RemoteError> {
        if token.len() < 16
            || token.len() > 256
            || token.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(RemoteError::InvalidInput { field: "token" });
        }
        let root = fs::canonicalize(root).map_err(|_| RemoteError::InvalidInput {
            field: "workspace_root",
        })?;
        if !root.is_dir() {
            return Err(RemoteError::InvalidInput {
                field: "workspace_root",
            });
        }
        if self.workspaces.contains_key(&workspace_id)
            || self.workspaces.values().any(|entry| entry.root == root)
        {
            return Err(RemoteError::Conflict);
        }
        self.workspaces.insert(
            workspace_id.clone(),
            WorkspaceEntry {
                root,
                token_hash: Sha256::digest(token.as_bytes()).into(),
            },
        );
        self.revisions.insert(workspace_id, BTreeMap::new());
        Ok(())
    }

    /// Connect to a workspace, pinned to the daemon's host fingerprint.
    ///
    /// A first connection creates a new session at epoch 1. Passing
    /// `resume = Some((session_id, last_epoch))` reconnects an existing
    /// session when `last_epoch` is still current, advancing the epoch and
    /// fencing the previous ticket.
    ///
    /// # Errors
    ///
    /// Returns [`RemoteError::HostIdentityMismatch`] when the pin differs,
    /// [`RemoteError::Unauthorized`] for bad tokens or unknown workspaces,
    /// [`RemoteError::UnknownSession`] for an absent session, and
    /// [`RemoteError::StaleSession`] when the epoch was already superseded.
    pub fn connect(
        &mut self,
        request: &ConnectRequest<'_>,
        resume: Option<(&SessionId, u64)>,
    ) -> Result<SessionTicket, RemoteError> {
        if !self.host.fingerprint.matches(request.host_pin) {
            return Err(RemoteError::HostIdentityMismatch);
        }
        let workspace = self
            .workspaces
            .get(request.workspace_id)
            .ok_or(RemoteError::Unauthorized)?;
        let presented: [u8; 32] = Sha256::digest(request.token.as_bytes()).into();
        if !ct_eq(&workspace.token_hash, &presented) {
            return Err(RemoteError::Unauthorized);
        }
        if let Some((session_id, last_epoch)) = resume {
            let existing = self
                .sessions
                .get(session_id)
                .ok_or(RemoteError::UnknownSession)?;
            if &existing.workspace_id != request.workspace_id {
                return Err(RemoteError::UnknownSession);
            }
            if existing.closed || existing.epoch != last_epoch {
                return Err(RemoteError::StaleSession {
                    expected: existing.epoch,
                    provided: last_epoch,
                });
            }
            let stale_ptys = existing.ptys.clone();
            let session = self
                .sessions
                .get_mut(session_id)
                .ok_or(RemoteError::UnknownSession)?;
            session.epoch = session.epoch.saturating_add(1);
            session.transfers.clear();
            session.ptys.clear();
            for pty_id in stale_ptys {
                self.ptys.remove(&pty_id);
            }
            return Ok(SessionTicket {
                workspace_id: request.workspace_id.clone(),
                session_id: session_id.clone(),
                epoch: session.epoch,
            });
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(RemoteError::LimitExceeded {
                limit: MAX_SESSIONS,
            });
        }
        let session_id = SessionId::new(format!("sess-{}", self.next_session))?;
        self.next_session = self.next_session.saturating_add(1);
        self.sessions.insert(
            session_id.clone(),
            SessionRecord {
                workspace_id: request.workspace_id.clone(),
                epoch: 1,
                ptys: Vec::new(),
                transfers: BTreeMap::new(),
                closed: false,
            },
        );
        Ok(SessionTicket {
            workspace_id: request.workspace_id.clone(),
            session_id,
            epoch: 1,
        })
    }

    /// Explicitly disconnect a session: kills its PTYs, aborts transfers,
    /// advances the epoch and fences the ticket.
    ///
    /// # Errors
    ///
    /// Returns stale/unknown session errors for invalid tickets.
    pub fn disconnect(&mut self, ticket: &SessionTicket) -> Result<(), RemoteError> {
        self.validate_ticket(ticket)?;
        let session = self
            .sessions
            .get_mut(&ticket.session_id)
            .ok_or(RemoteError::UnknownSession)?;
        let ptys = std::mem::take(&mut session.ptys);
        session.transfers.clear();
        session.epoch = session.epoch.saturating_add(1);
        session.closed = true;
        for pty_id in ptys {
            self.ptys.remove(&pty_id);
        }
        Ok(())
    }

    /// Resolve and read a workspace file.
    ///
    /// # Errors
    ///
    /// Returns authorization, path, size and I/O errors.
    pub fn read_file(
        &mut self,
        ticket: &SessionTicket,
        relative_path: &str,
    ) -> Result<FileContent, RemoteError> {
        let workspace = self.validate_ticket(ticket)?;
        let root = self.root_for(&workspace)?;
        let resolved = resolve_existing(&root, relative_path)?;
        let metadata = fs::symlink_metadata(&resolved).map_err(|_| RemoteError::NotFound)?;
        if metadata.file_type().is_symlink() {
            return Err(RemoteError::PathEscape);
        }
        if !metadata.is_file() {
            return Err(RemoteError::NotFound);
        }
        if metadata.len() > MAX_FILE_BYTES as u64 {
            return Err(RemoteError::LimitExceeded {
                limit: MAX_FILE_BYTES,
            });
        }
        let mut bytes = Vec::new();
        File::open(&resolved)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(io)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(RemoteError::LimitExceeded {
                limit: MAX_FILE_BYTES,
            });
        }
        let revision = self.current_revision(&workspace, relative_path, &resolved)?;
        Ok(FileContent {
            revision: FileRevision {
                revision,
                digest: sha256(&bytes),
            },
            bytes,
        })
    }

    /// Current revision of a file that must exist.
    ///
    /// # Errors
    ///
    /// Returns authorization and path errors.
    pub fn file_revision(
        &mut self,
        ticket: &SessionTicket,
        relative_path: &str,
    ) -> Result<FileRevision, RemoteError> {
        let workspace = self.validate_ticket(ticket)?;
        let root = self.root_for(&workspace)?;
        let resolved = resolve_existing(&root, relative_path)?;
        let metadata = fs::symlink_metadata(&resolved).map_err(|_| RemoteError::NotFound)?;
        if metadata.file_type().is_symlink() {
            return Err(RemoteError::PathEscape);
        }
        if !metadata.is_file() {
            return Err(RemoteError::NotFound);
        }
        let bytes = fs::read(&resolved).map_err(io)?;
        let revision = self.current_revision(&workspace, relative_path, &resolved)?;
        Ok(FileRevision {
            revision,
            digest: sha256(&bytes),
        })
    }

    /// Atomically write a workspace file using compare-and-swap on
    /// `expected_revision` (0 means the file must not exist).
    ///
    /// # Errors
    ///
    /// Returns revision conflicts, path escapes, size limits and I/O errors.
    pub fn write_file(
        &mut self,
        ticket: &SessionTicket,
        relative_path: &str,
        expected_revision: u64,
        bytes: &[u8],
    ) -> Result<FileRevision, RemoteError> {
        let workspace = self.validate_ticket(ticket)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(RemoteError::LimitExceeded {
                limit: MAX_FILE_BYTES,
            });
        }
        let root = self.root_for(&workspace)?;
        let resolved = resolve_for_write(&root, relative_path)?;
        let current = self.current_revision(&workspace, relative_path, &resolved)?;
        if current != expected_revision {
            return Err(RemoteError::RevisionConflict {
                expected: expected_revision,
                actual: current,
            });
        }
        atomic_write(&resolved, bytes)?;
        let revision = current.saturating_add(1);
        self.revisions
            .entry(workspace)
            .or_default()
            .insert(relative_path.to_owned(), revision);
        Ok(FileRevision {
            revision,
            digest: sha256(bytes),
        })
    }

    /// Begin a bounded chunked transfer. Nothing is written until
    /// [`RemoteDaemon::finish_transfer`] verifies size, digest and revision.
    ///
    /// # Errors
    ///
    /// Returns path, revision, digest, bounds and session errors.
    pub fn begin_transfer(
        &mut self,
        ticket: &SessionTicket,
        relative_path: &str,
        expected_revision: u64,
        total_size: usize,
        expected_digest_hex: &str,
    ) -> Result<TransferInfo, RemoteError> {
        let workspace = self.validate_ticket(ticket)?;
        if total_size > MAX_FILE_BYTES {
            return Err(RemoteError::LimitExceeded {
                limit: MAX_FILE_BYTES,
            });
        }
        let digest_bytes =
            decode_hex(expected_digest_hex).ok_or(RemoteError::InvalidInput { field: "digest" })?;
        let digest: [u8; 32] = digest_bytes
            .try_into()
            .map_err(|_| RemoteError::InvalidInput { field: "digest" })?;
        let root = self.root_for(&workspace)?;
        let _resolved = resolve_for_write(&root, relative_path)?;
        let current = self.current_revision(&workspace, relative_path, &_resolved)?;
        if current != expected_revision {
            return Err(RemoteError::RevisionConflict {
                expected: expected_revision,
                actual: current,
            });
        }
        let session = self
            .sessions
            .get_mut(&ticket.session_id)
            .ok_or(RemoteError::UnknownSession)?;
        if session.transfers.len() >= MAX_TRANSFERS_PER_SESSION {
            return Err(RemoteError::LimitExceeded {
                limit: MAX_TRANSFERS_PER_SESSION,
            });
        }
        let transfer_id = format!("xfer-{}", self.next_transfer);
        self.next_transfer = self.next_transfer.saturating_add(1);
        session.transfers.insert(
            transfer_id.clone(),
            Transfer {
                path: relative_path.to_owned(),
                expected_revision,
                total_size,
                digest,
                bytes: Vec::new(),
                cancelled: false,
            },
        );
        Ok(TransferInfo {
            transfer_id,
            total_size,
            received: 0,
        })
    }

    /// Append one chunk to a transfer.
    ///
    /// # Errors
    ///
    /// Returns limits, cancellation, missing-transfer and size errors.
    pub fn append_chunk(
        &mut self,
        ticket: &SessionTicket,
        transfer_id: &str,
        chunk: &[u8],
    ) -> Result<TransferInfo, RemoteError> {
        self.validate_ticket(ticket)?;
        if chunk.is_empty() || chunk.len() > MAX_CHUNK_BYTES {
            return Err(RemoteError::InvalidInput { field: "chunk" });
        }
        let session = self
            .sessions
            .get_mut(&ticket.session_id)
            .ok_or(RemoteError::UnknownSession)?;
        let transfer = session
            .transfers
            .get_mut(transfer_id)
            .ok_or(RemoteError::NotFound)?;
        if transfer.cancelled {
            return Err(RemoteError::Cancelled);
        }
        if transfer.bytes.len() + chunk.len() > transfer.total_size {
            return Err(RemoteError::LimitExceeded {
                limit: transfer.total_size,
            });
        }
        transfer.bytes.extend_from_slice(chunk);
        Ok(TransferInfo {
            transfer_id: transfer_id.to_owned(),
            total_size: transfer.total_size,
            received: transfer.bytes.len(),
        })
    }

    /// Cancel an in-flight transfer and drop its buffered bytes.
    ///
    /// # Errors
    ///
    /// Returns session or not-found errors.
    pub fn cancel_transfer(
        &mut self,
        ticket: &SessionTicket,
        transfer_id: &str,
    ) -> Result<(), RemoteError> {
        self.validate_ticket(ticket)?;
        let session = self
            .sessions
            .get_mut(&ticket.session_id)
            .ok_or(RemoteError::UnknownSession)?;
        let transfer = session
            .transfers
            .get_mut(transfer_id)
            .ok_or(RemoteError::NotFound)?;
        transfer.cancelled = true;
        transfer.bytes.clear();
        Ok(())
    }

    /// Finish a transfer: verify declared size and digest, recheck the file
    /// revision and atomically replace the file. On any failure the transfer
    /// is discarded and the existing file is unchanged.
    ///
    /// # Errors
    ///
    /// Returns digest mismatch, revision conflicts, cancellation and I/O
    /// errors.
    pub fn finish_transfer(
        &mut self,
        ticket: &SessionTicket,
        transfer_id: &str,
    ) -> Result<FileRevision, RemoteError> {
        let workspace = self.validate_ticket(ticket)?;
        let session = self
            .sessions
            .get_mut(&ticket.session_id)
            .ok_or(RemoteError::UnknownSession)?;
        let transfer = session
            .transfers
            .remove(transfer_id)
            .ok_or(RemoteError::NotFound)?;
        if transfer.cancelled {
            return Err(RemoteError::Cancelled);
        }
        if transfer.bytes.len() != transfer.total_size {
            return Err(RemoteError::InvalidInput {
                field: "transfer_size",
            });
        }
        if !ct_eq(&sha256(&transfer.bytes), &transfer.digest) {
            return Err(RemoteError::DigestMismatch);
        }
        let root = self.root_for(&workspace)?;
        let resolved = resolve_for_write(&root, &transfer.path)?;
        let current = self.current_revision(&workspace, &transfer.path, &resolved)?;
        if current != transfer.expected_revision {
            return Err(RemoteError::RevisionConflict {
                expected: transfer.expected_revision,
                actual: current,
            });
        }
        atomic_write(&resolved, &transfer.bytes)?;
        let revision = current.saturating_add(1);
        self.revisions
            .entry(workspace)
            .or_default()
            .insert(transfer.path.clone(), revision);
        Ok(FileRevision {
            revision,
            digest: transfer.digest,
        })
    }

    /// Spawn an argv-only remote PTY child process for the session. The child
    /// is bounded by [`MAX_PTYS_PER_SESSION`], receives null stdio and is
    /// tracked for cleanup.
    ///
    /// # Errors
    ///
    /// Returns validation, session, limit and spawn errors.
    pub fn open_pty(
        &mut self,
        ticket: &SessionTicket,
        program: &str,
        args: &[String],
    ) -> Result<PtyInfo, RemoteError> {
        self.validate_ticket(ticket)?;
        if program.is_empty()
            || program.len() > MAX_PATH_BYTES
            || program.chars().any(|c| c == '\0' || c.is_control())
        {
            return Err(RemoteError::InvalidInput { field: "program" });
        }
        if args.len() + 1 > MAX_ARGV {
            return Err(RemoteError::LimitExceeded { limit: MAX_ARGV });
        }
        for arg in args {
            if arg.len() > MAX_ARG_BYTES || arg.chars().any(char::is_control) {
                return Err(RemoteError::InvalidInput { field: "argument" });
            }
        }
        let session = self
            .sessions
            .get(&ticket.session_id)
            .ok_or(RemoteError::UnknownSession)?;
        if session.ptys.len() >= MAX_PTYS_PER_SESSION {
            return Err(RemoteError::LimitExceeded {
                limit: MAX_PTYS_PER_SESSION,
            });
        }
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(io)?;
        let pid = child.id();
        let pty_id = format!("pty-{}", self.next_pty);
        self.next_pty = self.next_pty.saturating_add(1);
        let session_id = ticket.session_id.clone();
        if let Some(session) = self.sessions.get_mut(&session_id) {
            session.ptys.push(pty_id.clone());
        }
        self.ptys.insert(
            pty_id.clone(),
            PtyEntry {
                session_id: session_id.clone(),
                child,
            },
        );
        Ok(PtyInfo {
            pty_id,
            session_id,
            pid,
        })
    }

    /// Close a session's PTY, killing and reaping the process.
    ///
    /// # Errors
    ///
    /// Returns stale session or not-found errors.
    pub fn close_pty(&mut self, ticket: &SessionTicket, pty_id: &str) -> Result<(), RemoteError> {
        self.validate_ticket(ticket)?;
        let entry = self.ptys.get(pty_id).ok_or(RemoteError::NotFound)?;
        if entry.session_id != ticket.session_id {
            return Err(RemoteError::NotFound);
        }
        self.ptys.remove(pty_id);
        if let Some(session) = self.sessions.get_mut(&ticket.session_id) {
            session.ptys.retain(|id| id != pty_id);
        }
        Ok(())
    }

    /// Number of live PTYs owned by a session.
    #[must_use]
    pub fn pty_count(&self, ticket: &SessionTicket) -> usize {
        self.sessions
            .get(&ticket.session_id)
            .map_or(0, |session| session.ptys.len())
    }

    /// Number of in-flight transfers owned by a session.
    #[must_use]
    pub fn transfer_count(&self, ticket: &SessionTicket) -> usize {
        self.sessions
            .get(&ticket.session_id)
            .map_or(0, |session| session.transfers.len())
    }

    fn validate_ticket(&self, ticket: &SessionTicket) -> Result<WorkspaceId, RemoteError> {
        let session = self
            .sessions
            .get(&ticket.session_id)
            .ok_or(RemoteError::UnknownSession)?;
        if session.workspace_id != ticket.workspace_id {
            return Err(RemoteError::Unauthorized);
        }
        if session.closed || session.epoch != ticket.epoch {
            return Err(RemoteError::StaleSession {
                expected: session.epoch,
                provided: ticket.epoch,
            });
        }
        Ok(ticket.workspace_id.clone())
    }

    fn root_for(&self, workspace: &WorkspaceId) -> Result<PathBuf, RemoteError> {
        self.workspaces
            .get(workspace)
            .map(|entry| entry.root.clone())
            .ok_or(RemoteError::Unauthorized)
    }

    fn current_revision(
        &mut self,
        workspace: &WorkspaceId,
        relative_path: &str,
        resolved: &Path,
    ) -> Result<u64, RemoteError> {
        if let Some(revision) = self
            .revisions
            .get(workspace)
            .and_then(|map| map.get(relative_path))
        {
            return Ok(*revision);
        }
        let exists = match fs::symlink_metadata(resolved) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(RemoteError::PathEscape);
                }
                metadata.is_file()
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(RemoteError::Io),
        };
        let revision = u64::from(exists);
        if exists {
            self.revisions
                .entry(workspace.clone())
                .or_default()
                .insert(relative_path.to_owned(), revision);
        }
        Ok(revision)
    }
}

impl Drop for RemoteDaemon {
    fn drop(&mut self) {
        self.ptys.clear();
    }
}

fn validate_relative(relative_path: &str) -> Result<(), RemoteError> {
    if relative_path.is_empty()
        || relative_path.len() > MAX_PATH_BYTES
        || relative_path.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(RemoteError::InvalidInput { field: "path" });
    }
    let path = Path::new(relative_path);
    if path.is_absolute() {
        return Err(RemoteError::PathEscape);
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RemoteError::PathEscape);
            }
        }
    }
    Ok(())
}

fn resolve_existing(root: &Path, relative_path: &str) -> Result<PathBuf, RemoteError> {
    validate_relative(relative_path)?;
    let joined = root.join(relative_path);
    let canonical = fs::canonicalize(&joined).map_err(|_| RemoteError::NotFound)?;
    if !canonical.starts_with(root) {
        return Err(RemoteError::PathEscape);
    }
    Ok(canonical)
}

fn resolve_for_write(root: &Path, relative_path: &str) -> Result<PathBuf, RemoteError> {
    validate_relative(relative_path)?;
    let path = Path::new(relative_path);
    let file_name = path
        .file_name()
        .ok_or(RemoteError::InvalidInput { field: "path" })?;
    let parent_rel = path.parent().unwrap_or_else(|| Path::new(""));
    let parent = if parent_rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        let joined = root.join(parent_rel);
        let canonical = fs::canonicalize(&joined).map_err(|_| RemoteError::NotFound)?;
        if !canonical.starts_with(root) {
            return Err(RemoteError::PathEscape);
        }
        if !canonical.is_dir() {
            return Err(RemoteError::NotFound);
        }
        canonical
    };
    let target = parent.join(file_name);
    match fs::symlink_metadata(&target) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err(RemoteError::PathEscape);
            }
            if !metadata.is_file() {
                return Err(RemoteError::PathEscape);
            }
            let canonical = fs::canonicalize(&target).map_err(io)?;
            if !canonical.starts_with(root) {
                return Err(RemoteError::PathEscape);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(RemoteError::Io),
    }
    Ok(target)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), RemoteError> {
    let parent = path.parent().ok_or(RemoteError::Io)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(RemoteError::InvalidInput { field: "path" })?;
    let temp = parent.join(format!(".{name}.atto-tmp-{}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut file = File::create(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
        return Err(RemoteError::Io);
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 || value.len() > 128 {
        return None;
    }
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        output.push((high << 4) | low);
    }
    Some(output)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}
