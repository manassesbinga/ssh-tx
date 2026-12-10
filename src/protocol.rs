use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::io::{self, Read, Write};
use std::time::Instant;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_REQUEST_BYTES: usize = 65_536;
pub const MAX_RESPONSE_BYTES: usize = 65_536;
pub const MAX_DECODED_CONTENT_BYTES: usize = 32_768;
pub const SOCKET_IO_TIMEOUT_MS: u64 = 5_000;
/// How long the bridge waits for the guardian's reply: an apply may reload sshd, wait for
/// listeners, or load a firewall ruleset, which can take several seconds on a busy host.
pub const BRIDGE_REPLY_TIMEOUT_MS: u64 = 90_000;
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 45;
pub const MIN_TIMEOUT_SECONDS: u64 = 15;
pub const MAX_TIMEOUT_SECONDS: u64 = 120;
pub const MAX_CHANGES: usize = 16;
pub const MAX_HISTORY_FILES: usize = 20;
pub const MAX_AUDIT_LIMIT: u32 = 50;
pub const DEFAULT_AUDIT_LIMIT: u32 = 20;

pub const SOCKET_DIR: &str = "/run/ssh-tx";
pub const SOCKET_PATH: &str = "/run/ssh-tx/guardian.sock";
pub const BRIDGE_EXE_PATH: &str = "/usr/local/bin/ssh-tx-bridge";
pub const STATE_DIR: &str = "/var/lib/ssh-tx";
pub const ETC_SSH_DIR: &str = "/etc/ssh";

fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECONDS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    OriginalCommandForbidden,
    PayloadTooLarge,
    ProtocolInvalid,
    UnauthorizedPeer,
    PathForbidden,
    SymlinkDetected,
    TxLocked,
    PreconditionFailed,
    InsufficientDiskSpace,
    SnapshotCorrupted,
    ValidationFailed,
    HealthcheckFailed,
    CanarySameSession,
    InvalidCommitToken,
    TxNotPending,
    RecoveryRequired,
    HostKeyMismatch,
    SocketActivatedPortUnsupported,
    FirewallBackendConflict,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OriginalCommandForbidden => "ORIGINAL_COMMAND_FORBIDDEN",
            Self::PayloadTooLarge => "PAYLOAD_TOO_LARGE",
            Self::ProtocolInvalid => "PROTOCOL_INVALID",
            Self::UnauthorizedPeer => "UNAUTHORIZED_PEER",
            Self::PathForbidden => "PATH_FORBIDDEN",
            Self::SymlinkDetected => "SYMLINK_DETECTED",
            Self::TxLocked => "TX_LOCKED",
            Self::PreconditionFailed => "PRECONDITION_FAILED",
            Self::InsufficientDiskSpace => "INSUFFICIENT_DISK_SPACE",
            Self::SnapshotCorrupted => "SNAPSHOT_CORRUPTED",
            Self::ValidationFailed => "VALIDATION_FAILED",
            Self::HealthcheckFailed => "HEALTHCHECK_FAILED",
            Self::CanarySameSession => "CANARY_SAME_SESSION",
            Self::InvalidCommitToken => "INVALID_COMMIT_TOKEN",
            Self::TxNotPending => "TX_NOT_PENDING",
            Self::RecoveryRequired => "RECOVERY_REQUIRED",
            Self::HostKeyMismatch => "HOST_KEY_MISMATCH",
            Self::SocketActivatedPortUnsupported => "SOCKET_ACTIVATED_PORT_UNSUPPORTED",
            Self::FirewallBackendConflict => "FIREWALL_BACKEND_CONFLICT",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TxState {
    Idle,
    Preparing,
    SnapshotReady,
    Applying,
    PendingCommit,
    RollingBack,
    Committed,
    RolledBack,
    RollbackFailed,
    RecoveryRequired,
}

impl TxState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Preparing => "PREPARING",
            Self::SnapshotReady => "SNAPSHOT_READY",
            Self::Applying => "APPLYING",
            Self::PendingCommit => "PENDING_COMMIT",
            Self::RollingBack => "ROLLING_BACK",
            Self::Committed => "COMMITTED",
            Self::RolledBack => "ROLLED_BACK",
            Self::RollbackFailed => "ROLLBACK_FAILED",
            Self::RecoveryRequired => "RECOVERY_REQUIRED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClientTxState {
    Idle,
    Preparing,
    SnapshotReady,
    Applying,
    PendingCommit,
    RollingBack,
    Committed,
    RolledBack,
    RollbackFailed,
    RecoveryRequired,
    UncertainPendingWatchdog,
}

impl From<TxState> for ClientTxState {
    fn from(s: TxState) -> Self {
        match s {
            TxState::Idle => Self::Idle,
            TxState::Preparing => Self::Preparing,
            TxState::SnapshotReady => Self::SnapshotReady,
            TxState::Applying => Self::Applying,
            TxState::PendingCommit => Self::PendingCommit,
            TxState::RollingBack => Self::RollingBack,
            TxState::Committed => Self::Committed,
            TxState::RolledBack => Self::RolledBack,
            TxState::RollbackFailed => Self::RollbackFailed,
            TxState::RecoveryRequired => Self::RecoveryRequired,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationMode {
    Socket,
    Service,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resource {
    #[default]
    Sshd,
    AuthorizedKeys,
    Firewall,
}

impl Resource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sshd => "sshd",
            Self::AuthorizedKeys => "authorized_keys",
            Self::Firewall => "firewall",
        }
    }

    /// Resources whose runtime service must be reloaded as part of the transaction.
    pub fn requires_reload(self) -> bool {
        matches!(self, Self::Sshd | Self::Firewall)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeAction {
    Write,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub path: String,
    pub action: ChangeAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Inspect {
        version: u32,
        resource: Resource,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_user: Option<String>,
    },
    Apply {
        version: u32,
        resource: Resource,
        tx_id: String,
        #[serde(default = "default_timeout")]
        timeout_seconds: u64,
        reload_service: bool,
        changes: Vec<Change>,
        /// Validate everything (paths, preconditions, syntax, lockout lint) without mutating the host.
        #[serde(default, skip_serializing_if = "is_false")]
        dry_run: bool,
        /// Free-form initiator tag recorded in the audit log (e.g. `cli`, `mcp`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initiator: Option<String>,
    },
    Commit {
        version: u32,
        tx_id: String,
        commit_token: String,
    },
    Rollback {
        version: u32,
        tx_id: String,
        commit_token: String,
    },
    Status {
        version: u32,
        tx_id: String,
    },
    Audit {
        version: u32,
        #[serde(default = "default_audit_limit")]
        limit: u32,
    },
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn default_audit_limit() -> u32 {
    DEFAULT_AUDIT_LIMIT
}

/// `[a-z0-9._-]{1,32}`
pub fn is_valid_initiator(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

impl Request {
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Inspect { .. } => "inspect",
            Self::Apply { .. } => "apply",
            Self::Commit { .. } => "commit",
            Self::Rollback { .. } => "rollback",
            Self::Status { .. } => "status",
            Self::Audit { .. } => "audit",
        }
    }

    pub fn tx_id(&self) -> Option<&str> {
        match self {
            Self::Inspect { .. } | Self::Audit { .. } => None,
            Self::Apply { tx_id, .. }
            | Self::Commit { tx_id, .. }
            | Self::Rollback { tx_id, .. }
            | Self::Status { tx_id, .. } => Some(tx_id),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorDetail {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectFile {
    pub path: String,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectData {
    pub activation_mode: ActivationMode,
    pub service_unit: String,
    pub config_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_ports: Option<Vec<u16>>,
    pub files: Vec<InspectFile>,
    /// Firewall backend in effect (`nftables`, `ufw`, `firewalld`) for `resource: firewall`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyData {
    pub commit_token: String,
    pub deadline_monotonic_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    pub state: TxState,
    pub service_health_ok: bool,
    pub ssh_access_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
}

impl Response {
    pub fn err(
        op: Option<&str>,
        tx_id: Option<String>,
        state: TxState,
        service_health_ok: bool,
        code: ErrorCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            ok: false,
            op: op.map(str::to_string),
            tx_id,
            state,
            service_health_ok,
            ssh_access_verified: false,
            data: None,
            error: Some(ErrorDetail {
                code,
                message: message.into(),
            }),
        }
    }

    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"version":1,"ok":false,"state":"IDLE","service_health_ok":false,"ssh_access_verified":false,"error":{"code":"PROTOCOL_INVALID","message":"response serialization error"}}"#.to_string()
        })
    }
}

pub fn is_hex_lower(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    bytes_to_hex_lower(&digest)
}

pub fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn random_hex(byte_len: usize) -> Result<String, ErrorCode> {
    let mut buf = vec![0u8; byte_len];
    getrandom::getrandom(&mut buf).map_err(|_| ErrorCode::ProtocolInvalid)?;
    Ok(bytes_to_hex_lower(&buf))
}

fn validate_framed_line_bytes(mut buf: Vec<u8>, max_bytes: usize) -> Result<String, ErrorCode> {
    if buf.len() > max_bytes {
        return Err(ErrorCode::PayloadTooLarge);
    }
    if buf.is_empty() || !buf.ends_with(b"\n") {
        return Err(ErrorCode::ProtocolInvalid);
    }
    if buf.contains(&0) {
        return Err(ErrorCode::ProtocolInvalid);
    }
    // Reject embedded newlines before the terminating newline.
    if buf[..buf.len() - 1].contains(&b'\n') {
        return Err(ErrorCode::ProtocolInvalid);
    }
    buf.pop();
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    String::from_utf8(buf).map_err(|_| ErrorCode::ProtocolInvalid)
}

/// Reads at most `max_bytes + 1` bytes and requires exactly one `\n`-terminated UTF-8 line without NULs.
pub fn read_framed_line<R: Read>(reader: R, max_bytes: usize) -> Result<String, ErrorCode> {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    if reader
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Err(ErrorCode::ProtocolInvalid);
    }
    validate_framed_line_bytes(buf, max_bytes)
}

/// Reads a single `\n`-terminated line up to `max_bytes` while enforcing a total wall deadline against slow-drip stalls.
pub fn read_framed_line_deadline<R: Read>(
    mut reader: R,
    max_bytes: usize,
    deadline: Instant,
) -> Result<String, ErrorCode> {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let mut chunk = [0u8; 4096];
    loop {
        if Instant::now() > deadline {
            return Err(ErrorCode::ProtocolInvalid);
        }
        let max_read = (max_bytes + 1).saturating_sub(buf.len());
        if max_read == 0 {
            break;
        }
        let to_read = max_read.min(chunk.len());
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > max_bytes {
                    return Err(ErrorCode::PayloadTooLarge);
                }
                if chunk[..n].contains(&b'\n') {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ErrorCode::ProtocolInvalid),
        }
    }
    validate_framed_line_bytes(buf, max_bytes)
}

pub fn write_framed_line<W: Write>(
    writer: &mut W,
    json_line: &str,
    max_bytes: usize,
) -> io::Result<()> {
    let bytes = json_line.as_bytes();
    if bytes.len() + 1 > max_bytes || bytes.contains(&b'\n') || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "response exceeds frame constraints",
        ));
    }
    writer.write_all(bytes)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

pub fn parse_and_validate_request(line: &str) -> Result<Request, ErrorCode> {
    if line.as_bytes().contains(&0) {
        return Err(ErrorCode::ProtocolInvalid);
    }
    let req: Request = serde_json::from_str(line).map_err(|_| ErrorCode::ProtocolInvalid)?;
    match &req {
        Request::Inspect {
            version,
            resource,
            target_user,
        } => {
            if *version != PROTOCOL_VERSION {
                return Err(ErrorCode::ProtocolInvalid);
            }
            match resource {
                Resource::Sshd => {
                    if target_user.is_some() {
                        return Err(ErrorCode::ProtocolInvalid);
                    }
                }
                Resource::AuthorizedKeys => {
                    if let Some(u) = target_user {
                        if !crate::policy::is_valid_posix_username(u) {
                            return Err(ErrorCode::ProtocolInvalid);
                        }
                    }
                }
                Resource::Firewall => {
                    if target_user.is_some() {
                        return Err(ErrorCode::ProtocolInvalid);
                    }
                }
            }
        }
        Request::Audit { version, limit } => {
            if *version != PROTOCOL_VERSION || *limit == 0 || *limit > MAX_AUDIT_LIMIT {
                return Err(ErrorCode::ProtocolInvalid);
            }
        }
        Request::Apply {
            version,
            resource,
            tx_id,
            timeout_seconds,
            reload_service,
            changes,
            initiator,
            ..
        } => {
            if let Some(init) = initiator {
                if !is_valid_initiator(init) {
                    return Err(ErrorCode::ProtocolInvalid);
                }
            }
            if *version != PROTOCOL_VERSION
                || !is_hex_lower(tx_id, 32)
                || (resource.requires_reload() && !*reload_service)
                || !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(timeout_seconds)
                || changes.is_empty()
                || changes.len() > MAX_CHANGES
            {
                return Err(ErrorCode::ProtocolInvalid);
            }
            let mut seen_paths = HashSet::with_capacity(changes.len());
            for ch in changes {
                if !seen_paths.insert(ch.path.as_str()) {
                    return Err(ErrorCode::ProtocolInvalid);
                }
                if *resource == Resource::AuthorizedKeys && ch.action != ChangeAction::Write {
                    return Err(ErrorCode::ProtocolInvalid);
                }
                if let Some(expected) = &ch.expected_sha256 {
                    if !is_hex_lower(expected, 64) {
                        return Err(ErrorCode::ProtocolInvalid);
                    }
                }
                match ch.action {
                    ChangeAction::Write => {
                        let Some(b64) = &ch.content_base64 else {
                            return Err(ErrorCode::ProtocolInvalid);
                        };
                        if b64.is_empty() {
                            return Err(ErrorCode::ProtocolInvalid);
                        }
                        let decoded = BASE64
                            .decode(b64.as_bytes())
                            .map_err(|_| ErrorCode::ProtocolInvalid)?;
                        if decoded.len() > MAX_DECODED_CONTENT_BYTES || decoded.contains(&0) {
                            return Err(ErrorCode::ProtocolInvalid);
                        }
                        if std::str::from_utf8(&decoded).is_err() {
                            return Err(ErrorCode::ProtocolInvalid);
                        }
                    }
                    ChangeAction::Delete => {
                        if ch.content_base64.is_some() {
                            return Err(ErrorCode::ProtocolInvalid);
                        }
                    }
                }
            }
        }
        Request::Commit {
            version,
            tx_id,
            commit_token,
        }
        | Request::Rollback {
            version,
            tx_id,
            commit_token,
        } => {
            if *version != PROTOCOL_VERSION
                || !is_hex_lower(tx_id, 32)
                || !is_hex_lower(commit_token, 64)
            {
                return Err(ErrorCode::ProtocolInvalid);
            }
        }
        Request::Status { version, tx_id } => {
            if *version != PROTOCOL_VERSION || !is_hex_lower(tx_id, 32) {
                return Err(ErrorCode::ProtocolInvalid);
            }
        }
    }
    Ok(req)
}

pub fn decode_change_content(change: &Change) -> Result<Option<Vec<u8>>, ErrorCode> {
    match change.action {
        ChangeAction::Write => {
            let b64 = change
                .content_base64
                .as_deref()
                .ok_or(ErrorCode::ProtocolInvalid)?;
            let bytes = BASE64
                .decode(b64.as_bytes())
                .map_err(|_| ErrorCode::ProtocolInvalid)?;
            if bytes.len() > MAX_DECODED_CONTENT_BYTES || bytes.contains(&0) {
                return Err(ErrorCode::ProtocolInvalid);
            }
            Ok(Some(bytes))
        }
        ChangeAction::Delete => Ok(None),
    }
}
