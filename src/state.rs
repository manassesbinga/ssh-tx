use crate::policy::{
    validate_authorized_keys_path_lexical, validate_firewall_path_lexical,
    validate_sshd_path_lexical, SOCKET_PORT_DROPIN_LOGICAL,
};
use crate::protocol::{
    sha256_hex, ActivationMode, Change, ChangeAction, ErrorCode, Resource, TxState,
    MAX_HISTORY_FILES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub path: String,
    pub snapshot_name: String,
    pub present: bool,
    pub sha256: Option<String>,
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub tx_id: String,
    pub files: Vec<ManifestFile>,
    pub created_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct TargetRoots {
    pub etc_ssh_dir: PathBuf,
    pub systemd_socket_d_dir: PathBuf,
    pub fs_root: PathBuf,
}

impl TargetRoots {
    pub fn production() -> Self {
        Self {
            etc_ssh_dir: PathBuf::from(crate::protocol::ETC_SSH_DIR),
            systemd_socket_d_dir: PathBuf::from("/etc/systemd/system/ssh.socket.d"),
            fs_root: PathBuf::from("/"),
        }
    }

    pub fn from_etc_ssh_dir(etc_ssh_dir: PathBuf) -> Self {
        if etc_ssh_dir == Path::new(crate::protocol::ETC_SSH_DIR) {
            return Self::production();
        }
        let base = etc_ssh_dir.parent().unwrap_or_else(|| Path::new("."));
        Self {
            systemd_socket_d_dir: base.join("systemd_socket_d"),
            fs_root: base.join("fs_root"),
            etc_ssh_dir,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveTx {
    pub tx_id: String,
    pub state: TxState,
    pub apply_session_id: String,
    pub commit_token: String,
    pub timeout_seconds: u64,
    pub activation_mode: ActivationMode,
    pub service_unit: String,
    #[serde(default)]
    pub resource: Resource,
    #[serde(default)]
    pub socket_dropin_touched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryRecord {
    pub seq: u64,
    pub tx_id: String,
    pub state: TxState,
    pub service_health_ok: bool,
    pub ssh_access_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    pub finished_unix_ms: u128,
}

impl TxState {
    pub fn can_transition_to(self, next: TxState) -> bool {
        matches!(
            (self, next),
            (TxState::Idle, TxState::Preparing)
                | (TxState::Preparing, TxState::Idle)
                | (TxState::Preparing, TxState::SnapshotReady)
                | (TxState::SnapshotReady, TxState::Applying)
                | (TxState::SnapshotReady, TxState::RollingBack)
                | (TxState::Applying, TxState::PendingCommit)
                | (TxState::Applying, TxState::RollingBack)
                | (TxState::PendingCommit, TxState::Committed)
                | (TxState::PendingCommit, TxState::RollingBack)
                | (TxState::RollingBack, TxState::RolledBack)
                | (TxState::RollingBack, TxState::RollbackFailed)
                | (TxState::RollbackFailed, TxState::RecoveryRequired)
                | (TxState::Committed, TxState::Idle)
                | (TxState::RolledBack, TxState::Idle)
        )
    }
}

pub fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

pub fn validate_managed_path_lexical(path: &str) -> Result<(), ErrorCode> {
    if validate_sshd_path_lexical(path).is_ok()
        || path == SOCKET_PORT_DROPIN_LOGICAL
        || validate_authorized_keys_path_lexical(path).is_ok()
        || validate_firewall_path_lexical(path).is_ok()
    {
        Ok(())
    } else if path.as_bytes().contains(&0) {
        Err(ErrorCode::ProtocolInvalid)
    } else {
        Err(ErrorCode::PathForbidden)
    }
}

pub fn snapshot_name_for_path(path: &str) -> Result<String, ErrorCode> {
    if path == "/etc/ssh/sshd_config" {
        Ok("sshd_config".to_string())
    } else if validate_sshd_path_lexical(path).is_ok() {
        let name = path
            .strip_prefix("/etc/ssh/sshd_config.d/")
            .ok_or(ErrorCode::PathForbidden)?;
        Ok(format!("d__{name}"))
    } else if path == SOCKET_PORT_DROPIN_LOGICAL {
        Ok("systemd__99-ssh-tx-port.conf".to_string())
    } else if validate_firewall_path_lexical(path).is_ok() {
        // `/etc/nftables.d/10-web.nft` -> `fw__etc__nftables.d__10-web.nft` (unique, flat, no slashes).
        Ok(format!("fw{}", path.replace('/', "__")))
    } else {
        let user = validate_authorized_keys_path_lexical(path)?;
        Ok(format!("ak__{user}"))
    }
}

pub fn resolve_target_path(roots: &TargetRoots, logical_path: &str) -> Result<PathBuf, ErrorCode> {
    if logical_path == "/etc/ssh/sshd_config" {
        return Ok(roots.etc_ssh_dir.join("sshd_config"));
    }
    if validate_sshd_path_lexical(logical_path).is_ok() {
        let name = logical_path
            .strip_prefix("/etc/ssh/sshd_config.d/")
            .ok_or(ErrorCode::PathForbidden)?;
        return Ok(roots.etc_ssh_dir.join("sshd_config.d").join(name));
    }
    if logical_path == SOCKET_PORT_DROPIN_LOGICAL {
        return Ok(roots.systemd_socket_d_dir.join("99-ssh-tx-port.conf"));
    }
    if validate_firewall_path_lexical(logical_path).is_ok() {
        let rel = logical_path.trim_start_matches('/');
        return Ok(roots.fs_root.join(rel));
    }
    let user = validate_authorized_keys_path_lexical(logical_path)?;
    if user == "root" {
        Ok(roots
            .fs_root
            .join("root")
            .join(".ssh")
            .join("authorized_keys"))
    } else {
        Ok(roots
            .fs_root
            .join("home")
            .join(user)
            .join(".ssh")
            .join("authorized_keys"))
    }
}

pub fn target_path_in_root(etc_ssh_dir: &Path, logical_path: &str) -> Result<PathBuf, ErrorCode> {
    resolve_target_path(
        &TargetRoots::from_etc_ssh_dir(etc_ssh_dir.to_path_buf()),
        logical_path,
    )
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    let f = File::open(dir)?;
    f.sync_all()
}

#[cfg(not(unix))]
pub fn fsync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn apply_metadata(file: &File, mode: Option<u32>, owner: Option<(u32, u32)>) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    if let Some(m) = mode {
        let rc = unsafe { libc::fchmod(fd, m as libc::mode_t) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if unsafe { libc::geteuid() } == 0 {
        if let Some((uid, gid)) = owner {
            let rc = unsafe { libc::fchown(fd, uid as libc::uid_t, gid as libc::gid_t) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_temp_file(path: &Path, mode: Option<u32>) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode.unwrap_or(0o600))
        .open(path)
}

#[cfg(not(unix))]
fn create_temp_file(path: &Path, _mode: Option<u32>) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(not(unix))]
fn apply_metadata(_file: &File, _mode: Option<u32>, _owner: Option<(u32, u32)>) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn read_file_meta(meta: &fs::Metadata) -> (Option<u32>, Option<u32>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    (
        Some(meta.mode() & 0o7777),
        Some(meta.uid()),
        Some(meta.gid()),
    )
}

#[cfg(not(unix))]
fn read_file_meta(_meta: &fs::Metadata) -> (Option<u32>, Option<u32>, Option<u32>) {
    (Some(0o644), None, None)
}

/// `EROFS` (parent directory read-only, e.g. systemd `ProtectSystem=strict`) or `EBUSY`
/// (destination is a single-file bind mount, so it cannot be replaced by rename).
#[cfg(unix)]
fn needs_in_place_write(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EROFS) | Some(libc::EBUSY))
}

#[cfg(not(unix))]
fn needs_in_place_write(_e: &io::Error) -> bool {
    false
}

/// Durable in-place rewrite of an existing file (truncate + write + fsync). Used only when an
/// atomic rename is impossible; a crash mid-write is covered by the transaction snapshot and
/// the early-boot recovery unit.
fn in_place_write_durable(
    dest: &Path,
    content: &[u8],
    mode: Option<u32>,
    owner: Option<(u32, u32)>,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(dest)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "in-place write requires an existing regular file",
        ));
    }
    let mut file = OpenOptions::new().write(true).truncate(true).open(dest)?;
    file.write_all(content)?;
    apply_metadata(&file, mode, owner)?;
    file.sync_all()
}

pub fn atomic_write_durable(
    dest: &Path,
    content: &[u8],
    mode: Option<u32>,
    owner: Option<(u32, u32)>,
) -> io::Result<()> {
    match atomic_write_rename(dest, content, mode, owner) {
        Err(e) if needs_in_place_write(&e) && dest.is_file() => {
            in_place_write_durable(dest, content, mode, owner)
        }
        other => other,
    }
}

fn atomic_write_rename(
    dest: &Path,
    content: &[u8],
    mode: Option<u32>,
    owner: Option<(u32, u32)>,
) -> io::Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent dir"))?;
    fs::create_dir_all(parent)?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing file name"))?;
    let tmp = parent.join(format!(".{name}.ssh-tx.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut guard = TempFileGuard::new(tmp.clone());

    let mut file = create_temp_file(&tmp, mode)?;
    file.write_all(content)?;
    apply_metadata(&file, mode, owner)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp, dest)?;
    guard.disarm();
    fsync_dir(parent)?;
    Ok(())
}

pub fn write_active_tx(state_dir: &Path, tx: &ActiveTx) -> io::Result<()> {
    let bytes = serde_json::to_vec(tx)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    atomic_write_durable(
        &state_dir.join("active.tx"),
        &bytes,
        Some(0o600),
        Some((0, 0)),
    )
}

pub fn read_active_tx(state_dir: &Path) -> io::Result<Option<ActiveTx>> {
    let path = state_dir.join("active.tx");
    match fs::read(&path) {
        Ok(bytes) => {
            let parsed: ActiveTx = serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            Ok(Some(parsed))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn remove_active_tx(state_dir: &Path) -> io::Result<()> {
    let path = state_dir.join("active.tx");
    match fs::remove_file(&path) {
        Ok(()) => fsync_dir(state_dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn collect_sshd_files(etc_ssh_dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut entries = Vec::new();
    entries.push((
        "/etc/ssh/sshd_config".to_string(),
        etc_ssh_dir.join("sshd_config"),
    ));
    let dropin_dir = etc_ssh_dir.join("sshd_config.d");
    if dropin_dir.is_dir() {
        let mut names = Vec::new();
        for entry in fs::read_dir(&dropin_dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            if let Some(s) = fname.to_str() {
                let logical = format!("/etc/ssh/sshd_config.d/{s}");
                if validate_sshd_path_lexical(&logical).is_ok() {
                    let meta = fs::symlink_metadata(entry.path())?;
                    if meta.file_type().is_file() {
                        names.push((logical, entry.path()));
                    }
                }
            }
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        entries.extend(names);
    }
    Ok(entries)
}

pub fn estimate_snapshot_bytes(etc_ssh_dir: &Path) -> u64 {
    let mut total: u64 = 4096;
    if let Ok(files) = collect_sshd_files(etc_ssh_dir) {
        for (_, p) in files {
            if let Ok(meta) = fs::symlink_metadata(p) {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub fn create_and_verify_snapshot(
    state_dir: &Path,
    roots: &TargetRoots,
    tx_id: &str,
    resource: Resource,
    include_socket_dropin: bool,
    changes: &[Change],
) -> Result<Manifest, ErrorCode> {
    let tx_dir = state_dir.join("tx").join(tx_id);
    let files_dir = tx_dir.join("files");
    if fs::create_dir_all(&files_dir).is_err() {
        return Err(ErrorCode::SnapshotCorrupted);
    }

    let result = (|| -> Result<Manifest, ErrorCode> {
        let mut tracked_paths: BTreeSet<String> = BTreeSet::new();
        if resource == Resource::Sshd {
            let existing =
                collect_sshd_files(&roots.etc_ssh_dir).map_err(|_| ErrorCode::SnapshotCorrupted)?;
            for (logical, _) in existing {
                tracked_paths.insert(logical);
            }
            if include_socket_dropin {
                tracked_paths.insert(SOCKET_PORT_DROPIN_LOGICAL.to_string());
            }
        }
        for ch in changes {
            validate_managed_path_lexical(&ch.path)?;
            tracked_paths.insert(ch.path.clone());
        }

        let mut manifest_files = Vec::new();
        let mut created_files = Vec::new();

        for logical in tracked_paths {
            let target = resolve_target_path(roots, &logical)?;
            let snap_name = snapshot_name_for_path(&logical)?;
            match fs::symlink_metadata(&target) {
                Ok(meta) => {
                    if !meta.file_type().is_file() {
                        return Err(ErrorCode::SymlinkDetected);
                    }
                    let bytes = fs::read(&target).map_err(|_| ErrorCode::SnapshotCorrupted)?;
                    let sha = sha256_hex(&bytes);
                    let (mode, uid, gid) = read_file_meta(&meta);
                    atomic_write_durable(&files_dir.join(&snap_name), &bytes, Some(0o600), None)
                        .map_err(|_| ErrorCode::SnapshotCorrupted)?;
                    manifest_files.push(ManifestFile {
                        path: logical,
                        snapshot_name: snap_name,
                        present: true,
                        sha256: Some(sha),
                        mode,
                        uid,
                        gid,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if changes
                        .iter()
                        .any(|c| c.path == logical && c.action == ChangeAction::Write)
                    {
                        created_files.push(logical.clone());
                    }
                    manifest_files.push(ManifestFile {
                        path: logical,
                        snapshot_name: snap_name,
                        present: false,
                        sha256: None,
                        mode: None,
                        uid: None,
                        gid: None,
                    });
                }
                Err(_) => return Err(ErrorCode::SnapshotCorrupted),
            }
        }

        let manifest = Manifest {
            tx_id: tx_id.to_string(),
            files: manifest_files,
            created_files,
        };
        let manifest_bytes =
            serde_json::to_vec(&manifest).map_err(|_| ErrorCode::SnapshotCorrupted)?;
        atomic_write_durable(
            &tx_dir.join("manifest.json"),
            &manifest_bytes,
            Some(0o600),
            None,
        )
        .map_err(|_| ErrorCode::SnapshotCorrupted)?;
        let _ = fsync_dir(&tx_dir);

        verify_manifest_integrity(&tx_dir)?;
        Ok(manifest)
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(&tx_dir);
    }
    result
}

pub fn verify_manifest_integrity(tx_dir: &Path) -> Result<Manifest, ErrorCode> {
    let manifest_bytes =
        fs::read(tx_dir.join("manifest.json")).map_err(|_| ErrorCode::SnapshotCorrupted)?;
    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes).map_err(|_| ErrorCode::SnapshotCorrupted)?;
    let files_dir = tx_dir.join("files");

    for entry in &manifest.files {
        validate_managed_path_lexical(&entry.path)?;
        if entry.present {
            let expected_sha = entry
                .sha256
                .as_deref()
                .ok_or(ErrorCode::SnapshotCorrupted)?;
            let snap_bytes = fs::read(files_dir.join(&entry.snapshot_name))
                .map_err(|_| ErrorCode::SnapshotCorrupted)?;
            if sha256_hex(&snap_bytes) != expected_sha {
                return Err(ErrorCode::SnapshotCorrupted);
            }
        }
    }
    for created in &manifest.created_files {
        validate_managed_path_lexical(created)?;
    }
    Ok(manifest)
}

/// Restores managed files idempotently from `tx/<tx_id>/`; never deletes `tx/<tx_id>/`.
pub fn restore_from_manifest(
    tx_dir: &Path,
    roots: &TargetRoots,
    stop_after_first_file: bool,
) -> Result<(), ErrorCode> {
    let manifest = verify_manifest_integrity(tx_dir)?;
    let files_dir = tx_dir.join("files");
    let mut restored_count = 0usize;

    for entry in &manifest.files {
        if !entry.present {
            continue;
        }
        let target = resolve_target_path(roots, &entry.path)?;
        let snap_bytes = fs::read(files_dir.join(&entry.snapshot_name))
            .map_err(|_| ErrorCode::SnapshotCorrupted)?;
        let owner = match (entry.uid, entry.gid) {
            (Some(u), Some(g)) => Some((u, g)),
            _ => None,
        };
        atomic_write_durable(&target, &snap_bytes, entry.mode, owner)
            .map_err(|_| ErrorCode::HealthcheckFailed)?;
        restored_count += 1;
        if stop_after_first_file && restored_count == 1 {
            return Err(ErrorCode::HealthcheckFailed);
        }
    }

    for entry in &manifest.files {
        if entry.present {
            continue;
        }
        let target = resolve_target_path(roots, &entry.path)?;
        match fs::remove_file(&target) {
            Ok(()) => {
                if let Some(parent) = target.parent() {
                    let _ = fsync_dir(parent);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(ErrorCode::HealthcheckFailed),
        }
    }

    for created in &manifest.created_files {
        let target = resolve_target_path(roots, created)?;
        match fs::remove_file(&target) {
            Ok(()) => {
                if let Some(parent) = target.parent() {
                    let _ = fsync_dir(parent);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(ErrorCode::HealthcheckFailed),
        }
    }
    Ok(())
}

pub fn cleanup_tx_dir(state_dir: &Path, tx_id: &str) {
    let _ = fs::remove_dir_all(state_dir.join("tx").join(tx_id));
}

pub fn archive_to_history(state_dir: &Path, mut record: HistoryRecord) -> io::Result<()> {
    let hist_dir = state_dir.join("history");
    fs::create_dir_all(&hist_dir)?;

    let mut existing: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(&hist_dir)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            if let Some((seq_str, _)) = name.split_once('-') {
                if let Ok(seq) = seq_str.parse::<u64>() {
                    existing.push((seq, entry.path()));
                }
            }
        }
    }
    existing.sort_by_key(|(seq, _)| *seq);
    let next_seq = existing.last().map(|(s, _)| s + 1).unwrap_or(1);
    record.seq = next_seq;

    let file_name = format!("{next_seq:020}-{}.json", record.tx_id);
    let bytes = serde_json::to_vec(&record)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    atomic_write_durable(&hist_dir.join(file_name), &bytes, Some(0o600), None)?;

    while existing.len() + 1 > MAX_HISTORY_FILES {
        let (_, oldest) = existing.remove(0);
        let _ = fs::remove_file(oldest);
    }
    let _ = fsync_dir(&hist_dir);
    Ok(())
}

pub fn find_history(state_dir: &Path, tx_id: &str) -> Option<HistoryRecord> {
    let hist_dir = state_dir.join("history");
    let entries = fs::read_dir(hist_dir).ok()?;
    let suffix = format!("-{tx_id}.json");
    let mut best: Option<HistoryRecord> = None;
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.ends_with(&suffix) {
                if let Ok(bytes) = fs::read(entry.path()) {
                    if let Ok(rec) = serde_json::from_slice::<HistoryRecord>(&bytes) {
                        if best.as_ref().is_none_or(|b| rec.seq >= b.seq) {
                            best = Some(rec);
                        }
                    }
                }
            }
        }
    }
    best
}

// ---------------------------------------------------------------------------
// Firewall runtime snapshot (live ruleset captured before mutation)
// ---------------------------------------------------------------------------

pub const RUNTIME_SNAPSHOT_FILE: &str = "runtime.fw";

pub fn write_runtime_snapshot(state_dir: &Path, tx_id: &str, bytes: &[u8]) -> io::Result<()> {
    let tx_dir = state_dir.join("tx").join(tx_id);
    atomic_write_durable(
        &tx_dir.join(RUNTIME_SNAPSHOT_FILE),
        bytes,
        Some(0o600),
        None,
    )
}

pub fn read_runtime_snapshot(tx_dir: &Path) -> Option<Vec<u8>> {
    fs::read(tx_dir.join(RUNTIME_SNAPSHOT_FILE)).ok()
}

// ---------------------------------------------------------------------------
// Audit log (JSONL, append-only, size-rotated)
// ---------------------------------------------------------------------------

pub const AUDIT_FILE: &str = "audit.jsonl";
pub const AUDIT_ROTATE_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts_unix_ms: u128,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    pub ok: bool,
    pub state: TxState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
}

/// Appends one JSON line to `<state_dir>/audit.jsonl`, rotating to `audit.jsonl.1` past 5 MiB.
pub fn append_audit(state_dir: &Path, record: &AuditRecord) -> io::Result<()> {
    let path = state_dir.join(AUDIT_FILE);
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() >= AUDIT_ROTATE_BYTES {
            let _ = fs::rename(&path, state_dir.join(format!("{AUDIT_FILE}.1")));
        }
    }
    let mut line = serde_json::to_vec(record)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    line.push(b'\n');
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path)?;
    f.write_all(&line)?;
    f.sync_data()
}

/// Returns up to `limit` most recent audit records (oldest first).
pub fn read_audit_tail(state_dir: &Path, limit: usize) -> Vec<AuditRecord> {
    let mut out: Vec<AuditRecord> = Vec::new();
    for name in [format!("{AUDIT_FILE}.1"), AUDIT_FILE.to_string()] {
        if let Ok(content) = fs::read_to_string(state_dir.join(name)) {
            out.extend(
                content
                    .lines()
                    .filter_map(|l| serde_json::from_str::<AuditRecord>(l).ok()),
            );
        }
    }
    let skip = out.len().saturating_sub(limit);
    out.split_off(skip)
}

pub fn move_to_recovery(state_dir: &Path, active: &ActiveTx) {
    let tx_dir = state_dir.join("tx").join(&active.tx_id);
    let rec_root = state_dir.join("recovery");
    let _ = fs::create_dir_all(&rec_root);
    let rec_dir = rec_root.join(&active.tx_id);
    if tx_dir.exists() && !rec_dir.exists() {
        let _ = fs::rename(&tx_dir, &rec_dir);
        let _ = fsync_dir(&rec_root);
    }
    let mut req = active.clone();
    req.state = TxState::RecoveryRequired;
    let _ = write_active_tx(state_dir, &req);
}

#[derive(Debug)]
struct WatchdogInner {
    armed: Option<ArmedTx>,
    claimed_tx: Option<(String, ClaimWinner)>,
    shutdown: bool,
}

#[derive(Debug, Clone)]
struct ArmedTx {
    tx_id: String,
    deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimWinner {
    Client,
    Watchdog,
}

/// Coordinates 1 fixed watchdog thread (`CLOCK_MONOTONIC`) with strict mutual exclusion.
pub struct WatchdogCoordinator {
    shared: Arc<(Mutex<WatchdogInner>, Condvar)>,
    handle: Option<thread::JoinHandle<()>>,
}

impl WatchdogCoordinator {
    pub fn start<F>(on_timeout: F) -> Self
    where
        F: Fn(&str) + Send + 'static,
    {
        let shared = Arc::new((
            Mutex::new(WatchdogInner {
                armed: None,
                claimed_tx: None,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("ssh-tx-watchdog".to_string())
            .spawn(move || {
                let (lock, cv) = &*worker_shared;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if guard.shutdown {
                        break;
                    }
                    let Some(armed) = guard.armed.clone() else {
                        guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                        continue;
                    };
                    let now = Instant::now();
                    if now < armed.deadline {
                        let wait_for = armed.deadline.saturating_duration_since(now);
                        let (new_guard, _) = cv
                            .wait_timeout(guard, wait_for)
                            .unwrap_or_else(|e| e.into_inner());
                        guard = new_guard;
                        continue;
                    }
                    // Deadline reached: attempt terminal claim under the same mutex.
                    if let Some((ref id, _)) = guard.claimed_tx {
                        if id == &armed.tx_id {
                            guard.armed = None;
                            continue;
                        }
                    }
                    guard.armed = None;
                    guard.claimed_tx = Some((armed.tx_id.clone(), ClaimWinner::Watchdog));
                    drop(guard);
                    on_timeout(&armed.tx_id);
                    guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                }
            })
            .expect("spawn fixed watchdog thread");
        Self {
            shared,
            handle: Some(handle),
        }
    }

    pub fn arm(&self, tx_id: String, timeout: Duration) {
        let (lock, cv) = &*self.shared;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.claimed_tx = None;
        guard.armed = Some(ArmedTx {
            tx_id,
            deadline: Instant::now() + timeout,
        });
        cv.notify_all();
    }

    /// Returns `true` iff the client wins the terminal transition against the watchdog.
    pub fn try_claim_client(&self, tx_id: &str) -> bool {
        let (lock, cv) = &*self.shared;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let is_armed_for_tx = guard.armed.as_ref().is_some_and(|a| a.tx_id == tx_id);
        if !is_armed_for_tx {
            return false;
        }
        if let Some((ref id, _)) = guard.claimed_tx {
            if id == tx_id {
                return false;
            }
        }
        guard.armed = None;
        guard.claimed_tx = Some((tx_id.to_string(), ClaimWinner::Client));
        cv.notify_all();
        true
    }

    pub fn is_armed_for(&self, tx_id: &str) -> bool {
        let (lock, _) = &*self.shared;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.armed.as_ref().is_some_and(|a| a.tx_id == tx_id)
    }

    pub fn disarm(&self) {
        let (lock, cv) = &*self.shared;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.armed = None;
        cv.notify_all();
    }
}

impl Drop for WatchdogCoordinator {
    fn drop(&mut self) {
        let (lock, cv) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            guard.shutdown = true;
            guard.armed = None;
            cv.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
