use crate::policy::{
    render_socket_port_dropin, validate_authorized_keys_content,
    validate_authorized_keys_path_lexical, validate_sshd_path_lexical, SOCKET_PORT_DROPIN_LOGICAL,
};
use crate::protocol::{
    constant_time_eq, decode_change_content, random_hex, sha256_hex, ActivationMode, ApplyData,
    Change, ChangeAction, ErrorCode, ErrorDetail, InspectData, Request, Resource, Response,
    TxState,
};
use crate::state::{
    archive_to_history, atomic_write_durable, cleanup_tx_dir, create_and_verify_snapshot,
    estimate_snapshot_bytes, find_history, fsync_dir, move_to_recovery, now_unix_ms,
    read_active_tx, remove_active_tx, resolve_target_path, restore_from_manifest,
    verify_manifest_integrity, write_active_tx, ActiveTx, HistoryRecord, TargetRoots,
    WatchdogCoordinator,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub trait LockGuard: Send {}

pub trait SystemOps: Send + Sync + 'static {
    fn try_acquire_lock(&self, lock_path: &Path) -> Result<Box<dyn LockGuard>, ErrorCode>;
    fn validate_path_fs(&self, roots: &TargetRoots, logical_path: &str) -> Result<(), ErrorCode>;
    fn lookup_user_owner(&self, username: &str) -> Result<(u32, u32), ErrorCode>;
    fn check_disk_space(&self, state_dir: &Path, snapshot_bytes: u64) -> Result<(), ErrorCode>;
    fn detect_activation_mode(&self) -> (ActivationMode, String);
    fn effective_ports(&self) -> Vec<u16>;
    fn sshd_test(&self) -> bool;
    fn reload_and_verify(
        &self,
        mode: ActivationMode,
        unit: &str,
        socket_dropin_changed: bool,
        allow_restart_fallback: bool,
    ) -> bool;
    fn inspect_sshd(&self, roots: &TargetRoots) -> io::Result<InspectData>;
    fn inspect_authorized_keys(
        &self,
        roots: &TargetRoots,
        target_user: &str,
    ) -> Result<InspectData, ErrorCode>;
}

struct ExistingFileState {
    bytes: Option<Vec<u8>>,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
}

struct PreparedChange {
    change: Change,
    new_bytes: Option<Vec<u8>>,
    mode: Option<u32>,
    owner: Option<(u32, u32)>,
}

#[cfg(unix)]
fn extract_unix_meta(meta: &fs::Metadata) -> (Option<u32>, Option<u32>, Option<u32>) {
    use std::os::unix::fs::MetadataExt;
    (
        Some(meta.mode() & 0o7777),
        Some(meta.uid()),
        Some(meta.gid()),
    )
}

#[cfg(not(unix))]
fn extract_unix_meta(_meta: &fs::Metadata) -> (Option<u32>, Option<u32>, Option<u32>) {
    (Some(0o644), None, None)
}

fn read_existing_file_state(
    roots: &TargetRoots,
    logical_path: &str,
) -> Result<ExistingFileState, ErrorCode> {
    let target = resolve_target_path(roots, logical_path)?;
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ErrorCode::SymlinkDetected);
            }
            if !meta.file_type().is_file() {
                return Err(ErrorCode::PathForbidden);
            }
            let bytes = fs::read(&target).map_err(|_| ErrorCode::PathForbidden)?;
            let (mode, uid, gid) = extract_unix_meta(&meta);
            Ok(ExistingFileState {
                bytes: Some(bytes),
                mode,
                uid,
                gid,
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ExistingFileState {
            bytes: None,
            mode: None,
            uid: None,
            gid: None,
        }),
        Err(_) => Err(ErrorCode::PathForbidden),
    }
}

fn verify_expected_sha(
    current_bytes: Option<&[u8]>,
    expected: Option<&str>,
) -> Result<(), ErrorCode> {
    match (current_bytes, expected) {
        (Some(bytes), Some(exp)) => {
            if sha256_hex(bytes) == exp {
                Ok(())
            } else {
                Err(ErrorCode::PreconditionFailed)
            }
        }
        (None, None) => Ok(()),
        _ => Err(ErrorCode::PreconditionFailed),
    }
}

#[cfg(unix)]
fn ensure_dot_ssh_dir(target_file: &Path, owner: Option<(u32, u32)>) -> io::Result<()> {
    let Some(parent) = target_file.parent() else {
        return Ok(());
    };
    if parent.exists() {
        return Ok(());
    }
    fs::create_dir_all(parent)?;
    let c_dir = std::ffi::CString::new(parent.to_string_lossy().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if unsafe { libc::geteuid() } == 0 {
        if let Some((uid, gid)) = owner {
            if unsafe { libc::chown(c_dir.as_ptr(), uid, gid) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    if unsafe { libc::chmod(c_dir.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if let Some(grand) = parent.parent() {
        let _ = fsync_dir(grand);
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_dot_ssh_dir(target_file: &Path, _owner: Option<(u32, u32)>) -> io::Result<()> {
    if let Some(parent) = target_file.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

pub struct GuardianEngine<S: SystemOps> {
    pub state_dir: PathBuf,
    pub roots: TargetRoots,
    pub ops: S,
    pub active_lock: Option<Box<dyn LockGuard>>,
    pub watchdog: Option<Arc<WatchdogCoordinator>>,
    pub timeout_override_ms: Option<u64>,
    pub fault_corrupt_snapshot: bool,
    pub fault_commit_delay_ms: Option<u64>,
}

impl<S: SystemOps> GuardianEngine<S> {
    pub fn new(state_dir: PathBuf, etc_ssh_dir: PathBuf, ops: S) -> Self {
        Self::new_with_roots(state_dir, TargetRoots::from_etc_ssh_dir(etc_ssh_dir), ops)
    }

    pub fn new_with_roots(state_dir: PathBuf, roots: TargetRoots, ops: S) -> Self {
        Self {
            state_dir,
            roots,
            ops,
            active_lock: None,
            watchdog: None,
            timeout_override_ms: None,
            fault_corrupt_snapshot: false,
            fault_commit_delay_ms: None,
        }
    }

    fn lock_path(&self) -> PathBuf {
        self.state_dir.join("lock")
    }

    pub fn attach_watchdog(shared: &Arc<Mutex<Self>>) {
        let wd_ref = Arc::clone(shared);
        let coordinator = Arc::new(WatchdogCoordinator::start(move |expired_tx_id| {
            let mut engine = wd_ref.lock().unwrap_or_else(|e| e.into_inner());
            engine.handle_watchdog_expiry(expired_tx_id);
        }));
        let mut engine = shared.lock().unwrap_or_else(|e| e.into_inner());
        engine.watchdog = Some(coordinator);
    }

    pub fn handle_watchdog_expiry(&mut self, expired_tx_id: &str) {
        if let Ok(Some(active)) = read_active_tx(&self.state_dir) {
            if active.tx_id == expired_tx_id && active.state == TxState::PendingCommit {
                let _ = self.execute_rollback(&active, None, false);
            }
        }
    }

    /// Executes recovery/rollback for an in-flight transaction.
    /// Boot recovery (`is_boot = true`) runs `Before=network-pre.target ssh.socket ssh.service sshd.service`
    /// and skips `systemctl reload` / socket listener verification.
    pub fn execute_rollback(
        &mut self,
        active: &ActiveTx,
        trigger_error: Option<ErrorCode>,
        is_boot: bool,
    ) -> (TxState, bool) {
        let mut rb_tx = active.clone();
        rb_tx.state = TxState::RollingBack;
        if write_active_tx(&self.state_dir, &rb_tx).is_err() {
            move_to_recovery(&self.state_dir, active);
            return (TxState::RecoveryRequired, false);
        }

        let stop_after_first = {
            #[cfg(feature = "fault-injection")]
            {
                std::env::var("SSH_TX_FAULT_KILL_ON_ROLLBACK").as_deref() == Ok("1")
            }
            #[cfg(not(feature = "fault-injection"))]
            {
                false
            }
        };

        let tx_dir = self.state_dir.join("tx").join(&active.tx_id);
        if restore_from_manifest(&tx_dir, &self.roots, stop_after_first).is_err() {
            #[cfg(feature = "fault-injection")]
            if stop_after_first {
                std::process::abort();
            }
            move_to_recovery(&self.state_dir, &rb_tx);
            return (TxState::RecoveryRequired, false);
        }

        if active.resource == Resource::Sshd {
            if !self.ops.sshd_test() {
                move_to_recovery(&self.state_dir, &rb_tx);
                return (TxState::RecoveryRequired, false);
            }

            if !is_boot
                && !self.ops.reload_and_verify(
                    active.activation_mode,
                    &active.service_unit,
                    active.socket_dropin_touched,
                    true,
                )
            {
                move_to_recovery(&self.state_dir, &rb_tx);
                return (TxState::RecoveryRequired, false);
            }
        }

        let mut done_tx = rb_tx;
        done_tx.state = TxState::RolledBack;
        let _ = write_active_tx(&self.state_dir, &done_tx);

        let _ = archive_to_history(
            &self.state_dir,
            HistoryRecord {
                seq: 0,
                tx_id: active.tx_id.clone(),
                state: TxState::RolledBack,
                service_health_ok: true,
                ssh_access_verified: false,
                error_code: trigger_error,
                finished_unix_ms: now_unix_ms(),
            },
        );
        cleanup_tx_dir(&self.state_dir, &active.tx_id);
        if let Err(e) = remove_active_tx(&self.state_dir) {
            eprintln!("warning: failed to remove active.tx after rollback: {e}");
        }
        self.active_lock = None;
        (TxState::RolledBack, true)
    }

    pub fn recover_existing_state(&mut self, is_boot: bool) -> Result<(), String> {
        let active_opt = match read_active_tx(&self.state_dir) {
            Ok(v) => v,
            Err(_) => {
                // Fail-closed: corrupted active.tx requires manual recovery.
                return Err("RECOVERY_REQUIRED".to_string());
            }
        };

        let Some(active) = active_opt else {
            return Ok(());
        };

        match active.state {
            TxState::RecoveryRequired | TxState::RollbackFailed => {
                if active.state == TxState::RollbackFailed {
                    move_to_recovery(&self.state_dir, &active);
                }
                Err("RECOVERY_REQUIRED".to_string())
            }
            TxState::Idle => {
                cleanup_tx_dir(&self.state_dir, &active.tx_id);
                let _ = remove_active_tx(&self.state_dir);
                self.active_lock = None;
                Ok(())
            }
            TxState::Committed | TxState::RolledBack => {
                if find_history(&self.state_dir, &active.tx_id).is_none() {
                    let _ = archive_to_history(
                        &self.state_dir,
                        HistoryRecord {
                            seq: 0,
                            tx_id: active.tx_id.clone(),
                            state: active.state,
                            service_health_ok: true,
                            ssh_access_verified: active.state == TxState::Committed,
                            error_code: None,
                            finished_unix_ms: now_unix_ms(),
                        },
                    );
                }
                cleanup_tx_dir(&self.state_dir, &active.tx_id);
                let _ = remove_active_tx(&self.state_dir);
                self.active_lock = None;
                Ok(())
            }
            TxState::Preparing => {
                cleanup_tx_dir(&self.state_dir, &active.tx_id);
                let _ = remove_active_tx(&self.state_dir);
                self.active_lock = None;
                Ok(())
            }
            TxState::SnapshotReady
            | TxState::Applying
            | TxState::PendingCommit
            | TxState::RollingBack => {
                let (final_state, _) = self.execute_rollback(&active, None, is_boot);
                if final_state == TxState::RecoveryRequired {
                    return Err("RECOVERY_REQUIRED".to_string());
                }
                Ok(())
            }
        }
    }

    pub fn handle_request(
        shared: &Arc<Mutex<Self>>,
        req: Request,
        peer_session_id: &str,
    ) -> Response {
        match req {
            Request::Inspect {
                resource,
                target_user,
                ..
            } => {
                let engine = shared.lock().unwrap_or_else(|e| e.into_inner());
                engine.handle_inspect(resource, target_user)
            }
            Request::Apply {
                resource,
                tx_id,
                timeout_seconds,
                changes,
                ..
            } => {
                let mut engine = shared.lock().unwrap_or_else(|e| e.into_inner());
                engine.handle_apply(resource, tx_id, timeout_seconds, changes, peer_session_id)
            }
            Request::Commit {
                tx_id,
                commit_token,
                ..
            } => Self::handle_commit(shared, tx_id, commit_token, peer_session_id),
            Request::Rollback {
                tx_id,
                commit_token,
                ..
            } => {
                let mut engine = shared.lock().unwrap_or_else(|e| e.into_inner());
                engine.handle_rollback(tx_id, commit_token)
            }
            Request::Status { tx_id, .. } => {
                let engine = shared.lock().unwrap_or_else(|e| e.into_inner());
                engine.handle_status(tx_id)
            }
        }
    }

    fn current_state_for_tx(&self, tx_id: &str) -> (TxState, bool, bool) {
        match read_active_tx(&self.state_dir) {
            Err(_) => return (TxState::RecoveryRequired, false, false),
            Ok(Some(active)) if active.tx_id == tx_id => {
                return (active.state, active.state == TxState::PendingCommit, false);
            }
            Ok(_) => {}
        }
        if let Some(rec) = find_history(&self.state_dir, tx_id) {
            return (rec.state, rec.service_health_ok, rec.ssh_access_verified);
        }
        if let Ok(Some(active)) = read_active_tx(&self.state_dir) {
            return (active.state, false, false);
        }
        (TxState::Idle, true, false)
    }

    fn handle_inspect(&self, resource: Resource, target_user: Option<String>) -> Response {
        let state = match read_active_tx(&self.state_dir) {
            Ok(Some(a)) => a.state,
            Ok(None) => TxState::Idle,
            Err(_) => TxState::RecoveryRequired,
        };
        let inspect_res = match resource {
            Resource::Sshd => self
                .ops
                .inspect_sshd(&self.roots)
                .map_err(|e| (ErrorCode::HealthcheckFailed, format!("inspect failed: {e}"))),
            Resource::AuthorizedKeys => {
                let user = target_user.as_deref().unwrap_or("sshtx");
                self.ops
                    .inspect_authorized_keys(&self.roots, user)
                    .map_err(|code| (code, format!("inspect authorized_keys failed for {user}")))
            }
        };
        match inspect_res {
            Ok(data) => {
                let valid = data.config_valid;
                Response {
                    version: 1,
                    ok: true,
                    op: Some("inspect".to_string()),
                    tx_id: None,
                    state,
                    service_health_ok: valid,
                    ssh_access_verified: false,
                    data: serde_json::to_value(data).ok(),
                    error: None,
                }
            }
            Err((code, msg)) => Response::err(Some("inspect"), None, state, false, code, msg),
        }
    }

    fn handle_apply(
        &mut self,
        resource: Resource,
        tx_id: String,
        timeout_seconds: u64,
        changes: Vec<Change>,
        peer_session_id: &str,
    ) -> Response {
        match read_active_tx(&self.state_dir) {
            Err(_) => {
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    TxState::RecoveryRequired,
                    false,
                    ErrorCode::RecoveryRequired,
                    "corrupted active.tx; manual recovery inspection required.",
                );
            }
            Ok(Some(active)) => {
                if matches!(
                    active.state,
                    TxState::RecoveryRequired | TxState::RollbackFailed
                ) {
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        TxState::RecoveryRequired,
                        false,
                        ErrorCode::RecoveryRequired,
                        "server requires manual recovery inspection.",
                    );
                }
                if matches!(active.state, TxState::Committed | TxState::RolledBack) {
                    if find_history(&self.state_dir, &active.tx_id).is_none() {
                        let _ = archive_to_history(
                            &self.state_dir,
                            HistoryRecord {
                                seq: 0,
                                tx_id: active.tx_id.clone(),
                                state: active.state,
                                service_health_ok: true,
                                ssh_access_verified: active.state == TxState::Committed,
                                error_code: None,
                                finished_unix_ms: now_unix_ms(),
                            },
                        );
                    }
                    cleanup_tx_dir(&self.state_dir, &active.tx_id);
                    if remove_active_tx(&self.state_dir).is_err() {
                        return Response::err(
                            Some("apply"),
                            Some(tx_id),
                            TxState::RecoveryRequired,
                            false,
                            ErrorCode::RecoveryRequired,
                            "stale active.tx could not be removed.",
                        );
                    }
                } else {
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        active.state,
                        false,
                        ErrorCode::TxLocked,
                        "another transaction is already active.",
                    );
                }
            }
            Ok(None) => {}
        }

        if find_history(&self.state_dir, &tx_id).is_some() {
            return Response::err(
                Some("apply"),
                Some(tx_id),
                TxState::Idle,
                false,
                ErrorCode::TxNotPending,
                "tx_id has already completed.",
            );
        }

        if self.active_lock.is_some() {
            return Response::err(
                Some("apply"),
                Some(tx_id),
                TxState::PendingCommit,
                false,
                ErrorCode::TxLocked,
                "transaction lock already held.",
            );
        }

        let lock = match self.ops.try_acquire_lock(&self.lock_path()) {
            Ok(l) => l,
            Err(code) => {
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    TxState::Idle,
                    false,
                    code,
                    "failed to acquire transaction lock.",
                );
            }
        };

        let (activation_mode, service_unit) = self.ops.detect_activation_mode();
        let mut prepared_modes: Vec<PreparedChange> = Vec::with_capacity(changes.len());

        for ch in &changes {
            let path_res = match resource {
                Resource::Sshd => validate_sshd_path_lexical(&ch.path),
                Resource::AuthorizedKeys => {
                    validate_authorized_keys_path_lexical(&ch.path).map(|_| ())
                }
            };
            if let Err(code) = path_res {
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    TxState::Idle,
                    false,
                    code,
                    format!("path rejected: {}", ch.path),
                );
            }
            if let Err(code) = self.ops.validate_path_fs(&self.roots, &ch.path) {
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    TxState::Idle,
                    false,
                    code,
                    format!("filesystem path validation failed: {}", ch.path),
                );
            }
            let existing = match read_existing_file_state(&self.roots, &ch.path) {
                Ok(v) => v,
                Err(code) => {
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        TxState::Idle,
                        false,
                        code,
                        format!("failed inspecting {}", ch.path),
                    );
                }
            };
            if let Err(code) =
                verify_expected_sha(existing.bytes.as_deref(), ch.expected_sha256.as_deref())
            {
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    TxState::Idle,
                    false,
                    code,
                    format!("precondition sha256 mismatch for {}", ch.path),
                );
            }
            let new_bytes = match decode_change_content(ch) {
                Ok(b) => b,
                Err(code) => {
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        TxState::Idle,
                        false,
                        code,
                        "invalid content_base64 payload",
                    );
                }
            };

            let (default_mode, owner) = if resource == Resource::AuthorizedKeys {
                if ch.action != ChangeAction::Write {
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        TxState::Idle,
                        false,
                        ErrorCode::ProtocolInvalid,
                        "authorized_keys only supports write action.",
                    );
                }
                let username = match validate_authorized_keys_path_lexical(&ch.path) {
                    Ok(u) => u,
                    Err(code) => {
                        return Response::err(
                            Some("apply"),
                            Some(tx_id),
                            TxState::Idle,
                            false,
                            code,
                            format!("path rejected: {}", ch.path),
                        );
                    }
                };
                let user_owner = match self.ops.lookup_user_owner(&username) {
                    Ok(o) => o,
                    Err(code) => {
                        return Response::err(
                            Some("apply"),
                            Some(tx_id),
                            TxState::Idle,
                            false,
                            code,
                            format!("unknown linux user '{username}' for {}", ch.path),
                        );
                    }
                };
                let content_str = match new_bytes
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                {
                    Some(s) => s,
                    None => {
                        return Response::err(
                            Some("apply"),
                            Some(tx_id),
                            TxState::Idle,
                            false,
                            ErrorCode::ValidationFailed,
                            "authorized_keys payload must be valid UTF-8.",
                        );
                    }
                };
                if let Err(code) =
                    validate_authorized_keys_content(content_str, username == "sshtx")
                {
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        TxState::Idle,
                        false,
                        code,
                        format!("invalid authorized_keys syntax or forced-command policy for {username}."),
                    );
                }
                (Some(0o600), Some(user_owner))
            } else {
                let owner = match (existing.uid, existing.gid) {
                    (Some(u), Some(g)) => Some((u, g)),
                    _ => {
                        #[cfg(unix)]
                        {
                            Some((0, 0))
                        }
                        #[cfg(not(unix))]
                        {
                            None
                        }
                    }
                };
                (Some(0o644), owner)
            };

            prepared_modes.push(PreparedChange {
                change: ch.clone(),
                new_bytes,
                mode: existing.mode.or(default_mode),
                owner,
            });
        }

        let include_socket_dropin =
            resource == Resource::Sshd && activation_mode == ActivationMode::Socket;
        if include_socket_dropin {
            if let Err(code) = self
                .ops
                .validate_path_fs(&self.roots, SOCKET_PORT_DROPIN_LOGICAL)
            {
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    TxState::Idle,
                    false,
                    code,
                    "filesystem path validation failed for ssh.socket drop-in.",
                );
            }
        }

        let est_bytes = estimate_snapshot_bytes(&self.roots.etc_ssh_dir);
        if let Err(code) = self.ops.check_disk_space(&self.state_dir, est_bytes) {
            return Response::err(
                Some("apply"),
                Some(tx_id),
                TxState::Idle,
                false,
                code,
                "insufficient free disk space for snapshot.",
            );
        }

        if let Err(code) = create_and_verify_snapshot(
            &self.state_dir,
            &self.roots,
            &tx_id,
            resource,
            include_socket_dropin,
            &changes,
        ) {
            return Response::err(
                Some("apply"),
                Some(tx_id),
                TxState::Idle,
                false,
                code,
                "snapshot verification failed.",
            );
        }

        if self.fault_corrupt_snapshot {
            let snap_file = self
                .state_dir
                .join("tx")
                .join(&tx_id)
                .join("files")
                .join("sshd_config");
            if let Ok(mut bytes) = fs::read(&snap_file) {
                if let Some(first) = bytes.first_mut() {
                    *first ^= 0xff;
                    let _ = fs::write(&snap_file, &bytes);
                }
            }
        }
        if let Err(code) = verify_manifest_integrity(&self.state_dir.join("tx").join(&tx_id)) {
            cleanup_tx_dir(&self.state_dir, &tx_id);
            return Response::err(
                Some("apply"),
                Some(tx_id),
                TxState::Idle,
                false,
                code,
                "snapshot integrity verification failed prior to mutation.",
            );
        }

        let commit_token = match random_hex(32) {
            Ok(t) => t,
            Err(code) => {
                cleanup_tx_dir(&self.state_dir, &tx_id);
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    TxState::Idle,
                    false,
                    code,
                    "failed to generate commit token.",
                );
            }
        };

        let mut active = ActiveTx {
            tx_id: tx_id.clone(),
            state: TxState::SnapshotReady,
            apply_session_id: peer_session_id.to_string(),
            commit_token: commit_token.clone(),
            timeout_seconds,
            activation_mode,
            service_unit: service_unit.clone(),
            resource,
            socket_dropin_touched: false,
        };
        if write_active_tx(&self.state_dir, &active).is_err() {
            cleanup_tx_dir(&self.state_dir, &tx_id);
            return Response::err(
                Some("apply"),
                Some(tx_id),
                TxState::Idle,
                false,
                ErrorCode::SnapshotCorrupted,
                "failed to persist active.tx.",
            );
        }

        active.state = TxState::Applying;
        if write_active_tx(&self.state_dir, &active).is_err() {
            cleanup_tx_dir(&self.state_dir, &tx_id);
            let _ = remove_active_tx(&self.state_dir);
            return Response::err(
                Some("apply"),
                Some(tx_id),
                TxState::Idle,
                false,
                ErrorCode::HealthcheckFailed,
                "failed to persist APPLYING state.",
            );
        }
        self.active_lock = Some(lock);

        let mut mutated_any = false;
        for item in prepared_modes {
            let ch = item.change;
            let new_bytes = item.new_bytes;
            let mode = item.mode;
            let owner = item.owner;

            let current = read_existing_file_state(&self.roots, &ch.path).ok();
            let current_bytes = current.and_then(|s| s.bytes);
            if verify_expected_sha(current_bytes.as_deref(), ch.expected_sha256.as_deref()).is_err()
            {
                if !mutated_any {
                    cleanup_tx_dir(&self.state_dir, &tx_id);
                    let _ = remove_active_tx(&self.state_dir);
                    self.active_lock = None;
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        TxState::Idle,
                        false,
                        ErrorCode::PreconditionFailed,
                        "concurrent drift detected prior to mutation.",
                    );
                }
                let (st, health) =
                    self.execute_rollback(&active, Some(ErrorCode::PreconditionFailed), false);
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    st,
                    health,
                    ErrorCode::PreconditionFailed,
                    "concurrent drift detected mid-mutation; restored snapshot.",
                );
            }

            let target = match resolve_target_path(&self.roots, &ch.path) {
                Ok(p) => p,
                Err(code) => {
                    let (st, health) = self.execute_rollback(&active, Some(code), false);
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        st,
                        health,
                        code,
                        "target path resolution failed.",
                    );
                }
            };

            match ch.action {
                ChangeAction::Write => {
                    if resource == Resource::AuthorizedKeys
                        && ensure_dot_ssh_dir(&target, owner).is_err()
                    {
                        let (st, health) = self.execute_rollback(
                            &active,
                            Some(ErrorCode::HealthcheckFailed),
                            false,
                        );
                        return Response::err(
                            Some("apply"),
                            Some(tx_id),
                            st,
                            health,
                            ErrorCode::HealthcheckFailed,
                            "failed creating .ssh directory.",
                        );
                    }
                    let bytes = new_bytes.unwrap_or_default();
                    if atomic_write_durable(&target, &bytes, mode, owner).is_err() {
                        let (st, health) = self.execute_rollback(
                            &active,
                            Some(ErrorCode::HealthcheckFailed),
                            false,
                        );
                        return Response::err(
                            Some("apply"),
                            Some(tx_id),
                            st,
                            health,
                            ErrorCode::HealthcheckFailed,
                            "failed writing target config file.",
                        );
                    }
                    mutated_any = true;
                }
                ChangeAction::Delete => {
                    let rm_res = fs::remove_file(&target);
                    match rm_res {
                        Ok(()) => {
                            mutated_any = true;
                            if let Some(parent) = target.parent() {
                                let _ = fsync_dir(parent);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => {
                            let (st, health) = self.execute_rollback(
                                &active,
                                Some(ErrorCode::HealthcheckFailed),
                                false,
                            );
                            return Response::err(
                                Some("apply"),
                                Some(tx_id),
                                st,
                                health,
                                ErrorCode::HealthcheckFailed,
                                "failed deleting target config file.",
                            );
                        }
                    }
                }
            }
        }

        if resource == Resource::Sshd {
            if !self.ops.sshd_test() {
                let (st, _) =
                    self.execute_rollback(&active, Some(ErrorCode::ValidationFailed), false);
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    st,
                    false,
                    ErrorCode::ValidationFailed,
                    "sshd -t failed; previous sshd configuration was restored.",
                );
            }

            if activation_mode == ActivationMode::Socket {
                let ports = self.ops.effective_ports();
                let desired = render_socket_port_dropin(&ports);
                if let Ok(dropin_target) =
                    resolve_target_path(&self.roots, SOCKET_PORT_DROPIN_LOGICAL)
                {
                    let current = fs::read(&dropin_target)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok());
                    if current != desired {
                        active.socket_dropin_touched = true;
                        let _ = write_active_tx(&self.state_dir, &active);
                        let dropin_res = match desired {
                            Some(ref text) => atomic_write_durable(
                                &dropin_target,
                                text.as_bytes(),
                                Some(0o644),
                                Some((0, 0)),
                            ),
                            None => match fs::remove_file(&dropin_target) {
                                Ok(()) => {
                                    if let Some(parent) = dropin_target.parent() {
                                        let _ = fsync_dir(parent);
                                    }
                                    Ok(())
                                }
                                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                                Err(e) => Err(e),
                            },
                        };
                        if dropin_res.is_err() {
                            let (st, _) = self.execute_rollback(
                                &active,
                                Some(ErrorCode::HealthcheckFailed),
                                false,
                            );
                            return Response::err(
                                Some("apply"),
                                Some(tx_id),
                                st,
                                false,
                                ErrorCode::HealthcheckFailed,
                                "failed updating systemd ssh.socket drop-in; previous configuration restored.",
                            );
                        }
                    }
                }
            }

            if !self.ops.reload_and_verify(
                activation_mode,
                &service_unit,
                active.socket_dropin_touched,
                false,
            ) {
                let (st, _) =
                    self.execute_rollback(&active, Some(ErrorCode::HealthcheckFailed), false);
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    st,
                    false,
                    ErrorCode::HealthcheckFailed,
                    "sshd reload or listener check failed; previous configuration was restored.",
                );
            }
        }

        active.state = TxState::PendingCommit;
        if write_active_tx(&self.state_dir, &active).is_err() {
            let (st, health) =
                self.execute_rollback(&active, Some(ErrorCode::HealthcheckFailed), false);
            return Response::err(
                Some("apply"),
                Some(tx_id),
                st,
                health,
                ErrorCode::HealthcheckFailed,
                "failed persisting PENDING_COMMIT state.",
            );
        }

        let arm_duration = self
            .timeout_override_ms
            .map(Duration::from_millis)
            .unwrap_or_else(|| Duration::from_secs(timeout_seconds));
        if let Some(wd) = &self.watchdog {
            wd.arm(tx_id.clone(), arm_duration);
        }

        Response {
            version: 1,
            ok: true,
            op: Some("apply".to_string()),
            tx_id: Some(tx_id),
            state: TxState::PendingCommit,
            service_health_ok: true,
            ssh_access_verified: false,
            data: serde_json::to_value(ApplyData {
                commit_token,
                deadline_monotonic_ms: timeout_seconds * 1000,
            })
            .ok(),
            error: None,
        }
    }

    fn handle_commit(
        shared: &Arc<Mutex<Self>>,
        tx_id: String,
        commit_token: String,
        peer_session_id: &str,
    ) -> Response {
        let delay_ms = {
            let engine = shared.lock().unwrap_or_else(|e| e.into_inner());
            engine.fault_commit_delay_ms
        };
        if let Some(ms) = delay_ms {
            std::thread::sleep(Duration::from_millis(ms));
        }

        let mut engine = shared.lock().unwrap_or_else(|e| e.into_inner());
        let active = match read_active_tx(&engine.state_dir) {
            Err(_) => {
                return Response::err(
                    Some("commit"),
                    Some(tx_id),
                    TxState::RecoveryRequired,
                    false,
                    ErrorCode::RecoveryRequired,
                    "corrupted active.tx; manual recovery required.",
                );
            }
            Ok(Some(a)) if a.tx_id == tx_id && a.state == TxState::PendingCommit => a,
            _ => {
                let (st, health, verified) = engine.current_state_for_tx(&tx_id);
                let mut r = Response::err(
                    Some("commit"),
                    Some(tx_id),
                    st,
                    health,
                    ErrorCode::TxNotPending,
                    "transaction is not in PENDING_COMMIT.",
                );
                r.ssh_access_verified = verified;
                return r;
            }
        };

        if !constant_time_eq(commit_token.as_bytes(), active.commit_token.as_bytes()) {
            return Response::err(
                Some("commit"),
                Some(tx_id),
                TxState::PendingCommit,
                true,
                ErrorCode::InvalidCommitToken,
                "invalid commit_token.",
            );
        }

        if peer_session_id == active.apply_session_id {
            return Response::err(
                Some("commit"),
                Some(tx_id),
                TxState::PendingCommit,
                true,
                ErrorCode::CanarySameSession,
                "commit must come from an independent SSH Canary session.",
            );
        }

        let claimed = engine
            .watchdog
            .as_ref()
            .is_none_or(|wd| wd.try_claim_client(&tx_id));
        if !claimed {
            let (st, health, verified) = engine.current_state_for_tx(&tx_id);
            let mut r = Response::err(
                Some("commit"),
                Some(tx_id),
                st,
                health,
                ErrorCode::TxNotPending,
                "watchdog already claimed terminal rollback.",
            );
            r.ssh_access_verified = verified;
            return r;
        }

        let mut committed = active.clone();
        committed.state = TxState::Committed;
        let _ = write_active_tx(&engine.state_dir, &committed);
        let _ = archive_to_history(
            &engine.state_dir,
            HistoryRecord {
                seq: 0,
                tx_id: tx_id.clone(),
                state: TxState::Committed,
                service_health_ok: true,
                ssh_access_verified: true,
                error_code: None,
                finished_unix_ms: now_unix_ms(),
            },
        );
        cleanup_tx_dir(&engine.state_dir, &tx_id);
        if let Err(e) = remove_active_tx(&engine.state_dir) {
            eprintln!("warning: failed to remove active.tx after commit: {e}");
        }
        engine.active_lock = None;

        Response {
            version: 1,
            ok: true,
            op: Some("commit".to_string()),
            tx_id: Some(tx_id),
            state: TxState::Committed,
            service_health_ok: true,
            ssh_access_verified: true,
            data: None,
            error: None,
        }
    }

    fn handle_rollback(&mut self, tx_id: String, commit_token: String) -> Response {
        let active = match read_active_tx(&self.state_dir) {
            Err(_) => {
                return Response::err(
                    Some("rollback"),
                    Some(tx_id),
                    TxState::RecoveryRequired,
                    false,
                    ErrorCode::RecoveryRequired,
                    "corrupted active.tx; manual recovery required.",
                );
            }
            Ok(Some(a)) if a.tx_id == tx_id && a.state == TxState::PendingCommit => a,
            _ => {
                let (st, health, verified) = self.current_state_for_tx(&tx_id);
                let mut r = Response::err(
                    Some("rollback"),
                    Some(tx_id),
                    st,
                    health,
                    ErrorCode::TxNotPending,
                    "transaction is not in PENDING_COMMIT.",
                );
                r.ssh_access_verified = verified;
                return r;
            }
        };

        if !constant_time_eq(commit_token.as_bytes(), active.commit_token.as_bytes()) {
            return Response::err(
                Some("rollback"),
                Some(tx_id),
                TxState::PendingCommit,
                true,
                ErrorCode::InvalidCommitToken,
                "invalid commit_token.",
            );
        }

        let claimed = self
            .watchdog
            .as_ref()
            .is_none_or(|wd| wd.try_claim_client(&tx_id));
        if !claimed {
            let (st, health, _) = self.current_state_for_tx(&tx_id);
            return Response::err(
                Some("rollback"),
                Some(tx_id),
                st,
                health,
                ErrorCode::TxNotPending,
                "watchdog already triggered rollback.",
            );
        }

        let (final_state, health) = self.execute_rollback(&active, None, false);
        Response {
            version: 1,
            ok: final_state == TxState::RolledBack,
            op: Some("rollback".to_string()),
            tx_id: Some(tx_id),
            state: final_state,
            service_health_ok: health,
            ssh_access_verified: false,
            data: None,
            error: if final_state == TxState::RolledBack {
                None
            } else {
                Some(ErrorDetail {
                    code: ErrorCode::RecoveryRequired,
                    message: "rollback failed; manual recovery required.".to_string(),
                })
            },
        }
    }

    fn handle_status(&self, tx_id: String) -> Response {
        let (st, health, verified) = self.current_state_for_tx(&tx_id);
        Response {
            version: 1,
            ok: true,
            op: Some("status".to_string()),
            tx_id: Some(tx_id),
            state: st,
            service_health_ok: health,
            ssh_access_verified: verified,
            data: None,
            error: None,
        }
    }
}
