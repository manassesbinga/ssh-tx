use crate::policy::{
    line_diff, lint_nft_content, lint_sshd_content, lint_ufw_content, render_socket_port_dropin,
    rewrite_include_dir, validate_authorized_keys_content, validate_authorized_keys_path_lexical,
    validate_firewall_path_lexical, validate_sshd_path_lexical, FirewallBackend, NFT_DROPIN_DIR,
    NFT_MAIN_CONF, SOCKET_PORT_DROPIN_LOGICAL,
};
use crate::protocol::{
    constant_time_eq, decode_change_content, random_hex, sha256_hex, ActivationMode, ApplyData,
    Change, ChangeAction, ErrorCode, ErrorDetail, InspectData, Request, Resource, Response,
    TxState, MAX_RESPONSE_BYTES,
};
use crate::state::{
    append_audit, archive_to_history, atomic_write_durable, cleanup_tx_dir, collect_sshd_files,
    create_and_verify_snapshot, estimate_snapshot_bytes, find_history, fsync_dir, move_to_recovery,
    now_unix_ms, read_active_tx, read_audit_tail, read_runtime_snapshot, remove_active_tx,
    resolve_target_path, restore_from_manifest, verify_manifest_integrity, write_active_tx,
    write_runtime_snapshot, ActiveTx, AuditRecord, HistoryRecord, TargetRoots, WatchdogCoordinator,
};
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Linux user the Canary logs in as; used by the lockout lint.
pub const BRIDGE_USER: &str = "sshtx";
/// Total byte budget for dry-run diffs inside one framed response.
const DRY_RUN_DIFF_BUDGET: usize = 24 * 1024;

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

    // ---- v0.3+: firewall, dry-run and SELinux hooks. ----
    // Default implementations are inert so test doubles only override what they exercise.

    /// Returns a reason when `backend` cannot be managed safely right now
    /// (e.g. nftables while firewalld owns the ruleset).
    fn firewall_conflict(&self, _backend: FirewallBackend) -> Option<String> {
        None
    }
    /// Captures the live ruleset before mutation (nftables: `nft list ruleset`).
    fn firewall_runtime_snapshot(
        &self,
        _backend: FirewallBackend,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        Ok(None)
    }
    /// Validates the on-disk configuration (nftables: `nft -c -f`).
    fn firewall_validate(&self, _backend: FirewallBackend) -> bool {
        true
    }
    /// Loads the on-disk configuration into the kernel / daemon.
    fn firewall_apply(&self, _backend: FirewallBackend) -> bool {
        true
    }
    /// Restores the runtime ruleset after files were restored from the snapshot.
    fn firewall_restore(&self, _backend: FirewallBackend, _runtime: Option<&[u8]>) -> bool {
        true
    }
    fn inspect_firewall(&self, _roots: &TargetRoots) -> Result<InspectData, ErrorCode> {
        Err(ErrorCode::PathForbidden)
    }
    /// `sshd -t -f <staged>` plus effective ports from `sshd -T -f <staged>`; `None` if unavailable.
    fn sshd_test_staged(&self, _main_config: &Path) -> Option<(bool, Vec<u16>)> {
        None
    }
    /// Syntax-checks a staged firewall configuration; `None` if the backend has no offline check.
    fn firewall_validate_staged(
        &self,
        _backend: FirewallBackend,
        _staged_main: &Path,
    ) -> Option<bool> {
        None
    }
    /// Re-applies the default SELinux label to a written file (no-op without SELinux).
    fn relabel(&self, _path: &Path) {}
    fn selinux_enforcing(&self) -> bool {
        false
    }
}

/// Request metadata captured before dispatch, for the audit log.
struct AuditCtx {
    event: &'static str,
    tx_id: Option<String>,
    resource: Option<String>,
    paths: Vec<String>,
    dry_run: bool,
    initiator: Option<String>,
    peer: String,
}

impl AuditCtx {
    fn from_request(req: &Request, peer: &str) -> Option<Self> {
        let base = |event: &'static str, tx_id: &str| AuditCtx {
            event,
            tx_id: Some(tx_id.to_string()),
            resource: None,
            paths: Vec::new(),
            dry_run: false,
            initiator: None,
            peer: peer.to_string(),
        };
        match req {
            Request::Apply {
                tx_id,
                resource,
                changes,
                dry_run,
                initiator,
                ..
            } => Some(AuditCtx {
                event: "apply",
                tx_id: Some(tx_id.clone()),
                resource: Some(resource.as_str().to_string()),
                paths: changes.iter().map(|c| c.path.clone()).collect(),
                dry_run: *dry_run,
                initiator: initiator.clone(),
                peer: peer.to_string(),
            }),
            Request::Commit { tx_id, .. } => Some(base("commit", tx_id)),
            Request::Rollback { tx_id, .. } => Some(base("rollback", tx_id)),
            Request::Inspect { .. } | Request::Status { .. } | Request::Audit { .. } => None,
        }
    }

    fn into_record(self, resp: &Response) -> AuditRecord {
        AuditRecord {
            ts_unix_ms: now_unix_ms(),
            event: self.event.to_string(),
            tx_id: self.tx_id,
            resource: self.resource,
            paths: self.paths,
            dry_run: self.dry_run,
            initiator: self.initiator,
            peer: Some(self.peer),
            ok: resp.ok,
            state: resp.state,
            error_code: resp.error.as_ref().map(|e| e.code),
        }
    }
}

/// Lists existing managed drop-ins (`<dir>/<stem><ext>`) under `roots.fs_root`, as logical paths.
fn list_firewall_dropins(roots: &TargetRoots, dir_logical: &str) -> Vec<String> {
    let dir = roots.fs_root.join(dir_logical.trim_start_matches('/'));
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                let logical = format!("{dir_logical}/{name}");
                if validate_firewall_path_lexical(&logical).is_ok()
                    && entry.file_type().is_ok_and(|t| t.is_file())
                {
                    out.push(logical);
                }
            }
        }
    }
    out.sort();
    out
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
                let (state, ok) = self.execute_rollback(&active, None, false);
                self.audit_event("watchdog_rollback", &active, state, ok);
            }
        }
    }

    /// Appends one audit record; failures are reported on stderr but never block a transaction.
    pub fn audit(&self, record: AuditRecord) {
        if let Err(e) = append_audit(&self.state_dir, &record) {
            eprintln!("warning: failed to append audit record: {e}");
        }
    }

    fn audit_event(&self, event: &str, active: &ActiveTx, state: TxState, ok: bool) {
        self.audit(AuditRecord {
            ts_unix_ms: now_unix_ms(),
            event: event.to_string(),
            tx_id: Some(active.tx_id.clone()),
            resource: Some(active.resource.as_str().to_string()),
            paths: Vec::new(),
            dry_run: false,
            initiator: None,
            peer: None,
            ok,
            state,
            error_code: if ok {
                None
            } else {
                Some(ErrorCode::RecoveryRequired)
            },
        });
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

        let manifest = verify_manifest_integrity(&tx_dir).ok();
        if let Some(m) = &manifest {
            for entry in m.files.iter().filter(|f| f.present) {
                if let Ok(target) = resolve_target_path(&self.roots, &entry.path) {
                    self.ops.relabel(&target);
                }
            }
        }

        if active.resource == Resource::Firewall && !is_boot {
            // Boot recovery only restores files: the firewall service loads them after us.
            let backend = manifest.as_ref().and_then(|m| {
                m.files
                    .iter()
                    .find_map(|f| validate_firewall_path_lexical(&f.path).ok())
            });
            if let Some(b) = backend {
                let runtime = read_runtime_snapshot(&tx_dir);
                if !self.ops.firewall_restore(b, runtime.as_deref()) {
                    move_to_recovery(&self.state_dir, &rb_tx);
                    return (TxState::RecoveryRequired, false);
                }
            }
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
                let (final_state, ok) = self.execute_rollback(&active, None, is_boot);
                let event = if is_boot {
                    "boot_recovery_rollback"
                } else {
                    "startup_recovery_rollback"
                };
                self.audit_event(event, &active, final_state, ok);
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
        let audit_ctx = AuditCtx::from_request(&req, peer_session_id);
        let resp = Self::dispatch(shared, req, peer_session_id);
        if let Some(ctx) = audit_ctx {
            let engine = shared.lock().unwrap_or_else(|e| e.into_inner());
            engine.audit(ctx.into_record(&resp));
        }
        resp
    }

    fn dispatch(shared: &Arc<Mutex<Self>>, req: Request, peer_session_id: &str) -> Response {
        match req {
            Request::Inspect {
                resource,
                target_user,
                ..
            } => {
                let engine = shared.lock().unwrap_or_else(|e| e.into_inner());
                engine.handle_inspect(resource, target_user)
            }
            Request::Audit { limit, .. } => {
                let engine = shared.lock().unwrap_or_else(|e| e.into_inner());
                engine.handle_audit(limit as usize)
            }
            Request::Apply {
                resource,
                tx_id,
                changes,
                dry_run: true,
                ..
            } => {
                let engine = shared.lock().unwrap_or_else(|e| e.into_inner());
                engine.handle_dry_run(resource, tx_id, changes)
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
            Resource::Firewall => self
                .ops
                .inspect_firewall(&self.roots)
                .map_err(|code| (code, "inspect firewall failed".to_string())),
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

        let fw_backend = if resource == Resource::Firewall {
            match self.resolve_firewall_backend(&changes) {
                Ok(b) => Some(b),
                Err((code, msg)) => {
                    return Response::err(
                        Some("apply"),
                        Some(tx_id),
                        TxState::Idle,
                        false,
                        code,
                        msg,
                    );
                }
            }
        } else {
            None
        };

        for ch in &changes {
            let path_res = match resource {
                Resource::Sshd => validate_sshd_path_lexical(&ch.path),
                Resource::AuthorizedKeys => {
                    validate_authorized_keys_path_lexical(&ch.path).map(|_| ())
                }
                Resource::Firewall => validate_firewall_path_lexical(&ch.path).map(|_| ()),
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

        if let Some(backend) = fw_backend {
            let snap = self.ops.firewall_runtime_snapshot(backend);
            let failure = match snap {
                Ok(Some(bytes)) => write_runtime_snapshot(&self.state_dir, &tx_id, &bytes)
                    .err()
                    .map(|_| ErrorCode::SnapshotCorrupted),
                Ok(None) => None,
                Err(code) => Some(code),
            };
            if let Some(code) = failure {
                cleanup_tx_dir(&self.state_dir, &tx_id);
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    TxState::Idle,
                    false,
                    code,
                    "failed to capture the live firewall ruleset before mutation.",
                );
            }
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
                    self.ops.relabel(&target);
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
                            )
                            .inspect(|_| self.ops.relabel(&dropin_target)),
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
                let selinux_hint = self.ops.selinux_enforcing();
                let (st, _) =
                    self.execute_rollback(&active, Some(ErrorCode::HealthcheckFailed), false);
                let mut msg =
                    "sshd reload or listener check failed; previous configuration was restored."
                        .to_string();
                if selinux_hint {
                    msg.push_str(" SELinux is enforcing: a new Port must be labeled first (semanage port -a -t ssh_port_t -p tcp <port>).");
                }
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    st,
                    false,
                    ErrorCode::HealthcheckFailed,
                    msg,
                );
            }
        }

        if let Some(backend) = fw_backend {
            if !self.ops.firewall_validate(backend) {
                let (st, _) =
                    self.execute_rollback(&active, Some(ErrorCode::ValidationFailed), false);
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    st,
                    false,
                    ErrorCode::ValidationFailed,
                    format!(
                        "{} configuration failed validation; previous configuration was restored.",
                        backend.as_str()
                    ),
                );
            }
            if !self.ops.firewall_apply(backend) {
                let (st, _) =
                    self.execute_rollback(&active, Some(ErrorCode::HealthcheckFailed), false);
                return Response::err(
                    Some("apply"),
                    Some(tx_id),
                    st,
                    false,
                    ErrorCode::HealthcheckFailed,
                    format!(
                        "loading the {} ruleset failed; previous ruleset was restored.",
                        backend.as_str()
                    ),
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

    fn current_state(&self) -> TxState {
        match read_active_tx(&self.state_dir) {
            Ok(Some(a)) => a.state,
            Ok(None) => TxState::Idle,
            Err(_) => TxState::RecoveryRequired,
        }
    }

    /// All changes of one firewall transaction must target the same backend, and that backend
    /// must not be fighting another firewall manager.
    fn resolve_firewall_backend(
        &self,
        changes: &[Change],
    ) -> Result<FirewallBackend, (ErrorCode, String)> {
        let mut backend: Option<FirewallBackend> = None;
        for ch in changes {
            let b = validate_firewall_path_lexical(&ch.path)
                .map_err(|c| (c, format!("path rejected: {}", ch.path)))?;
            match backend {
                None => backend = Some(b),
                Some(prev) if prev != b => {
                    return Err((
                        ErrorCode::ProtocolInvalid,
                        format!(
                            "one transaction cannot mix firewall backends ({} and {}).",
                            prev.as_str(),
                            b.as_str()
                        ),
                    ))
                }
                _ => {}
            }
        }
        let b = backend.ok_or((
            ErrorCode::ProtocolInvalid,
            "no firewall changes supplied.".to_string(),
        ))?;
        if let Some(reason) = self.ops.firewall_conflict(b) {
            return Err((ErrorCode::FirewallBackendConflict, reason));
        }
        Ok(b)
    }

    fn handle_audit(&self, limit: usize) -> Response {
        let mut records = read_audit_tail(&self.state_dir, limit);
        let state = self.current_state();
        loop {
            let resp = Response {
                version: 1,
                ok: true,
                op: Some("audit".to_string()),
                tx_id: None,
                state,
                service_health_ok: true,
                ssh_access_verified: false,
                data: Some(json!({ "records": records })),
                error: None,
            };
            if resp.to_json_line().len() < MAX_RESPONSE_BYTES || records.is_empty() {
                return resp;
            }
            records.remove(0);
        }
    }

    /// Per-change checks shared by dry-run: path policy, filesystem safety, optimistic
    /// precondition, payload decoding and authorized_keys syntax. Returns (current, new) bytes.
    #[allow(clippy::type_complexity)]
    fn dry_run_check_change(
        &self,
        resource: Resource,
        ch: &Change,
    ) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), (ErrorCode, String)> {
        let lexical = match resource {
            Resource::Sshd => validate_sshd_path_lexical(&ch.path),
            Resource::AuthorizedKeys => validate_authorized_keys_path_lexical(&ch.path).map(|_| ()),
            Resource::Firewall => validate_firewall_path_lexical(&ch.path).map(|_| ()),
        };
        lexical.map_err(|c| (c, format!("path rejected: {}", ch.path)))?;
        self.ops
            .validate_path_fs(&self.roots, &ch.path)
            .map_err(|c| (c, format!("filesystem path validation failed: {}", ch.path)))?;
        let existing = read_existing_file_state(&self.roots, &ch.path)
            .map_err(|c| (c, format!("failed inspecting {}", ch.path)))?;
        verify_expected_sha(existing.bytes.as_deref(), ch.expected_sha256.as_deref()).map_err(
            |c| {
                let actual = existing
                    .bytes
                    .as_deref()
                    .map(sha256_hex)
                    .unwrap_or_else(|| "null (file absent)".to_string());
                (
                    c,
                    format!(
                        "precondition sha256 mismatch for {} (current: {actual})",
                        ch.path
                    ),
                )
            },
        )?;
        let new_bytes = decode_change_content(ch)
            .map_err(|c| (c, "invalid content_base64 payload".to_string()))?;
        if resource == Resource::AuthorizedKeys {
            let user = validate_authorized_keys_path_lexical(&ch.path)
                .map_err(|c| (c, format!("path rejected: {}", ch.path)))?;
            self.ops
                .lookup_user_owner(&user)
                .map_err(|c| (c, format!("unknown linux user '{user}'")))?;
            let text = new_bytes
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .ok_or((
                    ErrorCode::ValidationFailed,
                    "authorized_keys payload must be valid UTF-8.".to_string(),
                ))?;
            validate_authorized_keys_content(text, user == BRIDGE_USER).map_err(|c| {
                (
                    c,
                    format!("invalid authorized_keys syntax or forced-command policy for {user}."),
                )
            })?;
        }
        Ok((existing.bytes, new_bytes))
    }

    fn dry_run_stage_dir(&self, tx_id: &str) -> PathBuf {
        self.state_dir.join("dryrun").join(tx_id)
    }

    /// Stages current sshd files plus the proposed changes and runs `sshd -t -f <staged>`.
    fn dry_run_sshd_syntax(
        &self,
        tx_id: &str,
        staged: &[(String, Option<Vec<u8>>)],
    ) -> io::Result<Option<(bool, Vec<u16>)>> {
        let stage = self.dry_run_stage_dir(tx_id);
        let _ = fs::remove_dir_all(&stage);
        let result = (|| {
            let dropin_dir = stage.join("sshd_config.d");
            fs::create_dir_all(&dropin_dir)?;
            let mut contents: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
            for (logical, path) in collect_sshd_files(&self.roots.etc_ssh_dir)? {
                if let Ok(b) = fs::read(&path) {
                    contents.insert(logical, b);
                }
            }
            for (logical, new) in staged {
                match new {
                    Some(b) => {
                        contents.insert(logical.clone(), b.clone());
                    }
                    None => {
                        contents.remove(logical);
                    }
                }
            }
            let staged_dropin = dropin_dir.to_string_lossy().to_string();
            let mut main = None;
            for (logical, bytes) in &contents {
                if logical == "/etc/ssh/sshd_config" {
                    let text = String::from_utf8_lossy(bytes);
                    let p = stage.join("sshd_config");
                    fs::write(
                        &p,
                        rewrite_include_dir(&text, "/etc/ssh/sshd_config.d", &staged_dropin),
                    )?;
                    main = Some(p);
                } else if let Some(name) = logical.strip_prefix("/etc/ssh/sshd_config.d/") {
                    fs::write(dropin_dir.join(name), bytes)?;
                }
            }
            Ok(main.and_then(|m| self.ops.sshd_test_staged(&m)))
        })();
        let _ = fs::remove_dir_all(&stage);
        result
    }

    /// Stages `/etc/nftables.conf` + `/etc/nftables.d/*.nft` with the proposed changes and runs `nft -c`.
    fn dry_run_nft_syntax(
        &self,
        tx_id: &str,
        staged: &[(String, Option<Vec<u8>>)],
    ) -> io::Result<Option<bool>> {
        let stage = self.dry_run_stage_dir(tx_id);
        let _ = fs::remove_dir_all(&stage);
        let result = (|| {
            let dropin_dir = stage.join("nftables.d");
            fs::create_dir_all(&dropin_dir)?;
            let mut contents: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
            let mut current = list_firewall_dropins(&self.roots, NFT_DROPIN_DIR);
            current.push(NFT_MAIN_CONF.to_string());
            for logical in current {
                if let Ok(p) = resolve_target_path(&self.roots, &logical) {
                    if let Ok(b) = fs::read(p) {
                        contents.insert(logical, b);
                    }
                }
            }
            for (logical, new) in staged {
                match new {
                    Some(b) => {
                        contents.insert(logical.clone(), b.clone());
                    }
                    None => {
                        contents.remove(logical);
                    }
                }
            }
            let staged_dropin = dropin_dir.to_string_lossy().to_string();
            let mut main = None;
            for (logical, bytes) in &contents {
                let text = String::from_utf8_lossy(bytes);
                let rewritten = rewrite_include_dir(&text, NFT_DROPIN_DIR, &staged_dropin);
                if logical == NFT_MAIN_CONF {
                    let p = stage.join("nftables.conf");
                    fs::write(&p, rewritten)?;
                    main = Some(p);
                } else if let Some(name) = logical
                    .strip_prefix(NFT_DROPIN_DIR)
                    .and_then(|r| r.strip_prefix('/'))
                {
                    fs::write(dropin_dir.join(name), rewritten)?;
                }
            }
            Ok(main.and_then(|m| {
                self.ops
                    .firewall_validate_staged(FirewallBackend::Nftables, &m)
            }))
        })();
        let _ = fs::remove_dir_all(&stage);
        result
    }

    /// `apply` with `dry_run: true`: runs every check a real apply would, plus staged syntax
    /// validation and the lockout lint, and returns diffs. Never mutates managed files.
    fn handle_dry_run(&self, resource: Resource, tx_id: String, changes: Vec<Change>) -> Response {
        fn check(name: &str, status: &str, detail: impl Into<String>) -> Value {
            json!({ "name": name, "status": status, "detail": detail.into() })
        }
        let state = self.current_state();
        let mut checks: Vec<Value> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let mut files: Vec<Value> = Vec::new();
        let mut failure: Option<(ErrorCode, String)> = None;

        if state != TxState::Idle {
            warnings.push(format!(
                "server reports state {}: a real apply is refused until that transaction finishes.",
                state.as_str()
            ));
        }

        let fw_backend = if resource == Resource::Firewall {
            match self.resolve_firewall_backend(&changes) {
                Ok(b) => {
                    checks.push(check(
                        "backend",
                        "pass",
                        format!("{} (no conflicting firewall manager)", b.as_str()),
                    ));
                    Some(b)
                }
                Err((code, msg)) => {
                    checks.push(check("backend", "fail", msg.clone()));
                    failure = Some((code, msg));
                    None
                }
            }
        } else {
            None
        };

        let ssh_ports = self.ops.effective_ports();
        let per_file_budget = DRY_RUN_DIFF_BUDGET / changes.len().max(1);
        let mut staged: Vec<(String, Option<Vec<u8>>)> = Vec::new();

        if failure.is_none() {
            for ch in &changes {
                match self.dry_run_check_change(resource, ch) {
                    Ok((old, new)) => {
                        let old_text = old
                            .as_deref()
                            .map(|b| String::from_utf8_lossy(b).into_owned())
                            .unwrap_or_default();
                        let new_text = new
                            .as_deref()
                            .map(|b| String::from_utf8_lossy(b).into_owned())
                            .unwrap_or_default();
                        if new.is_some() {
                            let lint = match (resource, fw_backend) {
                                (Resource::Sshd, _) => lint_sshd_content(&new_text, BRIDGE_USER),
                                (Resource::Firewall, Some(FirewallBackend::Nftables)) => {
                                    lint_nft_content(&new_text, &ssh_ports)
                                }
                                (Resource::Firewall, Some(FirewallBackend::Ufw)) => {
                                    lint_ufw_content(&new_text, &ssh_ports)
                                }
                                _ => Vec::new(),
                            };
                            warnings.extend(lint.into_iter().map(|w| format!("{}: {w}", ch.path)));
                        }
                        if resource == Resource::AuthorizedKeys {
                            let count = |t: &str| {
                                t.lines()
                                    .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
                                    .count()
                            };
                            let (before, after) = (count(&old_text), count(&new_text));
                            if after < before {
                                warnings.push(format!(
                                    "{}: key count drops from {before} to {after}; removed keys lose access on commit.",
                                    ch.path
                                ));
                            }
                        }
                        files.push(json!({
                            "path": ch.path,
                            "action": ch.action,
                            "current_sha256": old.as_deref().map(sha256_hex),
                            "new_sha256": new.as_deref().map(sha256_hex),
                            "changed": old != new,
                            "diff": line_diff(&old_text, &new_text, per_file_budget),
                        }));
                        staged.push((ch.path.clone(), new));
                    }
                    Err((code, msg)) => {
                        checks.push(check("preconditions", "fail", msg.clone()));
                        failure = Some((code, msg));
                        break;
                    }
                }
            }
            if failure.is_none() {
                checks.push(check(
                    "preconditions",
                    "pass",
                    format!(
                        "{} change(s): paths allowed, filesystem safe, expected_sha256 matches",
                        changes.len()
                    ),
                ));
            }
        }

        if failure.is_none() {
            match resource {
                Resource::Sshd => match self.dry_run_sshd_syntax(&tx_id, &staged) {
                    Ok(Some((true, ports))) => {
                        checks.push(check(
                            "syntax",
                            "pass",
                            "sshd -t accepted the staged configuration",
                        ));
                        if ports != ssh_ports {
                            warnings.push(format!(
                                "effective sshd ports change from {ssh_ports:?} to {ports:?}: apply with --verify-port {}.",
                                ports.first().copied().unwrap_or(22)
                            ));
                        }
                    }
                    Ok(Some((false, _))) => {
                        let msg = "sshd -t rejected the staged configuration".to_string();
                        checks.push(check("syntax", "fail", msg.clone()));
                        failure = Some((ErrorCode::ValidationFailed, msg));
                    }
                    Ok(None) => checks.push(check(
                        "syntax",
                        "skip",
                        "staged sshd -t not available on this host",
                    )),
                    Err(e) => checks.push(check(
                        "syntax",
                        "skip",
                        format!("could not stage configuration: {e}"),
                    )),
                },
                Resource::Firewall => match fw_backend {
                    Some(FirewallBackend::Nftables) => {
                        match self.dry_run_nft_syntax(&tx_id, &staged) {
                            Ok(Some(true)) => checks.push(check(
                                "syntax",
                                "pass",
                                "nft -c accepted the staged ruleset",
                            )),
                            Ok(Some(false)) => {
                                let msg = "nft -c rejected the staged ruleset".to_string();
                                checks.push(check("syntax", "fail", msg.clone()));
                                failure = Some((ErrorCode::ValidationFailed, msg));
                            }
                            Ok(None) => checks.push(check(
                                "syntax",
                                "skip",
                                "nft -c not available or /etc/nftables.conf missing",
                            )),
                            Err(e) => checks.push(check(
                                "syntax",
                                "skip",
                                format!("could not stage ruleset: {e}"),
                            )),
                        }
                    }
                    Some(b) => checks.push(check(
                        "syntax",
                        "skip",
                        format!(
                            "{} has no offline check; rules are validated on reload during apply",
                            b.as_str()
                        ),
                    )),
                    None => {}
                },
                Resource::AuthorizedKeys => checks.push(check(
                    "syntax",
                    "pass",
                    "OpenSSH key syntax and forced-command policy accepted",
                )),
            }
        }

        let would_apply = failure.is_none();
        let mut data = json!({
            "dry_run": true,
            "resource": resource.as_str(),
            "backend": fw_backend.map(|b| b.as_str()),
            "would_apply": would_apply,
            "files": files,
            "checks": checks,
            "warnings": warnings,
            "note": "Nothing was changed. A real apply also proves access with a fresh Canary SSH login before committing."
        });

        let build = |data: Value| match &failure {
            None => Response {
                version: 1,
                ok: true,
                op: Some("apply".to_string()),
                tx_id: Some(tx_id.clone()),
                state,
                service_health_ok: true,
                ssh_access_verified: false,
                data: Some(data),
                error: None,
            },
            Some((code, msg)) => {
                let mut r = Response::err(
                    Some("apply"),
                    Some(tx_id.clone()),
                    state,
                    false,
                    *code,
                    format!("dry-run: {msg}"),
                );
                r.data = Some(data);
                r
            }
        };
        let resp = build(data.clone());
        if resp.to_json_line().len() < MAX_RESPONSE_BYTES {
            return resp;
        }
        if let Some(arr) = data.get_mut("files").and_then(|f| f.as_array_mut()) {
            for f in arr {
                f["diff"] = json!("(diff omitted: response too large)");
            }
        }
        build(data)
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
