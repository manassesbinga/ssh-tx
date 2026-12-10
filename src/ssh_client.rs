use crate::protocol::{
    random_hex, read_framed_line, Change, ClientTxState, ErrorCode, ErrorDetail, Request, Resource,
    Response, TxState, MAX_RESPONSE_BYTES, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProfile {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    pub known_hosts_file: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CanaryOverrides {
    pub port: Option<u16>,
    pub identity_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplySummary {
    pub state: ClientTxState,
    pub tx_id: String,
    pub service_health_ok: bool,
    pub ssh_access_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
    /// Dry-run report, or the watchdog resolution when `wait` was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// Extra knobs for [`apply_transaction_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyOptions {
    /// Validate only; never mutates the host and never sends a commit.
    pub dry_run: bool,
    /// Audit tag recorded by the guardian (`cli`, `mcp`, ...).
    pub initiator: Option<String>,
    /// When the Canary fails, keep polling `status` until the watchdog resolves the transaction.
    pub wait_for_watchdog: bool,
}

/// A change as written by a person or an agent. Unlike the wire [`Change`],
/// `expected_sha256` may be left out: [`resolve_changes`] then reads the current sha256 from a
/// fresh `inspect` right before the apply. An explicit value (`"<hex>"` or `null`) is kept as is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeInput {
    pub path: String,
    pub action: crate::protocol::ChangeAction,
    #[serde(default)]
    pub content_base64: Option<String>,
    /// `None` = not given (auto), `Some(None)` = explicit `null` (file must not exist).
    #[serde(default, deserialize_with = "given_or_null")]
    pub expected_sha256: Option<Option<String>>,
}

fn given_or_null<'de, D>(d: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(d).map(Some)
}

/// `/root/.ssh/authorized_keys` → `root`, `/home/<u>/.ssh/authorized_keys` → `<u>`.
fn authorized_keys_user(path: &str) -> Option<String> {
    if path == "/root/.ssh/authorized_keys" {
        return Some("root".to_string());
    }
    let user = path
        .strip_prefix("/home/")?
        .strip_suffix("/.ssh/authorized_keys")?;
    (!user.is_empty() && !user.contains('/')).then(|| user.to_string())
}

/// sha256 of every file the host reports for `resource` (absent files map to `None`).
fn current_hashes(
    profile: &HostProfile,
    resource: Resource,
    target_user: Option<String>,
) -> Result<HashMap<String, Option<String>>, ErrorDetail> {
    let resp = inspect_resource(profile, resource, target_user)?;
    if !resp.ok {
        return Err(resp.error.unwrap_or(ErrorDetail {
            code: ErrorCode::HealthcheckFailed,
            message: "inspect failed while resolving expected_sha256".to_string(),
        }));
    }
    let mut out = HashMap::new();
    if let Some(files) = resp
        .data
        .as_ref()
        .and_then(|d| d.get("files"))
        .and_then(|f| f.as_array())
    {
        for f in files {
            if let Some(path) = f.get("path").and_then(|p| p.as_str()) {
                let sha = f
                    .get("sha256")
                    .and_then(|s| s.as_str())
                    .filter(|_| f.get("present").and_then(|p| p.as_bool()) == Some(true))
                    .map(str::to_string);
                out.insert(path.to_string(), sha);
            }
        }
    }
    Ok(out)
}

/// Turns [`ChangeInput`]s into wire [`Change`]s, filling every missing `expected_sha256` from a
/// fresh `inspect` (one per resource, or per user for `authorized_keys`). A file the host does
/// not report is treated as new (`null`); if it does exist, the guardian still refuses the
/// apply with `PRECONDITION_FAILED`, so nothing is ever overwritten blind.
pub fn resolve_changes(
    profile: &HostProfile,
    resource: Resource,
    inputs: Vec<ChangeInput>,
) -> Result<Vec<Change>, ErrorDetail> {
    let mut cache: HashMap<Option<String>, HashMap<String, Option<String>>> = HashMap::new();
    let mut out = Vec::with_capacity(inputs.len());
    for input in inputs {
        let expected_sha256 = match input.expected_sha256 {
            Some(explicit) => explicit,
            None => {
                let user = if resource == Resource::AuthorizedKeys {
                    Some(
                        authorized_keys_user(&input.path).ok_or_else(|| ErrorDetail {
                            code: ErrorCode::PathForbidden,
                            message: format!("not an authorized_keys path: {}", input.path),
                        })?,
                    )
                } else {
                    None
                };
                if !cache.contains_key(&user) {
                    let hashes = current_hashes(profile, resource, user.clone())?;
                    cache.insert(user.clone(), hashes);
                }
                cache[&user].get(&input.path).cloned().flatten()
            }
        };
        out.push(Change {
            path: input.path,
            action: input.action,
            content_base64: input.content_base64,
            expected_sha256,
        });
    }
    Ok(out)
}

pub fn load_hosts_config(path: &Path) -> Result<HashMap<String, HostProfile>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read hosts file {}: {e}", path.display()))?;
    let mut hosts: HashMap<String, HostProfile> = serde_json::from_str(&content)
        .map_err(|e| format!("failed to parse hosts file {}: {e}", path.display()))?;
    for p in hosts.values_mut() {
        p.known_hosts_file = expand_tilde(&p.known_hosts_file);
        p.identity_file = p.identity_file.as_deref().map(expand_tilde);
    }
    Ok(hosts)
}

/// `~/x` → `$HOME/x` (or `%USERPROFILE%\x`); anything else is returned unchanged.
pub fn expand_tilde(path: &str) -> String {
    let rest = match path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        Some(r) => r,
        None if path == "~" => "",
        None => return path.to_string(),
    };
    match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        Some(home) => Path::new(&home).join(rest).to_string_lossy().into_owned(),
        None => path.to_string(),
    }
}

pub fn build_ssh_args(profile: &HostProfile, canary: bool) -> Vec<String> {
    build_ssh_args_with_alias(profile, canary, None)
}

pub fn build_ssh_args_with_alias(
    profile: &HostProfile,
    canary: bool,
    host_key_alias: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "-T".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=yes".to_string(),
        "-o".to_string(),
        format!("UserKnownHostsFile={}", profile.known_hosts_file),
    ];

    if let Some(alias) = host_key_alias {
        args.push("-o".to_string());
        args.push(format!("HostKeyAlias={alias}"));
    } else {
        args.push("-o".to_string());
        args.push("CheckHostIP=yes".to_string());
    }

    args.extend([
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        "ForwardAgent=no".to_string(),
        "-o".to_string(),
        "ForwardX11=no".to_string(),
        "-o".to_string(),
        "PermitLocalCommand=no".to_string(),
        "-o".to_string(),
        "RequestTTY=no".to_string(),
        // A firewall change can silently drop even the established session: never hang forever.
        "-o".to_string(),
        "ServerAliveInterval=5".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
    ]);

    if let Some(algos) = pinned_host_key_algorithms_with_alias(profile, host_key_alias) {
        args.push("-o".to_string());
        args.push(format!("HostKeyAlgorithms={algos}"));
    }

    if canary {
        args.push("-o".to_string());
        args.push("ControlMaster=no".to_string());
        args.push("-o".to_string());
        args.push("ControlPath=none".to_string());
        args.push("-o".to_string());
        args.push("ConnectTimeout=8".to_string());
    }

    if let Some(identity) = &profile.identity_file {
        args.push("-i".to_string());
        args.push(identity.clone());
    }
    if let Some(port) = profile.port {
        args.push("-p".to_string());
        args.push(port.to_string());
    }
    args.push(profile.target.clone());
    args
}

fn known_hosts_has_entry(known_hosts_path: &str, host_token: &str) -> bool {
    let Ok(content) = fs::read_to_string(known_hosts_path) else {
        return false;
    };
    content.lines().any(|raw| {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            return false;
        }
        line.split_whitespace()
            .next()
            .is_some_and(|cols| cols.split(',').any(|entry| entry == host_token))
    })
}

fn resolve_canary_host_key_alias(profile: &HostProfile, verify_port: u16) -> Option<String> {
    let host = profile
        .target
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(&profile.target);
    let target_token = if verify_port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{verify_port}")
    };
    if known_hosts_has_entry(&profile.known_hosts_file, &target_token) {
        return None;
    }
    if known_hosts_has_entry(&profile.known_hosts_file, host) {
        return Some(host.to_string());
    }
    if let Some(old_port) = profile.port {
        if old_port != 22 {
            let old_token = format!("[{host}]:{old_port}");
            if known_hosts_has_entry(&profile.known_hosts_file, &old_token) {
                return Some(old_token);
            }
        }
    }
    None
}

fn pinned_host_key_algorithms_with_alias(
    profile: &HostProfile,
    host_key_alias: Option<&str>,
) -> Option<String> {
    let content = fs::read_to_string(&profile.known_hosts_file).ok()?;
    let host = profile
        .target
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(&profile.target);
    let expected_entry = match host_key_alias {
        Some(alias) => alias.to_string(),
        None => match profile.port {
            Some(p) if p != 22 => format!("[{host}]:{p}"),
            _ => host.to_string(),
        },
    };
    let mut algos: Vec<String> = Vec::new();
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hosts_col) = parts.next() else {
            continue;
        };
        let Some(algo) = parts.next() else {
            continue;
        };
        if hosts_col.split(',').any(|entry| entry == expected_entry) {
            let expanded: &[&str] = if algo == "ssh-rsa" {
                &["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
            } else {
                &[algo]
            };
            for candidate in expanded {
                if !algos.iter().any(|a| a == candidate) {
                    algos.push((*candidate).to_string());
                }
            }
        }
    }
    if algos.is_empty() {
        None
    } else {
        Some(algos.join(","))
    }
}

pub fn classify_ssh_stderr(stderr: &str) -> Option<ErrorCode> {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("remote host identification has changed")
        || lower.contains("host key verification failed")
        || lower.contains("no matching host key type")
        || lower.contains("offending")
    {
        return Some(ErrorCode::HostKeyMismatch);
    }
    None
}

pub fn send_request(
    profile: &HostProfile,
    req: &Request,
    canary: bool,
) -> Result<Response, ErrorDetail> {
    send_request_with_alias(profile, req, canary, None)
}

fn send_request_with_alias(
    profile: &HostProfile,
    req: &Request,
    canary: bool,
    host_key_alias: Option<&str>,
) -> Result<Response, ErrorDetail> {
    let ssh_bin = std::env::var("SSH_TX_SSH_BIN").unwrap_or_else(|_| "ssh".to_string());
    let payload = serde_json::to_string(req).map_err(|e| ErrorDetail {
        code: ErrorCode::ProtocolInvalid,
        message: e.to_string(),
    })?;

    let args = build_ssh_args_with_alias(profile, canary, host_key_alias);
    let mut child = Command::new(&ssh_bin)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ErrorDetail {
            code: ErrorCode::HealthcheckFailed,
            message: format!("failed to spawn {ssh_bin}: {e}"),
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
        let _ = stdin.write_all(b"\n");
        let _ = stdin.flush();
    }

    let output = child.wait_with_output().map_err(|e| ErrorDetail {
        code: ErrorCode::HealthcheckFailed,
        message: format!("ssh invocation error: {e}"),
    })?;

    if !output.stdout.is_empty() {
        let line = read_framed_line(&output.stdout[..], MAX_RESPONSE_BYTES).map_err(|code| {
            ErrorDetail {
                code,
                message: "invalid framed response from remote bridge".to_string(),
            }
        })?;
        let resp: Response = serde_json::from_str(&line).map_err(|_| ErrorDetail {
            code: ErrorCode::ProtocolInvalid,
            message: "invalid JSON response from remote bridge".to_string(),
        })?;
        return Ok(resp);
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let code = classify_ssh_stderr(&stderr).unwrap_or(ErrorCode::HealthcheckFailed);
    Err(ErrorDetail {
        code,
        message: stderr.trim().to_string(),
    })
}

pub fn inspect_host(profile: &HostProfile) -> Result<Response, ErrorDetail> {
    inspect_resource(profile, Resource::Sshd, None)
}

pub fn inspect_resource(
    profile: &HostProfile,
    resource: Resource,
    target_user: Option<String>,
) -> Result<Response, ErrorDetail> {
    let req = Request::Inspect {
        version: PROTOCOL_VERSION,
        resource,
        target_user,
    };
    send_request(profile, &req, false)
}

pub fn status_tx(profile: &HostProfile, tx_id: &str) -> Result<Response, ErrorDetail> {
    let req = Request::Status {
        version: PROTOCOL_VERSION,
        tx_id: tx_id.to_string(),
    };
    send_request(profile, &req, false)
}

pub fn rollback_tx(
    profile: &HostProfile,
    tx_id: &str,
    commit_token: &str,
) -> Result<Response, ErrorDetail> {
    let req = Request::Rollback {
        version: PROTOCOL_VERSION,
        tx_id: tx_id.to_string(),
        commit_token: commit_token.to_string(),
    };
    send_request(profile, &req, false)
}

pub fn apply_sshd_transaction(
    profile: &HostProfile,
    changes: Vec<Change>,
    timeout_seconds: u64,
) -> ApplySummary {
    apply_transaction(
        profile,
        Resource::Sshd,
        changes,
        timeout_seconds,
        CanaryOverrides::default(),
    )
}

pub fn audit_log(profile: &HostProfile, limit: u32) -> Result<Response, ErrorDetail> {
    let req = Request::Audit {
        version: PROTOCOL_VERSION,
        limit,
    };
    send_request(profile, &req, false)
}

pub fn apply_transaction(
    profile: &HostProfile,
    resource: Resource,
    changes: Vec<Change>,
    timeout_seconds: u64,
    overrides: CanaryOverrides,
) -> ApplySummary {
    apply_transaction_with(
        profile,
        resource,
        changes,
        timeout_seconds,
        overrides,
        &ApplyOptions::default(),
    )
}

/// Polls `status` over fresh SSH connections until the guardian reports a terminal state
/// (the watchdog fires at `timeout_seconds`), or until a grace period elapses.
pub fn wait_for_resolution(
    profile: &HostProfile,
    tx_id: &str,
    timeout_seconds: u64,
) -> Option<(ClientTxState, u64)> {
    let start = std::time::Instant::now();
    let limit = std::time::Duration::from_secs(timeout_seconds + 45);
    let req = Request::Status {
        version: PROTOCOL_VERSION,
        tx_id: tx_id.to_string(),
    };
    while start.elapsed() < limit {
        if let Ok(resp) = send_request_with_alias(profile, &req, true, None) {
            if matches!(
                resp.state,
                TxState::Committed
                    | TxState::RolledBack
                    | TxState::RecoveryRequired
                    | TxState::RollbackFailed
            ) {
                return Some((resp.state.into(), start.elapsed().as_secs()));
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
    None
}

pub fn apply_transaction_with(
    profile: &HostProfile,
    resource: Resource,
    changes: Vec<Change>,
    timeout_seconds: u64,
    overrides: CanaryOverrides,
    opts: &ApplyOptions,
) -> ApplySummary {
    let mut summary =
        apply_transaction_inner(profile, resource, changes, timeout_seconds, overrides, opts);
    if opts.wait_for_watchdog && summary.state == ClientTxState::UncertainPendingWatchdog {
        let resolution = wait_for_resolution(profile, &summary.tx_id, timeout_seconds);
        let watchdog = match resolution {
            Some((state, waited)) => {
                summary.state = state;
                serde_json::json!({ "final_state": state, "waited_seconds": waited })
            }
            None => {
                serde_json::json!({ "final_state": null, "note": "host still unreachable; check `ssh-tx status` later" })
            }
        };
        summary.data = Some(serde_json::json!({ "watchdog": watchdog }));
    }
    summary
}

fn apply_transaction_inner(
    profile: &HostProfile,
    resource: Resource,
    changes: Vec<Change>,
    timeout_seconds: u64,
    overrides: CanaryOverrides,
    opts: &ApplyOptions,
) -> ApplySummary {
    let tx_id = match random_hex(16) {
        Ok(id) => id,
        Err(code) => {
            return ApplySummary {
                state: ClientTxState::Idle,
                tx_id: String::new(),
                service_health_ok: false,
                ssh_access_verified: false,
                error: Some(ErrorDetail {
                    code,
                    message: "entropy generation failed".to_string(),
                }),
                data: None,
            };
        }
    };

    let apply_req = Request::Apply {
        version: PROTOCOL_VERSION,
        resource,
        tx_id: tx_id.clone(),
        timeout_seconds,
        reload_service: resource.requires_reload(),
        changes,
        dry_run: opts.dry_run,
        initiator: opts.initiator.clone(),
    };

    let apply_resp = match send_request(profile, &apply_req, false) {
        Ok(r) => r,
        Err(err) => {
            let state = if err.code == ErrorCode::HostKeyMismatch || opts.dry_run {
                ClientTxState::Idle
            } else {
                ClientTxState::UncertainPendingWatchdog
            };
            return ApplySummary {
                state,
                tx_id,
                service_health_ok: false,
                ssh_access_verified: false,
                error: Some(err),
                data: None,
            };
        }
    };

    if opts.dry_run || !apply_resp.ok || apply_resp.state != TxState::PendingCommit {
        return ApplySummary {
            state: apply_resp.state.into(),
            tx_id,
            service_health_ok: apply_resp.service_health_ok,
            ssh_access_verified: apply_resp.ssh_access_verified,
            error: apply_resp.error,
            data: if opts.dry_run { apply_resp.data } else { None },
        };
    }

    let Some(token) = apply_resp
        .data
        .as_ref()
        .and_then(|d| d.get("commit_token"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return ApplySummary {
            state: ClientTxState::UncertainPendingWatchdog,
            tx_id,
            service_health_ok: apply_resp.service_health_ok,
            ssh_access_verified: false,
            error: Some(ErrorDetail {
                code: ErrorCode::ProtocolInvalid,
                message: "missing commit_token in PENDING_COMMIT response".to_string(),
            }),
            data: None,
        };
    };

    let mut canary_profile = profile.clone();
    if let Some(id) = overrides.identity_file {
        canary_profile.identity_file = Some(id);
    }
    let mut host_key_alias: Option<String> = None;
    if let Some(new_port) = overrides.port {
        canary_profile.port = Some(new_port);
        if new_port != profile.port.unwrap_or(22) {
            host_key_alias = resolve_canary_host_key_alias(profile, new_port);
        }
    }

    let commit_req = Request::Commit {
        version: PROTOCOL_VERSION,
        tx_id: tx_id.clone(),
        commit_token: token,
    };

    match send_request_with_alias(
        &canary_profile,
        &commit_req,
        true,
        host_key_alias.as_deref(),
    ) {
        Ok(commit_resp) => ApplySummary {
            state: commit_resp.state.into(),
            tx_id,
            service_health_ok: commit_resp.service_health_ok,
            ssh_access_verified: commit_resp.ssh_access_verified,
            error: commit_resp.error,
            data: None,
        },
        Err(err) => ApplySummary {
            state: ClientTxState::UncertainPendingWatchdog,
            tx_id,
            service_health_ok: apply_resp.service_health_ok,
            ssh_access_verified: false,
            error: Some(err),
            data: None,
        },
    }
}

#[cfg(test)]
mod change_input_tests {
    use super::*;

    #[test]
    fn expected_sha256_missing_null_or_given() {
        let missing: ChangeInput =
            serde_json::from_str(r#"{"path":"/etc/nftables.conf","action":"delete"}"#).unwrap();
        assert_eq!(missing.expected_sha256, None);
        let null: ChangeInput = serde_json::from_str(
            r#"{"path":"/etc/nftables.conf","action":"delete","expected_sha256":null}"#,
        )
        .unwrap();
        assert_eq!(null.expected_sha256, Some(None));
        let given: ChangeInput = serde_json::from_str(
            r#"{"path":"/etc/nftables.conf","action":"delete","expected_sha256":"ab"}"#,
        )
        .unwrap();
        assert_eq!(given.expected_sha256, Some(Some("ab".to_string())));
        assert!(serde_json::from_str::<ChangeInput>(
            r#"{"path":"/x","action":"delete","extra":1}"#
        )
        .is_err());
    }

    #[test]
    fn authorized_keys_user_from_path() {
        assert_eq!(
            authorized_keys_user("/root/.ssh/authorized_keys").as_deref(),
            Some("root")
        );
        assert_eq!(
            authorized_keys_user("/home/ops/.ssh/authorized_keys").as_deref(),
            Some("ops")
        );
        assert_eq!(authorized_keys_user("/home/a/b/.ssh/authorized_keys"), None);
        assert_eq!(authorized_keys_user("/home//.ssh/authorized_keys"), None);
        assert_eq!(authorized_keys_user("/etc/passwd"), None);
    }

    #[test]
    fn tilde_expansion() {
        assert_eq!(expand_tilde("/abs/known_hosts"), "/abs/known_hosts");
        assert_eq!(expand_tilde("~user/x"), "~user/x");
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .unwrap();
        assert_eq!(
            expand_tilde("~/.ssh/kh"),
            Path::new(&home).join(".ssh/kh").to_string_lossy()
        );
    }
}
