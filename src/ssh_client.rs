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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplySummary {
    pub state: ClientTxState,
    pub tx_id: String,
    pub service_health_ok: bool,
    pub ssh_access_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
}

pub fn load_hosts_config(path: &Path) -> Result<HashMap<String, HostProfile>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("failed to read hosts file {}: {e}", path.display()))?;
    serde_json::from_str(&content)
        .map_err(|e| format!("failed to parse hosts file {}: {e}", path.display()))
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

pub fn apply_transaction(
    profile: &HostProfile,
    resource: Resource,
    changes: Vec<Change>,
    timeout_seconds: u64,
    overrides: CanaryOverrides,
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
            };
        }
    };

    let apply_req = Request::Apply {
        version: PROTOCOL_VERSION,
        resource,
        tx_id: tx_id.clone(),
        timeout_seconds,
        reload_service: resource == Resource::Sshd,
        changes,
    };

    let apply_resp = match send_request(profile, &apply_req, false) {
        Ok(r) => r,
        Err(err) => {
            let state = if err.code == ErrorCode::HostKeyMismatch {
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
            };
        }
    };

    if !apply_resp.ok || apply_resp.state != TxState::PendingCommit {
        return ApplySummary {
            state: apply_resp.state.into(),
            tx_id,
            service_health_ok: apply_resp.service_health_ok,
            ssh_access_verified: apply_resp.ssh_access_verified,
            error: apply_resp.error,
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
        },
        Err(err) => ApplySummary {
            state: ClientTxState::UncertainPendingWatchdog,
            tx_id,
            service_health_ok: apply_resp.service_health_ok,
            ssh_access_verified: false,
            error: Some(err),
        },
    }
}
