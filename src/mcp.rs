use crate::protocol::{
    Resource, DEFAULT_AUDIT_LIMIT, DEFAULT_TIMEOUT_SECONDS, MAX_AUDIT_LIMIT, MAX_CHANGES,
    MAX_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS,
};
use crate::ssh_client::{
    apply_transaction_with, audit_log, inspect_resource, resolve_changes, ApplyOptions,
    CanaryOverrides, ChangeInput, HostProfile,
};

/// Fills missing `expected_sha256` values, then applies.
fn resolve_and_apply(
    id: Value,
    profile: &HostProfile,
    resource: Resource,
    inputs: Vec<ChangeInput>,
    timeout: u64,
    overrides: CanaryOverrides,
    opts: &ApplyOptions,
) -> JsonRpcResponse {
    let changes = match resolve_changes(profile, resource, inputs) {
        Ok(c) => c,
        Err(err) => return tool_json_result(id, json!({ "ok": false, "error": err }), true),
    };
    let summary = apply_transaction_with(profile, resource, changes, timeout, overrides, opts);
    let is_err = summary.error.is_some();
    tool_json_result(id, json!(summary), is_err)
}
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

pub fn handle_mcp_line(line: &str, hosts: &HashMap<String, HostProfile>) -> Option<String> {
    let clean = line.trim_start_matches('\u{feff}');
    let req: JsonRpcRequest = match serde_json::from_str(clean) {
        Ok(r) => r,
        Err(e) => {
            let resp = JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcError {
                    code: -32700,
                    message: format!("parse error: {e}"),
                }),
            };
            return serde_json::to_string(&resp).ok();
        }
    };

    // Notifications (no id) get no JSON-RPC response.
    let id = req.id?;

    if req.jsonrpc != "2.0" {
        return serde_json::to_string(&JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32600,
                message: "invalid jsonrpc version".to_string(),
            }),
        })
        .ok();
    }

    let resp = match req.method.as_str() {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "ssh-tx", "version": env!("CARGO_PKG_VERSION") }
            })),
            error: None,
        },
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(tools_list_payload()),
            error: None,
        },
        "tools/call" => dispatch_tool_call(id, &req.params, hosts),
        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("method not found: {}", req.method),
            }),
        },
    };

    serde_json::to_string(&resp).ok()
}

fn tools_list_payload() -> Value {
    let dry_run = json!({ "type": "boolean", "default": false, "description": "Validate only (paths, sha256 preconditions, staged syntax check, lockout lint, diff). Nothing is changed. Recommended before every real apply." });
    let sha_field = json!({ "type": ["string", "null"], "description": "Optional. sha256 of the file you based this change on (from ssh_tx_inspect), or null if the file must not exist. Omit it and the current sha256 is read just before applying; pass it to also catch edits made since you inspected." });
    let wait = json!({ "type": "boolean", "default": false, "description": "If the Canary fails, keep polling until the server watchdog has rolled back, and report the final state (blocks up to timeout_seconds + 45s)." });
    json!({
        "tools": [
            {
                "name": "ssh_tx_inspect",
                "description": "Inspect sshd configuration (/etc/ssh/sshd_config*), authorized_keys, or the firewall configuration (nftables / ufw / firewalld) on a protected Linux host (read-only). Returns file paths with sha256 values to use as expected_sha256.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["host"],
                    "properties": {
                        "host": { "type": "string", "description": "Configured host alias in hosts.json" },
                        "resource": { "type": "string", "enum": ["sshd", "authorized_keys", "firewall"], "default": "sshd" },
                        "target_user": { "type": "string", "description": "Target Linux username when resource is authorized_keys" }
                    }
                }
            },
            {
                "name": "ssh_tx_apply_firewall",
                "description": "Apply transactional firewall changes with snapshot of files AND live ruleset, server-side watchdog auto-rollback, and Canary SSH verification. Paths: /etc/nftables.conf, /etc/nftables.d/<name>.nft (nftables); /etc/ufw/{user,user6,before,before6,after,after6}.rules (ufw); /etc/firewalld/firewalld.conf, /etc/firewalld/zones/<name>.xml (firewalld). One backend per transaction. If the new rules block SSH, the commit never arrives and the server restores the previous ruleset automatically.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["host", "changes"],
                    "properties": {
                        "host": { "type": "string", "description": "Configured host alias in hosts.json" },
                        "timeout_seconds": { "type": "integer", "minimum": 15, "maximum": 120, "default": 45 },
                        "dry_run": dry_run,
                        "wait_for_rollback": wait,
                        "changes": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 16,
                            "items": {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["path", "action"],
                                "properties": {
                                    "path": { "type": "string" },
                                    "action": { "type": "string", "enum": ["write", "delete"] },
                                    "content_base64": { "type": "string" },
                                    "expected_sha256": sha_field.clone()
                                }
                            }
                        }
                    }
                }
            },
            {
                "name": "ssh_tx_audit",
                "description": "Read the most recent entries of the server-side audit log (applies, dry-runs, commits, rollbacks, watchdog and boot recoveries).",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["host"],
                    "properties": {
                        "host": { "type": "string", "description": "Configured host alias in hosts.json" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": MAX_AUDIT_LIMIT, "default": DEFAULT_AUDIT_LIMIT }
                    }
                }
            },
            {
                "name": "ssh_tx_apply_sshd",
                "description": "Apply transactional sshd config changes (including Port updates under ssh.socket or ssh.service) with snapshot, watchdog auto-rollback, and Canary SSH verification.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["host", "changes"],
                    "properties": {
                        "host": { "type": "string", "description": "Configured host alias in hosts.json" },
                        "timeout_seconds": { "type": "integer", "minimum": 15, "maximum": 120, "default": 45 },
                        "dry_run": dry_run,
                        "wait_for_rollback": wait,
                        "verify_port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Expected SSH port for Canary verification after applying Port changes" },
                        "changes": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 16,
                            "items": {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["path", "action"],
                                "properties": {
                                    "path": { "type": "string" },
                                    "action": { "type": "string", "enum": ["write", "delete"] },
                                    "content_base64": { "type": "string" },
                                    "expected_sha256": sha_field.clone()
                                }
                            }
                        }
                    }
                }
            },
            {
                "name": "ssh_tx_apply_authorized_keys",
                "description": "Apply transactional authorized_keys changes with OpenSSH syntax/forced-command validation, watchdog auto-rollback, and Canary key verification.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["host", "changes"],
                    "properties": {
                        "host": { "type": "string", "description": "Configured host alias in hosts.json" },
                        "timeout_seconds": { "type": "integer", "minimum": 15, "maximum": 120, "default": 45 },
                        "dry_run": dry_run,
                        "wait_for_rollback": wait,
                        "verify_identity": { "type": "string", "description": "Path to new private key for Canary verification during key rotation" },
                        "changes": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 16,
                            "items": {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["path", "action", "content_base64"],
                                "properties": {
                                    "path": { "type": "string" },
                                    "action": { "type": "string", "enum": ["write"] },
                                    "content_base64": { "type": "string" },
                                    "expected_sha256": sha_field.clone()
                                }
                            }
                        }
                    }
                }
            }
        ]
    })
}

fn parse_apply_common(
    id: &Value,
    args: &Value,
    hosts: &HashMap<String, HostProfile>,
) -> Result<(HostProfile, Vec<ChangeInput>, u64), JsonRpcResponse> {
    let Some(host) = args.get("host").and_then(|v| v.as_str()) else {
        return Err(tool_text_error(
            id.clone(),
            "missing required argument: host",
        ));
    };
    let Some(profile) = hosts.get(host) else {
        return Err(tool_text_error(
            id.clone(),
            &format!("unknown host alias: {host}"),
        ));
    };
    let changes_val = args.get("changes").cloned().unwrap_or(Value::Null);
    let changes: Vec<ChangeInput> = match serde_json::from_value(changes_val) {
        Ok(c) => c,
        Err(e) => {
            return Err(tool_text_error(
                id.clone(),
                &format!("invalid changes array: {e}"),
            ))
        }
    };
    if changes.is_empty() || changes.len() > MAX_CHANGES {
        return Err(tool_text_error(
            id.clone(),
            &format!("changes must contain 1..={MAX_CHANGES} entries"),
        ));
    }
    let timeout = match args.get("timeout_seconds") {
        None => DEFAULT_TIMEOUT_SECONDS,
        Some(v) => match v.as_u64() {
            Some(t) if (MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&t) => t,
            _ => {
                return Err(tool_text_error(
                    id.clone(),
                    &format!(
                        "timeout_seconds must be an integer in {MIN_TIMEOUT_SECONDS}..={MAX_TIMEOUT_SECONDS}"
                    ),
                ));
            }
        },
    };
    Ok((profile.clone(), changes, timeout))
}

fn parse_apply_opts(id: &Value, args: &Value) -> Result<ApplyOptions, JsonRpcResponse> {
    let flag = |name: &str| -> Result<bool, JsonRpcResponse> {
        match args.get(name) {
            None => Ok(false),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| tool_text_error(id.clone(), &format!("{name} must be a boolean"))),
        }
    };
    Ok(ApplyOptions {
        dry_run: flag("dry_run")?,
        initiator: Some("mcp".to_string()),
        wait_for_watchdog: flag("wait_for_rollback")?,
    })
}

fn reject_unknown_args(
    id: &Value,
    args: &Value,
    tool: &str,
    allowed: &[&str],
) -> Option<JsonRpcResponse> {
    let obj = args.as_object()?;
    if obj.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Some(tool_text_error(
            id.clone(),
            &format!("unknown argument for {tool}"),
        ));
    }
    None
}

fn dispatch_tool_call(
    id: Value,
    params: &Value,
    hosts: &HashMap<String, HostProfile>,
) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32602,
                message: "missing tool name".to_string(),
            }),
        };
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "ssh_tx_inspect" => {
            if let Some(obj) = args.as_object() {
                if obj
                    .keys()
                    .any(|k| !matches!(k.as_str(), "host" | "resource" | "target_user"))
                {
                    return tool_text_error(id, "unknown argument for ssh_tx_inspect");
                }
            }
            let Some(host) = args.get("host").and_then(|v| v.as_str()) else {
                return tool_text_error(id, "missing required argument: host");
            };
            let Some(profile) = hosts.get(host) else {
                return tool_text_error(id, &format!("unknown host alias: {host}"));
            };
            let resource = match args.get("resource") {
                None => Resource::Sshd,
                Some(v) => match v.as_str() {
                    Some("sshd") => Resource::Sshd,
                    Some("authorized_keys") => Resource::AuthorizedKeys,
                    Some("firewall") => Resource::Firewall,
                    _ => {
                        return tool_text_error(
                            id,
                            "invalid resource; expected sshd, authorized_keys or firewall",
                        )
                    }
                },
            };
            let target_user = match args.get("target_user") {
                None => None,
                Some(v) => match v.as_str() {
                    Some(u) => Some(u.to_string()),
                    None => return tool_text_error(id, "target_user must be a string"),
                },
            };
            match inspect_resource(profile, resource, target_user) {
                Ok(resp) => tool_json_result(id, json!(resp), !resp.ok),
                Err(err) => tool_json_result(id, json!({ "ok": false, "error": err }), true),
            }
        }
        "ssh_tx_audit" => {
            if let Some(err) = reject_unknown_args(&id, &args, name, &["host", "limit"]) {
                return err;
            }
            let Some(host) = args.get("host").and_then(|v| v.as_str()) else {
                return tool_text_error(id, "missing required argument: host");
            };
            let Some(profile) = hosts.get(host) else {
                return tool_text_error(id, &format!("unknown host alias: {host}"));
            };
            let limit = match args.get("limit") {
                None => DEFAULT_AUDIT_LIMIT,
                Some(v) => match v.as_u64() {
                    Some(l) if (1..=u64::from(MAX_AUDIT_LIMIT)).contains(&l) => l as u32,
                    _ => {
                        return tool_text_error(
                            id,
                            &format!("limit must be an integer in 1..={MAX_AUDIT_LIMIT}"),
                        )
                    }
                },
            };
            match audit_log(profile, limit) {
                Ok(resp) => tool_json_result(id, json!(resp), !resp.ok),
                Err(err) => tool_json_result(id, json!({ "ok": false, "error": err }), true),
            }
        }
        "ssh_tx_apply_firewall" => {
            if let Some(err) = reject_unknown_args(
                &id,
                &args,
                name,
                &[
                    "host",
                    "changes",
                    "timeout_seconds",
                    "dry_run",
                    "wait_for_rollback",
                ],
            ) {
                return err;
            }
            let opts = match parse_apply_opts(&id, &args) {
                Ok(o) => o,
                Err(e) => return e,
            };
            let (profile, changes, timeout) = match parse_apply_common(&id, &args, hosts) {
                Ok(parsed) => parsed,
                Err(err_resp) => return err_resp,
            };
            resolve_and_apply(
                id,
                &profile,
                Resource::Firewall,
                changes,
                timeout,
                CanaryOverrides::default(),
                &opts,
            )
        }
        "ssh_tx_apply_sshd" => {
            if let Some(err) = reject_unknown_args(
                &id,
                &args,
                name,
                &[
                    "host",
                    "changes",
                    "timeout_seconds",
                    "verify_port",
                    "dry_run",
                    "wait_for_rollback",
                ],
            ) {
                return err;
            }
            let opts = match parse_apply_opts(&id, &args) {
                Ok(o) => o,
                Err(e) => return e,
            };
            let verify_port = match args.get("verify_port") {
                None => None,
                Some(v) => match v.as_u64().and_then(|p| u16::try_from(p).ok()) {
                    Some(p) if p >= 1 => Some(p),
                    _ => return tool_text_error(id, "verify_port must be an integer in 1..=65535"),
                },
            };
            let (profile, changes, timeout) = match parse_apply_common(&id, &args, hosts) {
                Ok(parsed) => parsed,
                Err(err_resp) => return err_resp,
            };
            let overrides = CanaryOverrides {
                port: verify_port,
                identity_file: None,
            };
            resolve_and_apply(
                id,
                &profile,
                Resource::Sshd,
                changes,
                timeout,
                overrides,
                &opts,
            )
        }
        "ssh_tx_apply_authorized_keys" => {
            if let Some(err) = reject_unknown_args(
                &id,
                &args,
                name,
                &[
                    "host",
                    "changes",
                    "timeout_seconds",
                    "verify_identity",
                    "dry_run",
                    "wait_for_rollback",
                ],
            ) {
                return err;
            }
            let opts = match parse_apply_opts(&id, &args) {
                Ok(o) => o,
                Err(e) => return e,
            };
            let verify_identity = match args.get("verify_identity") {
                None => None,
                Some(v) => match v.as_str() {
                    Some(s) if !s.is_empty() => Some(s.to_string()),
                    _ => return tool_text_error(id, "verify_identity must be a non-empty string"),
                },
            };
            let (profile, changes, timeout) = match parse_apply_common(&id, &args, hosts) {
                Ok(parsed) => parsed,
                Err(err_resp) => return err_resp,
            };
            let overrides = CanaryOverrides {
                port: None,
                identity_file: verify_identity,
            };
            resolve_and_apply(
                id,
                &profile,
                Resource::AuthorizedKeys,
                changes,
                timeout,
                overrides,
                &opts,
            )
        }
        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("unknown tool: {name}"),
            }),
        },
    }
}

fn tool_json_result(id: Value, payload: Value, is_error: bool) -> JsonRpcResponse {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: Some(json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": payload,
            "isError": is_error
        })),
        error: None,
    }
}

fn tool_text_error(id: Value, msg: &str) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: Some(json!({
            "content": [{ "type": "text", "text": msg }],
            "isError": true
        })),
        error: None,
    }
}

pub fn run_mcp_stdio(hosts: &HashMap<String, HostProfile>) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line_res in stdin.lock().lines() {
        let line = line_res?;
        if line.trim_start_matches('\u{feff}').trim().is_empty() {
            continue;
        }
        if let Some(reply) = handle_mcp_line(&line, hosts) {
            out.write_all(reply.as_bytes())?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
    }
    Ok(())
}
