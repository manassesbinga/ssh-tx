use crate::protocol::ErrorCode;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;

pub const SOCKET_PORT_DROPIN_LOGICAL: &str = "/etc/systemd/system/ssh.socket.d/99-ssh-tx-port.conf";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatInfo {
    pub comm: String,
    pub state: char,
    pub ppid: i32,
    pub starttime: u64,
}

/// Validates `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/<name>.conf` lexically.
pub fn validate_sshd_path_lexical(path: &str) -> Result<(), ErrorCode> {
    if path.as_bytes().contains(&0) {
        return Err(ErrorCode::ProtocolInvalid);
    }
    if path.ends_with('/') || !path.starts_with('/') {
        return Err(ErrorCode::PathForbidden);
    }
    if path.contains("..") || path.split('/').any(|seg| seg == ".") {
        return Err(ErrorCode::PathForbidden);
    }
    if path == "/etc/ssh/sshd_config" {
        return Ok(());
    }
    let prefix = "/etc/ssh/sshd_config.d/";
    if let Some(name) = path.strip_prefix(prefix) {
        if is_valid_conf_filename(name) {
            return Ok(());
        }
    }
    Err(ErrorCode::PathForbidden)
}

fn is_valid_conf_filename(name: &str) -> bool {
    if name.contains('/') || !name.ends_with(".conf") {
        return false;
    }
    let stem = &name[..name.len() - 5];
    if stem.is_empty() || stem.len() > 64 {
        return false;
    }
    let bytes = stem.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Extracts normalized `Port` directives from an sshd config snippet.
pub fn extract_port_directives(content: &str) -> Vec<String> {
    let mut ports = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key, rest) = split_keyword_and_value(trimmed);
        if key.eq_ignore_ascii_case("port") {
            let without_comment = rest.split('#').next().unwrap_or("");
            let val = without_comment
                .trim()
                .trim_matches(|c: char| c == '"' || c == '\'');
            if !val.is_empty() {
                ports.push(val.to_string());
            }
        }
    }
    ports
}

fn split_keyword_and_value(line: &str) -> (&str, &str) {
    let mut split_idx = None;
    for (i, ch) in line.char_indices() {
        if ch.is_ascii_whitespace() || ch == '=' {
            split_idx = Some(i);
            break;
        }
    }
    match split_idx {
        Some(idx) => {
            let key = &line[..idx];
            let rest =
                line[idx..].trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '=');
            (key, rest)
        }
        None => (line, ""),
    }
}

pub fn is_valid_posix_username(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Validates `/root/.ssh/authorized_keys` or `/home/<user>/.ssh/authorized_keys` lexically.
pub fn validate_authorized_keys_path_lexical(path: &str) -> Result<String, ErrorCode> {
    if path.as_bytes().contains(&0) {
        return Err(ErrorCode::ProtocolInvalid);
    }
    if path.ends_with('/') || !path.starts_with('/') {
        return Err(ErrorCode::PathForbidden);
    }
    if path.contains("..") || path.split('/').any(|seg| seg == ".") {
        return Err(ErrorCode::PathForbidden);
    }
    if path == "/root/.ssh/authorized_keys" {
        return Ok("root".to_string());
    }
    if let Some(rest) = path.strip_prefix("/home/") {
        if let Some(user) = rest.strip_suffix("/.ssh/authorized_keys") {
            if !user.contains('/') && is_valid_posix_username(user) {
                return Ok(user.to_string());
            }
        }
    }
    Err(ErrorCode::PathForbidden)
}

fn is_supported_ssh_key_type(tok: &str) -> bool {
    matches!(
        tok,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    )
}

/// Splits an `authorized_keys` line into tokens separated by unquoted ASCII whitespace.
fn split_unquoted_tokens(line: &str) -> Result<Vec<(usize, &str)>, ErrorCode> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut in_quotes = false;
        while i < bytes.len() {
            if bytes[i] == b'\\' && in_quotes && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_quotes = !in_quotes;
                i += 1;
                continue;
            }
            if !in_quotes && bytes[i].is_ascii_whitespace() {
                break;
            }
            i += 1;
        }
        if in_quotes {
            return Err(ErrorCode::ValidationFailed);
        }
        tokens.push((start, &line[start..i]));
    }
    Ok(tokens)
}

fn split_options_csv(options: &str) -> Vec<&str> {
    let bytes = options.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_quotes = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' && in_quotes && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_quotes = !in_quotes;
        } else if bytes[i] == b',' && !in_quotes {
            out.push(options[start..i].trim());
            start = i + 1;
        }
        i += 1;
    }
    if start <= bytes.len() {
        out.push(options[start..].trim());
    }
    out
}

/// Validates OpenSSH `authorized_keys` file content and returns the key count.
pub fn validate_authorized_keys_content(
    content: &str,
    require_bridge_forced_command: bool,
) -> Result<usize, ErrorCode> {
    if content.as_bytes().contains(&0) {
        return Err(ErrorCode::ValidationFailed);
    }
    let mut key_count = 0usize;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens = split_unquoted_tokens(trimmed)?;
        let Some((key_idx, _)) = tokens
            .iter()
            .enumerate()
            .find(|(_, (_, tok))| is_supported_ssh_key_type(tok))
        else {
            return Err(ErrorCode::ValidationFailed);
        };
        if key_idx > 1 {
            // Multiple whitespace-separated tokens before key type indicates malformed options.
            return Err(ErrorCode::ValidationFailed);
        }
        let Some((_, b64_tok)) = tokens.get(key_idx + 1) else {
            return Err(ErrorCode::ValidationFailed);
        };
        let decoded = BASE64
            .decode(b64_tok.as_bytes())
            .map_err(|_| ErrorCode::ValidationFailed)?;
        if decoded.len() < 16 {
            return Err(ErrorCode::ValidationFailed);
        }
        if require_bridge_forced_command {
            if key_idx != 1 {
                return Err(ErrorCode::ValidationFailed);
            }
            let opts = split_options_csv(tokens[0].1);
            let has_restrict = opts.contains(&"restrict");
            let has_cmd = opts.contains(&"command=\"/usr/local/bin/ssh-tx-bridge\"");
            if !has_restrict || !has_cmd {
                return Err(ErrorCode::ValidationFailed);
            }
        }
        key_count += 1;
    }
    if key_count == 0 {
        return Err(ErrorCode::ValidationFailed);
    }
    Ok(key_count)
}

/// Renders a systemd socket drop-in overriding `ListenStream` ports, or `None` for default `[22]`.
pub fn render_socket_port_dropin(ports: &[u16]) -> Option<String> {
    if ports.is_empty() || ports == [22] {
        return None;
    }
    let mut out = String::from("# Managed by ssh-tx\n[Socket]\nListenStream=\n");
    for p in ports {
        out.push_str(&format!("ListenStream={p}\n"));
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Firewall resource (v0.3+)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallBackend {
    Nftables,
    Ufw,
    Firewalld,
}

impl FirewallBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Ufw => "ufw",
            Self::Firewalld => "firewalld",
        }
    }

    pub fn service_unit(self) -> &'static str {
        match self {
            Self::Nftables => "nftables.service",
            Self::Ufw => "ufw.service",
            Self::Firewalld => "firewalld.service",
        }
    }

    /// Logical paths of the fixed (non drop-in) files managed for this backend.
    pub fn fixed_paths(self) -> &'static [&'static str] {
        match self {
            Self::Nftables => &[NFT_MAIN_CONF],
            Self::Ufw => UFW_RULE_FILES,
            Self::Firewalld => &[FIREWALLD_MAIN_CONF],
        }
    }

    /// Directory holding managed drop-ins for this backend, with the required extension.
    pub fn dropin_dir(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Nftables => Some((NFT_DROPIN_DIR, ".nft")),
            Self::Ufw => None,
            Self::Firewalld => Some((FIREWALLD_ZONES_DIR, ".xml")),
        }
    }
}

pub const NFT_MAIN_CONF: &str = "/etc/nftables.conf";
pub const NFT_DROPIN_DIR: &str = "/etc/nftables.d";
pub const FIREWALLD_MAIN_CONF: &str = "/etc/firewalld/firewalld.conf";
pub const FIREWALLD_ZONES_DIR: &str = "/etc/firewalld/zones";
pub const UFW_RULE_FILES: &[&str] = &[
    "/etc/ufw/user.rules",
    "/etc/ufw/user6.rules",
    "/etc/ufw/before.rules",
    "/etc/ufw/before6.rules",
    "/etc/ufw/after.rules",
    "/etc/ufw/after6.rules",
];

fn is_valid_dropin_filename(name: &str, ext: &str) -> bool {
    if name.contains('/') || !name.ends_with(ext) {
        return false;
    }
    let stem = &name[..name.len() - ext.len()];
    if stem.is_empty() || stem.len() > 64 {
        return false;
    }
    let bytes = stem.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a firewall logical path and returns the backend that owns it.
///
/// Accepted:
/// - nftables: `/etc/nftables.conf`, `/etc/nftables.d/<stem>.nft`
/// - ufw: `/etc/ufw/{user,user6,before,before6,after,after6}.rules`
/// - firewalld: `/etc/firewalld/firewalld.conf`, `/etc/firewalld/zones/<stem>.xml`
pub fn validate_firewall_path_lexical(path: &str) -> Result<FirewallBackend, ErrorCode> {
    if path.as_bytes().contains(&0) {
        return Err(ErrorCode::ProtocolInvalid);
    }
    if path.ends_with('/') || !path.starts_with('/') {
        return Err(ErrorCode::PathForbidden);
    }
    if path.contains("..") || path.split('/').any(|seg| seg == ".") {
        return Err(ErrorCode::PathForbidden);
    }
    for backend in [
        FirewallBackend::Nftables,
        FirewallBackend::Ufw,
        FirewallBackend::Firewalld,
    ] {
        if backend.fixed_paths().contains(&path) {
            return Ok(backend);
        }
        if let Some((dir, ext)) = backend.dropin_dir() {
            if let Some(name) = path
                .strip_prefix(dir)
                .and_then(|rest| rest.strip_prefix('/'))
            {
                if is_valid_dropin_filename(name, ext) {
                    return Ok(backend);
                }
            }
        }
    }
    Err(ErrorCode::PathForbidden)
}

/// Rewrites absolute include-directory references (`from`) to a staging directory (`to`).
/// Used by `--dry-run` to validate a staged copy without touching live files.
pub fn rewrite_include_dir(content: &str, from: &str, to: &str) -> String {
    content.replace(from, to)
}

// ---------------------------------------------------------------------------
// Lockout lint (static, advisory): flags directives that commonly sever SSH.
// ---------------------------------------------------------------------------

/// Returns human-readable warnings for sshd directives that frequently cause lockouts.
pub fn lint_sshd_content(content: &str, bridge_user: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut in_match = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, rest) = split_keyword_and_value(line);
        let value = rest.split('#').next().unwrap_or("").trim();
        let key_l = key.to_ascii_lowercase();
        let val_l = value.to_ascii_lowercase();
        let scope = if in_match {
            " (inside Match block)"
        } else {
            ""
        };
        match key_l.as_str() {
            "match" => in_match = true,
            "pubkeyauthentication" if val_l == "no" => warnings.push(format!(
                "PubkeyAuthentication no{scope}: key-based logins (including ssh-tx) will be refused."
            )),
            "permitrootlogin" if val_l == "no" => warnings.push(format!(
                "PermitRootLogin no{scope}: make sure you have a non-root admin account before committing."
            )),
            "denyusers" if value.split_whitespace().any(|u| u == bridge_user || u == "*") => {
                warnings.push(format!(
                    "DenyUsers{scope} matches '{bridge_user}': the ssh-tx Canary cannot log in."
                ))
            }
            "allowusers" if !value.split_whitespace().any(|u| u == bridge_user || u == "*") => {
                warnings.push(format!(
                    "AllowUsers{scope} does not include '{bridge_user}': the ssh-tx Canary cannot log in."
                ))
            }
            "authorizedkeysfile"
                if !val_l.contains("authorized_keys") && val_l != "none" =>
            {
                warnings.push(format!(
                    "AuthorizedKeysFile{scope} no longer points at authorized_keys: existing keys may stop working."
                ))
            }
            "authorizedkeysfile" if val_l == "none" => warnings.push(format!(
                "AuthorizedKeysFile none{scope}: all authorized_keys files are ignored."
            )),
            "authenticationmethods" if !val_l.contains("publickey") && val_l != "any" => {
                warnings.push(format!(
                    "AuthenticationMethods{scope} does not allow publickey: key-only clients are locked out."
                ))
            }
            "authenticationmethods" if val_l.contains("publickey,") => warnings.push(format!(
                "AuthenticationMethods{scope} chains publickey with another method: batch (key-only) logins will fail."
            )),
            "port" => warnings.push(format!(
                "Port {value}{scope}: pass --verify-port {value} so the Canary checks the new port."
            )),
            "listenaddress" => warnings.push(format!(
                "ListenAddress {value}{scope}: sshd will stop listening on other addresses."
            )),
            "maxstartups" if val_l.starts_with('0') => warnings.push(format!(
                "MaxStartups {value}{scope}: new connections may be refused."
            )),
            _ => {}
        }
    }
    warnings
}

/// Returns advisory warnings for nftables content that drops traffic without an SSH accept.
pub fn lint_nft_content(content: &str, ssh_ports: &[u16]) -> Vec<String> {
    let lower = content.to_ascii_lowercase();
    let mut warnings = Vec::new();
    let drops_by_default = lower.contains("policy drop") || lower.contains("policy reject");
    let mentions_ssh = lower.contains("dport ssh")
        || lower.contains("dport { ssh")
        || ssh_ports.iter().any(|p| {
            lower.contains(&format!("dport {p}"))
                || lower.contains(&format!("{{ {p},"))
                || lower.contains(&format!(", {p} }}"))
                || lower.contains(&format!(", {p},"))
                || lower.contains(&format!("{{ {p} }}"))
        });
    if drops_by_default && !mentions_ssh {
        warnings.push(format!(
            "Default drop/reject policy without an explicit accept for SSH port(s) {ssh_ports:?}: this will likely lock you out (the watchdog will roll it back)."
        ));
    }
    for p in ssh_ports {
        for pat in [
            format!("dport {p} drop"),
            format!("dport {p} reject"),
            format!("dport {p} counter drop"),
        ] {
            if lower.contains(&pat) {
                warnings.push(format!(
                    "Rule '{pat}' blocks the SSH port: the Canary will fail and the change will roll back."
                ));
            }
        }
    }
    if lower.contains("flush ruleset") {
        warnings.push(
            "'flush ruleset' replaces every table, including ones created by Docker, fail2ban or libvirt."
                .to_string(),
        );
    }
    warnings
}

/// Returns advisory warnings for ufw rule files that deny SSH.
pub fn lint_ufw_content(content: &str, ssh_ports: &[u16]) -> Vec<String> {
    let mut warnings = Vec::new();
    for p in ssh_ports {
        for pat in [
            format!("--dport {p} -j DROP"),
            format!("--dport {p} -j REJECT"),
            format!("--dport {p} -j ufw-user-limit"),
        ] {
            if content.contains(&pat) {
                warnings.push(format!(
                    "ufw rule '{pat}' affects the SSH port: verify the Canary can still connect."
                ));
            }
        }
    }
    warnings
}

// ---------------------------------------------------------------------------
// Minimal line diff (LCS) for dry-run previews.
// ---------------------------------------------------------------------------

/// Produces a compact unified-style diff (`-`/`+`/` ` prefixed lines, 2 lines of context).
/// Output is truncated to `max_bytes` with a trailing marker.
pub fn line_diff(old: &str, new: &str, max_bytes: usize) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    // Guard against pathological sizes (content is capped at 32 KiB by protocol anyway).
    if a.len().saturating_mul(b.len()) > 4_000_000 {
        return format!("(diff omitted: {} -> {} lines)\n", a.len(), b.len());
    }
    let n = a.len();
    let m = b.len();
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    // Build edit script.
    let mut ops: Vec<(char, &str)> = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            ops.push((' ', a[i]));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            ops.push(('-', a[i]));
            i += 1;
        } else {
            ops.push(('+', b[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(('-', a[i]));
        i += 1;
    }
    while j < m {
        ops.push(('+', b[j]));
        j += 1;
    }
    // Keep only changed lines plus 2 lines of context.
    const CTX: usize = 2;
    let changed: Vec<bool> = ops.iter().map(|(c, _)| *c != ' ').collect();
    let mut keep = vec![false; ops.len()];
    for (idx, is_changed) in changed.iter().enumerate() {
        if *is_changed {
            let lo = idx.saturating_sub(CTX);
            let hi = (idx + CTX).min(ops.len().saturating_sub(1));
            for k in keep.iter_mut().take(hi + 1).skip(lo) {
                *k = true;
            }
        }
    }
    let mut out = String::new();
    let mut last_kept: Option<usize> = None;
    for (idx, (c, line)) in ops.iter().enumerate() {
        if !keep[idx] {
            continue;
        }
        if let Some(prev) = last_kept {
            if idx > prev + 1 {
                out.push_str("@@\n");
            }
        }
        let piece = format!("{c}{line}\n");
        if out.len() + piece.len() > max_bytes {
            out.push_str("... (diff truncated)\n");
            return out;
        }
        out.push_str(&piece);
        last_kept = Some(idx);
    }
    out
}

/// Parses `/proc/<pid>/stat` safely even when `comm` contains spaces or parentheses.
pub fn parse_proc_stat(content: &str) -> Option<ProcStatInfo> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = content[open + 1..close].to_string();
    let after = content.get(close + 2..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After `comm)`: field 0 is state (3), field 1 is ppid (4), field 19 is starttime (22).
    if fields.len() <= 19 {
        return None;
    }
    let state = fields[0].chars().next()?;
    let ppid = fields[1].parse::<i32>().ok()?;
    let starttime = fields[19].parse::<u64>().ok()?;
    Some(ProcStatInfo {
        comm,
        state,
        ppid,
        starttime,
    })
}

/// Parses TCP listening ports from `/proc/net/tcp` or `/proc/net/tcp6`.
pub fn parse_proc_net_tcp_listening_ports(content: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "0A" {
            continue;
        }
        if let Some((_, hex_port)) = cols[1].rsplit_once(':') {
            if let Ok(port) = u16::from_str_radix(hex_port, 16) {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

/// Parses effective `port <n>` lines from `sshd -T` output (defaults to `[22]` if absent).
pub fn parse_sshd_effective_ports(sshd_t_output: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in sshd_t_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("port ") {
            if let Ok(port) = rest.trim().parse::<u16>() {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    if ports.is_empty() {
        ports.push(22);
    }
    ports
}
