use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::Value;
use ssh_tx::mcp::run_mcp_stdio;
use ssh_tx::protocol::{
    Change, ChangeAction, ClientTxState, Resource, Response, DEFAULT_AUDIT_LIMIT,
    DEFAULT_TIMEOUT_SECONDS, MAX_AUDIT_LIMIT,
};
use ssh_tx::ssh_client::{
    apply_transaction_with, audit_log, inspect_resource, load_hosts_config, resolve_changes,
    rollback_tx, status_tx, ApplyOptions, ApplySummary, CanaryOverrides, ChangeInput, HostProfile,
};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process;

fn default_hosts_path() -> PathBuf {
    if let Ok(p) = env::var("SSH_TX_HOSTS_FILE") {
        return PathBuf::from(p);
    }
    if let Ok(home) = env::var("HOME").or_else(|_| env::var("USERPROFILE")) {
        return PathBuf::from(home)
            .join(".config")
            .join("ssh-tx")
            .join("hosts.json");
    }
    PathBuf::from("hosts.json")
}

fn usage_and_exit(code: i32) -> ! {
    eprintln!(
        "ssh-tx {} — transactional sshd / authorized_keys / firewall changes with auto-rollback

Usage:
  ssh-tx inspect <host> [--resource sshd|authorized-keys|firewall] [--user <name>]
  ssh-tx apply <host> [--resource sshd|authorized-keys|firewall] --file <remote_path>
               (--content-file <local_path> | --delete) [--expected-sha256 <hex|null>]
               [--timeout <15..120>] [--verify-port <u16>] [--verify-identity <path>]
               [--dry-run] [--wait]
  ssh-tx apply <host> [--resource ...] --changes-json <path> [same options]
  ssh-tx status <host> <tx_id>
  ssh-tx rollback <host> <tx_id> <commit_token>
  ssh-tx audit <host> [--limit <1..{MAX_AUDIT_LIMIT}>]
  ssh-tx mcp [--hosts-file <path>]

Host selection (every command):
  --hosts-file <path>   (default: $SSH_TX_HOSTS_FILE or ~/.config/ssh-tx/hosts.json)
  --target <user@host> --known-hosts <path> [--identity <path>] [--port <u16>]

Output:
  --format json|text    (default: json, or $SSH_TX_FORMAT)
  --dry-run             validate + diff + lockout lint; never changes the host
  --wait                if the Canary fails, wait for the server watchdog and report the final state

expected_sha256: omit it and the client reads the current sha256 just before applying.
  Pass it explicitly (or null for \"must not exist\") to also catch edits made since you
  last looked at the file.",
        env!("CARGO_PKG_VERSION")
    );
    process::exit(code);
}

fn parse_resource(val: &str) -> Resource {
    match val {
        "sshd" => Resource::Sshd,
        "authorized-keys" | "authorized_keys" => Resource::AuthorizedKeys,
        "firewall" | "fw" => Resource::Firewall,
        _ => usage_and_exit(2),
    }
}

#[derive(Default)]
struct CommonArgs {
    hosts_file: Option<PathBuf>,
    target: Option<String>,
    known_hosts: Option<String>,
    identity: Option<String>,
    port: Option<u16>,
    text: bool,
}

fn resolve_profile(host: &str, d: &CommonArgs) -> Result<HostProfile, String> {
    if let (Some(target), Some(kh)) = (&d.target, &d.known_hosts) {
        return Ok(HostProfile {
            target: target.clone(),
            port: d.port,
            identity_file: d.identity.clone(),
            known_hosts_file: kh.clone(),
        });
    }
    let path = d.hosts_file.clone().unwrap_or_else(default_hosts_path);
    let map = load_hosts_config(&path)?;
    map.get(host)
        .cloned()
        .ok_or_else(|| format!("host '{host}' not found in {}", path.display()))
}

fn next_arg(args: &[String], idx: &mut usize) -> String {
    *idx += 1;
    args.get(*idx).cloned().unwrap_or_else(|| usage_and_exit(2))
}

fn consume_common_flag(args: &[String], idx: &mut usize, d: &mut CommonArgs) -> bool {
    match args[*idx].as_str() {
        "--hosts-file" => d.hosts_file = Some(PathBuf::from(next_arg(args, idx))),
        "--target" => d.target = Some(next_arg(args, idx)),
        "--known-hosts" => d.known_hosts = Some(next_arg(args, idx)),
        "--identity" => d.identity = Some(next_arg(args, idx)),
        "--port" => {
            d.port = Some(
                next_arg(args, idx)
                    .parse()
                    .unwrap_or_else(|_| usage_and_exit(2)),
            )
        }
        "--format" => {
            d.text = match next_arg(args, idx).as_str() {
                "text" => true,
                "json" => false,
                _ => usage_and_exit(2),
            }
        }
        _ => return false,
    }
    true
}

fn profile_or_exit(host: &str, d: &CommonArgs) -> HostProfile {
    resolve_profile(host, d).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(1);
    })
}

// ---------------------------------------------------------------------------
// Text rendering
// ---------------------------------------------------------------------------

struct Style {
    color: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn green(&self, s: &str) -> String {
        self.paint("1;32", s)
    }
    fn red(&self, s: &str) -> String {
        self.paint("1;31", s)
    }
    fn yellow(&self, s: &str) -> String {
        self.paint("1;33", s)
    }
    fn cyan(&self, s: &str) -> String {
        self.paint("36", s)
    }
    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
}

fn style() -> Style {
    Style {
        color: std::io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none(),
    }
}

fn short(s: &str) -> &str {
    &s[..s.len().min(12)]
}

/// UTC `YYYY-MM-DD HH:MM:SS` from unix milliseconds (no external date crate).
fn fmt_ts(ms: u128) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn render_dry_run(st: &Style, data: &Value) {
    let resource = data["resource"].as_str().unwrap_or("?");
    let backend = data["backend"]
        .as_str()
        .map(|b| format!(" ({b})"))
        .unwrap_or_default();
    println!(
        "{} {}{} {}",
        st.cyan("DRY RUN"),
        st.bold(resource),
        backend,
        st.dim("— nothing was changed")
    );
    if let Some(checks) = data["checks"].as_array() {
        for c in checks {
            let mark = match c["status"].as_str() {
                Some("pass") => st.green("✔"),
                Some("fail") => st.red("✘"),
                _ => st.dim("·"),
            };
            println!(
                "  {mark} {:<14} {}",
                c["name"].as_str().unwrap_or(""),
                c["detail"].as_str().unwrap_or("")
            );
        }
    }
    if let Some(warns) = data["warnings"].as_array() {
        for w in warns {
            println!("  {} {}", st.yellow("⚠"), w.as_str().unwrap_or(""));
        }
    }
    if let Some(files) = data["files"].as_array() {
        for f in files {
            let path = f["path"].as_str().unwrap_or("");
            let action = f["action"].as_str().unwrap_or("");
            println!("\n  {} {}", st.bold(path), st.dim(&format!("[{action}]")));
            if let Some(diff) = f["diff"].as_str() {
                for line in diff.lines() {
                    let painted = if line.starts_with('+') {
                        st.green(line)
                    } else if line.starts_with('-') {
                        st.red(line)
                    } else {
                        st.dim(line)
                    };
                    println!("    {painted}");
                }
            }
        }
    }
    let would = data["would_apply"].as_bool().unwrap_or(false);
    println!(
        "\n  → {}",
        if would {
            st.green("would apply: yes (a real apply still requires a fresh Canary SSH login)")
        } else {
            st.red("would apply: no")
        }
    );
}

fn render_apply(st: &Style, host: &str, resource: Resource, s: &ApplySummary) {
    if let Some(data) = s
        .data
        .as_ref()
        .filter(|d| d["dry_run"] == Value::Bool(true))
    {
        render_dry_run(st, data);
        if let Some(e) = &s.error {
            println!("  {} {}: {}", st.red("✘"), e.code, e.message);
        }
        return;
    }
    println!(
        "{} {} on {} {}",
        st.bold("apply"),
        resource.as_str(),
        st.bold(host),
        st.dim(&format!("tx {}", short(&s.tx_id)))
    );
    match s.state {
        ClientTxState::Committed => println!(
            "  {} {} — Canary SSH login verified, change is permanent.",
            st.green("✔"),
            st.green("COMMITTED")
        ),
        ClientTxState::UncertainPendingWatchdog => {
            if let Some(e) = &s.error {
                println!(
                    "  {} Canary SSH login failed: {}",
                    st.red("✘"),
                    e.message.lines().last().unwrap_or("")
                );
            }
            println!(
                "  {} {} — the server watchdog will restore the previous configuration.",
                st.yellow("⏳"),
                st.yellow("PENDING ROLLBACK")
            );
        }
        ClientTxState::RolledBack => {
            if let Some(e) = &s.error {
                println!("  {} {}: {}", st.red("✘"), e.code, e.message);
            }
            let waited = s
                .data
                .as_ref()
                .and_then(|d| d["watchdog"]["waited_seconds"].as_u64());
            match waited {
                Some(w) => println!(
                    "  {} {} by the server watchdog after {w}s — SSH access is back, nothing was lost.",
                    st.cyan("↺"),
                    st.cyan("ROLLED BACK")
                ),
                None => println!(
                    "  {} {} — previous configuration restored.",
                    st.cyan("↺"),
                    st.cyan("ROLLED BACK")
                ),
            }
        }
        other => {
            let label = serde_json::to_value(other)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default();
            match &s.error {
                Some(e) => println!("  {} {label} — {}: {}", st.red("✘"), e.code, e.message),
                None => println!("  {label}"),
            }
        }
    }
}

fn render_response(st: &Style, title: &str, resp: &Response) {
    let mark = if resp.ok {
        st.green("✔")
    } else {
        st.red("✘")
    };
    println!("{mark} {} state={}", st.bold(title), resp.state.as_str());
    if let Some(e) = &resp.error {
        println!("  {}: {}", e.code, e.message);
    }
    let Some(data) = &resp.data else { return };
    if let Some(records) = data["records"].as_array() {
        for r in records {
            let ok = if r["ok"].as_bool().unwrap_or(false) {
                st.green("ok ")
            } else {
                st.red("err")
            };
            let mut extra = String::new();
            if r["dry_run"].as_bool().unwrap_or(false) {
                extra.push_str(" dry-run");
            }
            if let Some(i) = r["initiator"].as_str() {
                extra.push_str(&format!(" by {i}"));
            }
            if let Some(c) = r["error_code"].as_str() {
                extra.push_str(&format!(" {c}"));
            }
            println!(
                "  {} {ok} {:<26} {:<16} {:<14} {}{}",
                st.dim(&fmt_ts(r["ts_unix_ms"].as_u64().unwrap_or(0) as u128)),
                r["event"].as_str().unwrap_or(""),
                r["resource"].as_str().unwrap_or("-"),
                r["state"].as_str().unwrap_or(""),
                st.dim(short(r["tx_id"].as_str().unwrap_or(""))),
                extra
            );
        }
        return;
    }
    if let Some(files) = data["files"].as_array() {
        let mut header = Vec::new();
        for key in ["backend", "service_unit", "activation_mode"] {
            if let Some(v) = data[key].as_str() {
                header.push(format!("{key}={v}"));
            }
        }
        if let Some(p) = data["effective_ports"].as_array() {
            header.push(format!(
                "ports={}",
                p.iter()
                    .filter_map(|x| x.as_u64())
                    .map(|x| x.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        let valid = data["config_valid"].as_bool().unwrap_or(false);
        header.push(format!(
            "config_valid={}",
            if valid { st.green("yes") } else { st.red("no") }
        ));
        println!("  {}", header.join("  "));
        for f in files {
            let present = f["present"].as_bool().unwrap_or(false);
            println!(
                "  {} {:<44} {} {}",
                if present {
                    st.green("●")
                } else {
                    st.dim("○")
                },
                f["path"].as_str().unwrap_or(""),
                st.dim(f["mode"].as_str().unwrap_or("    ")),
                st.dim(f["sha256"].as_str().unwrap_or("absent"))
            );
        }
    }
}

fn print_result(text: bool, title: &str, res: Result<Response, ssh_tx::protocol::ErrorDetail>) {
    match res {
        Ok(resp) => {
            if text {
                render_response(&style(), title, &resp);
            } else {
                println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            }
            if !resp.ok {
                process::exit(1);
            }
        }
        Err(e) => {
            if text {
                let st = style();
                println!("{} {}: {}", st.red("✘"), e.code, e.message);
            } else {
                println!("{}", serde_json::to_string_pretty(&e).unwrap());
            }
            process::exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || matches!(args[1].as_str(), "-h" | "--help" | "help") {
        usage_and_exit(if args.len() < 2 { 2 } else { 0 });
    }
    if matches!(args[1].as_str(), "-V" | "--version") {
        println!("ssh-tx {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let cmd = args[1].as_str();
    let mut common = CommonArgs {
        text: env::var("SSH_TX_FORMAT").is_ok_and(|v| v == "text"),
        ..Default::default()
    };

    match cmd {
        "mcp" => {
            let mut i = 2;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut common) {
                    usage_and_exit(2);
                }
                i += 1;
            }
            let path = common.hosts_file.unwrap_or_else(default_hosts_path);
            let hosts: HashMap<String, HostProfile> = if path.exists() {
                load_hosts_config(&path).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    process::exit(1);
                })
            } else {
                HashMap::new()
            };
            if let Err(e) = run_mcp_stdio(&hosts) {
                eprintln!("mcp error: {e}");
                process::exit(1);
            }
        }
        "inspect" => {
            let host = args.get(2).cloned().unwrap_or_else(|| usage_and_exit(2));
            let mut resource = Resource::Sshd;
            let mut target_user: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut common) {
                    match args[i].as_str() {
                        "--resource" => resource = parse_resource(&next_arg(&args, &mut i)),
                        "--user" => target_user = Some(next_arg(&args, &mut i)),
                        _ => usage_and_exit(2),
                    }
                }
                i += 1;
            }
            let profile = profile_or_exit(&host, &common);
            let title = format!("inspect {} on {host}", resource.as_str());
            print_result(
                common.text,
                &title,
                inspect_resource(&profile, resource, target_user),
            );
        }
        "status" => {
            let host = args.get(2).cloned().unwrap_or_else(|| usage_and_exit(2));
            let tx_id = args.get(3).cloned().unwrap_or_else(|| usage_and_exit(2));
            let mut i = 4;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut common) {
                    usage_and_exit(2);
                }
                i += 1;
            }
            let profile = profile_or_exit(&host, &common);
            print_result(
                common.text,
                &format!("status {}", short(&tx_id)),
                status_tx(&profile, &tx_id),
            );
        }
        "rollback" => {
            let host = args.get(2).cloned().unwrap_or_else(|| usage_and_exit(2));
            let tx_id = args.get(3).cloned().unwrap_or_else(|| usage_and_exit(2));
            let token = args.get(4).cloned().unwrap_or_else(|| usage_and_exit(2));
            let mut i = 5;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut common) {
                    usage_and_exit(2);
                }
                i += 1;
            }
            let profile = profile_or_exit(&host, &common);
            print_result(
                common.text,
                &format!("rollback {}", short(&tx_id)),
                rollback_tx(&profile, &tx_id, &token),
            );
        }
        "audit" => {
            let host = args.get(2).cloned().unwrap_or_else(|| usage_and_exit(2));
            let mut limit = DEFAULT_AUDIT_LIMIT;
            let mut i = 3;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut common) {
                    match args[i].as_str() {
                        "--limit" => {
                            limit = next_arg(&args, &mut i)
                                .parse()
                                .ok()
                                .filter(|l| (1..=MAX_AUDIT_LIMIT).contains(l))
                                .unwrap_or_else(|| usage_and_exit(2))
                        }
                        _ => usage_and_exit(2),
                    }
                }
                i += 1;
            }
            let profile = profile_or_exit(&host, &common);
            print_result(
                common.text,
                &format!("audit log on {host}"),
                audit_log(&profile, limit),
            );
        }
        "apply" => {
            let host = args.get(2).cloned().unwrap_or_else(|| usage_and_exit(2));
            let mut resource = Resource::Sshd;
            let mut overrides = CanaryOverrides::default();
            let mut remote_file: Option<String> = None;
            let mut content_file: Option<PathBuf> = None;
            let mut delete_action = false;
            let mut expected_sha: Option<Option<String>> = None;
            let mut changes_json: Option<PathBuf> = None;
            let mut timeout = DEFAULT_TIMEOUT_SECONDS;
            let mut opts = ApplyOptions {
                initiator: Some("cli".to_string()),
                ..Default::default()
            };

            let mut i = 3;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut common) {
                    match args[i].as_str() {
                        "--resource" => resource = parse_resource(&next_arg(&args, &mut i)),
                        "--verify-port" => {
                            overrides.port = Some(
                                next_arg(&args, &mut i)
                                    .parse()
                                    .ok()
                                    .filter(|&p: &u16| p >= 1)
                                    .unwrap_or_else(|| usage_and_exit(2)),
                            )
                        }
                        "--verify-identity" => {
                            overrides.identity_file = Some(next_arg(&args, &mut i))
                        }
                        "--file" => remote_file = Some(next_arg(&args, &mut i)),
                        "--content-file" => {
                            content_file = Some(PathBuf::from(next_arg(&args, &mut i)))
                        }
                        "--delete" => delete_action = true,
                        "--dry-run" => opts.dry_run = true,
                        "--wait" => opts.wait_for_watchdog = true,
                        "--expected-sha256" => {
                            let val = next_arg(&args, &mut i);
                            expected_sha = Some(if val == "null" { None } else { Some(val) });
                        }
                        "--changes-json" => {
                            changes_json = Some(PathBuf::from(next_arg(&args, &mut i)))
                        }
                        "--timeout" => {
                            timeout = next_arg(&args, &mut i)
                                .parse()
                                .unwrap_or_else(|_| usage_and_exit(2))
                        }
                        _ => usage_and_exit(2),
                    }
                }
                i += 1;
            }

            // `expected_sha` stays `None` when --expected-sha256 is omitted: the client then
            // reads the current sha256 from a fresh inspect just before applying.
            let inputs: Vec<ChangeInput> = if let Some(json_path) = changes_json {
                let raw = fs::read_to_string(&json_path).unwrap_or_else(|e| {
                    eprintln!("failed to read {}: {e}", json_path.display());
                    process::exit(1);
                });
                serde_json::from_str(&raw).unwrap_or_else(|e| {
                    eprintln!("invalid changes json: {e}");
                    process::exit(1);
                })
            } else {
                let path = remote_file.unwrap_or_else(|| usage_and_exit(2));
                if delete_action {
                    vec![ChangeInput {
                        path,
                        action: ChangeAction::Delete,
                        content_base64: None,
                        expected_sha256: expected_sha,
                    }]
                } else {
                    let cfile = content_file.unwrap_or_else(|| usage_and_exit(2));
                    let bytes = fs::read(&cfile).unwrap_or_else(|e| {
                        eprintln!("failed to read {}: {e}", cfile.display());
                        process::exit(1);
                    });
                    vec![ChangeInput {
                        path,
                        action: ChangeAction::Write,
                        content_base64: Some(BASE64.encode(bytes)),
                        expected_sha256: expected_sha,
                    }]
                }
            };

            let profile = profile_or_exit(&host, &common);
            let changes: Vec<Change> = match resolve_changes(&profile, resource, inputs) {
                Ok(c) => c,
                Err(e) => {
                    print_result(common.text, "apply", Err(e));
                    unreachable!("print_result exits on Err");
                }
            };
            let summary =
                apply_transaction_with(&profile, resource, changes, timeout, overrides, &opts);
            if common.text {
                render_apply(&style(), &host, resource, &summary);
            } else {
                println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            }
            if summary.error.is_some() {
                process::exit(1);
            }
        }
        _ => usage_and_exit(2),
    }
}
