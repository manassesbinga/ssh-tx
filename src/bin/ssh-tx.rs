use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ssh_tx::mcp::run_mcp_stdio;
use ssh_tx::protocol::{Change, ChangeAction, Resource, DEFAULT_TIMEOUT_SECONDS};
use ssh_tx::ssh_client::{
    apply_transaction, inspect_resource, load_hosts_config, rollback_tx, status_tx,
    CanaryOverrides, HostProfile,
};
use std::collections::HashMap;
use std::env;
use std::fs;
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
        "Usage:
  ssh-tx inspect <host> [--resource sshd|authorized-keys] [--user <name>] [--hosts-file <path> | --target <user@host> --known-hosts <path> ...]
  ssh-tx apply <host> [--resource sshd|authorized-keys] --file <remote_path> (--content-file <local_path> | --delete) --expected-sha256 <hex|null> [--timeout <15..120>] [--verify-port <u16>] [--verify-identity <path>]
  ssh-tx apply <host> [--resource sshd|authorized-keys] --changes-json <path> [--timeout <15..120>] [--verify-port <u16>] [--verify-identity <path>]
  ssh-tx status <host> <tx_id>
  ssh-tx rollback <host> <tx_id> <commit_token>
  ssh-tx mcp [--hosts-file <path>]"
    );
    process::exit(code);
}

fn parse_resource(val: &str) -> Resource {
    match val {
        "sshd" => Resource::Sshd,
        "authorized-keys" | "authorized_keys" => Resource::AuthorizedKeys,
        _ => usage_and_exit(2),
    }
}

#[derive(Default)]
struct DirectHostArgs {
    hosts_file: Option<PathBuf>,
    target: Option<String>,
    known_hosts: Option<String>,
    identity: Option<String>,
    port: Option<u16>,
}

fn resolve_profile(host: &str, d: &DirectHostArgs) -> Result<HostProfile, String> {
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

fn consume_common_flag(args: &[String], idx: &mut usize, d: &mut DirectHostArgs) -> bool {
    match args[*idx].as_str() {
        "--hosts-file" => {
            *idx += 1;
            if *idx >= args.len() {
                usage_and_exit(2);
            }
            d.hosts_file = Some(PathBuf::from(&args[*idx]));
            true
        }
        "--target" => {
            *idx += 1;
            if *idx >= args.len() {
                usage_and_exit(2);
            }
            d.target = Some(args[*idx].clone());
            true
        }
        "--known-hosts" => {
            *idx += 1;
            if *idx >= args.len() {
                usage_and_exit(2);
            }
            d.known_hosts = Some(args[*idx].clone());
            true
        }
        "--identity" => {
            *idx += 1;
            if *idx >= args.len() {
                usage_and_exit(2);
            }
            d.identity = Some(args[*idx].clone());
            true
        }
        "--port" => {
            *idx += 1;
            if *idx >= args.len() {
                usage_and_exit(2);
            }
            d.port = Some(args[*idx].parse().unwrap_or_else(|_| usage_and_exit(2)));
            true
        }
        _ => false,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage_and_exit(2);
    }
    let cmd = args[1].as_str();
    let mut direct = DirectHostArgs::default();

    match cmd {
        "mcp" => {
            let mut i = 2;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut direct) {
                    usage_and_exit(2);
                }
                i += 1;
            }
            let path = direct.hosts_file.unwrap_or_else(default_hosts_path);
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
            if args.len() < 3 {
                usage_and_exit(2);
            }
            let host = &args[2];
            let mut resource = Resource::Sshd;
            let mut target_user: Option<String> = None;
            let mut i = 3;
            while i < args.len() {
                if consume_common_flag(&args, &mut i, &mut direct) {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--resource" => {
                        i += 1;
                        let v = args.get(i).unwrap_or_else(|| usage_and_exit(2));
                        resource = parse_resource(v);
                    }
                    "--user" => {
                        i += 1;
                        target_user =
                            Some(args.get(i).cloned().unwrap_or_else(|| usage_and_exit(2)));
                    }
                    _ => usage_and_exit(2),
                }
                i += 1;
            }
            let profile = resolve_profile(host, &direct).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            match inspect_resource(&profile, resource, target_user) {
                Ok(resp) => {
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
                    if !resp.ok {
                        process::exit(1);
                    }
                }
                Err(e) => {
                    println!("{}", serde_json::to_string_pretty(&e).unwrap());
                    process::exit(1);
                }
            }
        }
        "status" => {
            if args.len() < 4 {
                usage_and_exit(2);
            }
            let host = &args[2];
            let tx_id = &args[3];
            let mut i = 4;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut direct) {
                    usage_and_exit(2);
                }
                i += 1;
            }
            let profile = resolve_profile(host, &direct).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            match status_tx(&profile, tx_id) {
                Ok(resp) => {
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
                    if !resp.ok {
                        process::exit(1);
                    }
                }
                Err(e) => {
                    println!("{}", serde_json::to_string_pretty(&e).unwrap());
                    process::exit(1);
                }
            }
        }
        "rollback" => {
            if args.len() < 5 {
                usage_and_exit(2);
            }
            let host = &args[2];
            let tx_id = &args[3];
            let token = &args[4];
            let mut i = 5;
            while i < args.len() {
                if !consume_common_flag(&args, &mut i, &mut direct) {
                    usage_and_exit(2);
                }
                i += 1;
            }
            let profile = resolve_profile(host, &direct).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            match rollback_tx(&profile, tx_id, token) {
                Ok(resp) => {
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
                    if !resp.ok {
                        process::exit(1);
                    }
                }
                Err(e) => {
                    println!("{}", serde_json::to_string_pretty(&e).unwrap());
                    process::exit(1);
                }
            }
        }
        "apply" => {
            if args.len() < 4 {
                usage_and_exit(2);
            }
            let host = &args[2];
            let mut resource = Resource::Sshd;
            let mut overrides = CanaryOverrides::default();
            let mut remote_file: Option<String> = None;
            let mut content_file: Option<PathBuf> = None;
            let mut delete_action = false;
            let mut expected_sha: Option<Option<String>> = None;
            let mut changes_json: Option<PathBuf> = None;
            let mut timeout = DEFAULT_TIMEOUT_SECONDS;

            let mut i = 3;
            while i < args.len() {
                if consume_common_flag(&args, &mut i, &mut direct) {
                    i += 1;
                    continue;
                }
                match args[i].as_str() {
                    "--resource" => {
                        i += 1;
                        let v = args.get(i).unwrap_or_else(|| usage_and_exit(2));
                        resource = parse_resource(v);
                    }
                    "--verify-port" => {
                        i += 1;
                        let p: u16 = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .filter(|&p| p >= 1)
                            .unwrap_or_else(|| usage_and_exit(2));
                        overrides.port = Some(p);
                    }
                    "--verify-identity" => {
                        i += 1;
                        overrides.identity_file =
                            Some(args.get(i).cloned().unwrap_or_else(|| usage_and_exit(2)));
                    }
                    "--file" => {
                        i += 1;
                        remote_file = args.get(i).cloned();
                    }
                    "--content-file" => {
                        i += 1;
                        content_file = args.get(i).map(PathBuf::from);
                    }
                    "--delete" => {
                        delete_action = true;
                    }
                    "--expected-sha256" => {
                        i += 1;
                        let val = args.get(i).unwrap_or_else(|| usage_and_exit(2));
                        expected_sha = if val == "null" {
                            Some(None)
                        } else {
                            Some(Some(val.clone()))
                        };
                    }
                    "--changes-json" => {
                        i += 1;
                        changes_json = args.get(i).map(PathBuf::from);
                    }
                    "--timeout" => {
                        i += 1;
                        timeout = args
                            .get(i)
                            .and_then(|s| s.parse().ok())
                            .unwrap_or_else(|| usage_and_exit(2));
                    }
                    _ => usage_and_exit(2),
                }
                i += 1;
            }

            let changes: Vec<Change> = if let Some(json_path) = changes_json {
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
                let sha = expected_sha.unwrap_or_else(|| usage_and_exit(2));
                if delete_action {
                    vec![Change {
                        path,
                        action: ChangeAction::Delete,
                        content_base64: None,
                        expected_sha256: sha,
                    }]
                } else {
                    let cfile = content_file.unwrap_or_else(|| usage_and_exit(2));
                    let bytes = fs::read(&cfile).unwrap_or_else(|e| {
                        eprintln!("failed to read {}: {e}", cfile.display());
                        process::exit(1);
                    });
                    vec![Change {
                        path,
                        action: ChangeAction::Write,
                        content_base64: Some(BASE64.encode(bytes)),
                        expected_sha256: sha,
                    }]
                }
            };

            let profile = resolve_profile(host, &direct).unwrap_or_else(|e| {
                eprintln!("{e}");
                process::exit(1);
            });
            let summary = apply_transaction(&profile, resource, changes, timeout, overrides);
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            if summary.error.is_some() {
                process::exit(1);
            }
        }
        _ => usage_and_exit(2),
    }
}
