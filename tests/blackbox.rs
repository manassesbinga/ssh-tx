use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct TempBlackboxEnv {
    root: PathBuf,
    fake_ssh: PathBuf,
    trace_file: PathBuf,
    stdin_log: PathBuf,
    hosts_file: PathBuf,
    content_file: PathBuf,
}

impl TempBlackboxEnv {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("ssh_tx_bb_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&root).unwrap();

        let src = root.join("fake_ssh.rs");
        let exe_name = if cfg!(windows) {
            "fake_ssh.exe"
        } else {
            "fake_ssh"
        };
        let fake_ssh = root.join(exe_name);
        let trace_file = root.join("ssh_trace.log");
        let known_hosts = root.join("known_hosts");
        let hosts_file = root.join("hosts.json");
        let content_file = root.join("hardening.conf");

        fs::write(
            &known_hosts,
            "[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n",
        )
        .unwrap();
        fs::write(&content_file, b"LoginGraceTime 30\n").unwrap();
        let hosts_json = json!({
            "lab": {
                "target": "sshtx@127.0.0.1",
                "port": 2222,
                "identity_file": root.join("id_ed25519").to_string_lossy().into_owned(),
                "known_hosts_file": known_hosts.to_string_lossy().into_owned()
            }
        });
        fs::write(&hosts_file, serde_json::to_string(&hosts_json).unwrap()).unwrap();

        fs::write(&src, FAKE_SSH_RS).unwrap();
        let status = Command::new("rustc")
            .arg("-O")
            .arg(&src)
            .arg("-o")
            .arg(&fake_ssh)
            .status()
            .expect("rustc must be available to compile temporary black-box fake_ssh harness");
        assert!(status.success(), "compiling fake_ssh harness failed");

        Self {
            stdin_log: root.join("ssh_stdin.log"),
            root,
            fake_ssh,
            trace_file,
            hosts_file,
            content_file,
        }
    }

    fn run_cli(&self, args: &[&str], scenario: &str) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_ssh-tx"))
            .args(args)
            .env("SSH_TX_SSH_BIN", &self.fake_ssh)
            .env("FAKE_SSH_TRACE", &self.trace_file)
            .env("FAKE_SSH_SCENARIO", scenario)
            .env("FAKE_SSH_STDIN_LOG", &self.stdin_log)
            .output()
            .expect("spawn ssh-tx binary")
    }

    fn read_traces(&self) -> Vec<String> {
        fs::read_to_string(&self.trace_file)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

impl Drop for TempBlackboxEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const FAKE_SSH_RS: &str = r#"
use std::env;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};

fn extract_json_str(s: &str, key: &str) -> String {
    let pat = format!("\"{key}\":\"");
    if let Some(i) = s.find(&pat) {
        let rest = &s[i + pat.len()..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    String::new()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Ok(trace) = env::var("FAKE_SSH_TRACE") {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(trace) {
            let _ = writeln!(f, "{}", args.join("|"));
        }
    }
    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);
    if let Ok(log) = env::var("FAKE_SSH_STDIN_LOG") {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log) {
            let _ = write!(f, "{}", stdin_buf);
        }
    }
    let op = extract_json_str(&stdin_buf, "op");
    let tx_id = extract_json_str(&stdin_buf, "tx_id");
    let scenario = env::var("FAKE_SSH_SCENARIO").unwrap_or_else(|_| "happy".into());
    let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    match (scenario.as_str(), op.as_str()) {
        ("hostkey_on_apply", _) => {
            eprintln!("WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!");
            std::process::exit(255);
        }
        ("hostkey_on_canary", "commit") => {
            eprintln!("Host key verification failed.");
            std::process::exit(255);
        }
        ("drop_on_canary", "commit") => {
            eprintln!("Connection reset by peer");
            std::process::exit(255);
        }
        ("validation_fail", "apply") => {
            println!("{{\"version\":1,\"ok\":false,\"op\":\"apply\",\"tx_id\":\"{tx_id}\",\"state\":\"ROLLED_BACK\",\"service_health_ok\":false,\"ssh_access_verified\":false,\"error\":{{\"code\":\"VALIDATION_FAILED\",\"message\":\"sshd -t failed\"}}}}");
            std::process::exit(1);
        }
        (_, "inspect") => {
            println!("{{\"version\":1,\"ok\":true,\"op\":\"inspect\",\"state\":\"IDLE\",\"service_health_ok\":true,\"ssh_access_verified\":false,\"data\":{{\"activation_mode\":\"socket\",\"service_unit\":\"ssh.socket\",\"config_valid\":true,\"files\":[{{\"path\":\"/etc/ssh/sshd_config\",\"present\":true,\"sha256\":\"{}\",\"mode\":\"0644\"}}]}}}}", "a".repeat(64));
        }
        (_, "apply") => {
            println!("{{\"version\":1,\"ok\":true,\"op\":\"apply\",\"tx_id\":\"{tx_id}\",\"state\":\"PENDING_COMMIT\",\"service_health_ok\":true,\"ssh_access_verified\":false,\"data\":{{\"commit_token\":\"{tok}\",\"deadline_monotonic_ms\":30000}}}}");
        }
        (_, "commit") => {
            println!("{{\"version\":1,\"ok\":true,\"op\":\"commit\",\"tx_id\":\"{tx_id}\",\"state\":\"COMMITTED\",\"service_health_ok\":true,\"ssh_access_verified\":true}}");
        }
        (_, "rollback") => {
            println!("{{\"version\":1,\"ok\":true,\"op\":\"rollback\",\"tx_id\":\"{tx_id}\",\"state\":\"ROLLED_BACK\",\"service_health_ok\":true,\"ssh_access_verified\":false}}");
        }
        (_, "status") => {
            println!("{{\"version\":1,\"ok\":true,\"op\":\"status\",\"tx_id\":\"{tx_id}\",\"state\":\"ROLLED_BACK\",\"service_health_ok\":true,\"ssh_access_verified\":false}}");
        }
        _ => std::process::exit(1),
    }
}
"#;

#[test]
fn bb_01_to_bb_08_cli_binary_flows() {
    let env = TempBlackboxEnv::new("cli");
    let hosts = env.hosts_file.to_str().unwrap();
    let content = env.content_file.to_str().unwrap();

    // BB01: Invalid args & unknown host alias.
    let bad_cli = env.run_cli(&[], "happy");
    assert_eq!(bad_cli.status.code(), Some(2));
    let unk_host = env.run_cli(&["inspect", "missing", "--hosts-file", hosts], "happy");
    assert_eq!(unk_host.status.code(), Some(1));

    // BB02: ssh-tx inspect happy path.
    let ins = env.run_cli(&["inspect", "lab", "--hosts-file", hosts], "happy");
    assert!(ins.status.success());
    let ins_v: Value = serde_json::from_slice(&ins.stdout).unwrap();
    assert_eq!(ins_v["ok"], json!(true));
    assert_eq!(ins_v["data"]["activation_mode"], json!("socket"));

    // BB03: ssh-tx apply happy path -> 2 SSH invocations (normal apply + Canary commit).
    let _ = fs::remove_file(&env.trace_file);
    let app = env.run_cli(
        &[
            "apply",
            "lab",
            "--hosts-file",
            hosts,
            "--file",
            "/etc/ssh/sshd_config.d/99-hardening.conf",
            "--content-file",
            content,
            "--expected-sha256",
            "null",
            "--timeout",
            "30",
        ],
        "happy",
    );
    assert!(
        app.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&app.stderr)
    );
    let app_v: Value = serde_json::from_slice(&app.stdout).unwrap();
    assert_eq!(app_v["state"], json!("COMMITTED"));
    assert_eq!(app_v["service_health_ok"], json!(true));
    assert_eq!(app_v["ssh_access_verified"], json!(true));

    let traces = env.read_traces();
    assert_eq!(
        traces.len(),
        2,
        "must execute exactly 1 apply + 1 independent Canary ssh call"
    );
    for required in [
        "-T",
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "StrictHostKeyChecking=yes",
        "CheckHostIP=yes",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        "ForwardX11=no",
        "PermitLocalCommand=no",
        "RequestTTY=no",
        "HostKeyAlgorithms=ssh-ed25519",
    ] {
        assert!(
            traces[0].contains(required) && traces[1].contains(required),
            "missing {required}"
        );
    }
    assert!(!traces[0].contains("ControlMaster=no"));
    assert!(traces[1].contains("ControlMaster=no"));
    assert!(traces[1].contains("ControlPath=none"));
    assert!(traces[1].contains("ConnectTimeout=8"));

    // BB03b: --expected-sha256 omitted -> inspect first, then apply with the sha it reported
    // (existing file) or null (file the host does not list).
    for (remote, expected) in [
        (
            "/etc/ssh/sshd_config",
            format!("\"expected_sha256\":\"{}\"", "a".repeat(64)),
        ),
        (
            "/etc/ssh/sshd_config.d/99-new.conf",
            "\"expected_sha256\":null".to_string(),
        ),
    ] {
        let _ = fs::remove_file(&env.trace_file);
        let _ = fs::remove_file(&env.stdin_log);
        let auto = env.run_cli(
            &[
                "apply",
                "lab",
                "--hosts-file",
                hosts,
                "--file",
                remote,
                "--content-file",
                content,
                "--timeout",
                "30",
            ],
            "happy",
        );
        assert!(
            auto.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&auto.stderr)
        );
        assert_eq!(
            env.read_traces().len(),
            3,
            "auto sha = 1 inspect + 1 apply + 1 Canary"
        );
        let stdin_log = fs::read_to_string(&env.stdin_log).unwrap();
        let apply_line = stdin_log
            .lines()
            .find(|l| l.contains("\"op\":\"apply\""))
            .expect("apply request sent");
        assert!(apply_line.contains(&expected), "{apply_line}");
    }

    // BB04: validation_fail -> exit 1, ROLLED_BACK, only 1 SSH invocation (no Canary attempted).
    let _ = fs::remove_file(&env.trace_file);
    let val = env.run_cli(
        &[
            "apply",
            "lab",
            "--hosts-file",
            hosts,
            "--file",
            "/etc/ssh/sshd_config.d/99-hardening.conf",
            "--content-file",
            content,
            "--expected-sha256",
            "null",
        ],
        "validation_fail",
    );
    assert!(!val.status.success());
    let val_v: Value = serde_json::from_slice(&val.stdout).unwrap();
    assert_eq!(val_v["state"], json!("ROLLED_BACK"));
    assert_eq!(val_v["error"]["code"], json!("VALIDATION_FAILED"));
    assert_eq!(env.read_traces().len(), 1);

    // BB05: hostkey_on_apply -> pre-auth abort => state IDLE, HOST_KEY_MISMATCH.
    let hk1 = env.run_cli(
        &[
            "apply",
            "lab",
            "--hosts-file",
            hosts,
            "--file",
            "/etc/ssh/sshd_config.d/99-hardening.conf",
            "--content-file",
            content,
            "--expected-sha256",
            "null",
        ],
        "hostkey_on_apply",
    );
    assert!(!hk1.status.success());
    let hk1_v: Value = serde_json::from_slice(&hk1.stdout).unwrap();
    assert_eq!(hk1_v["state"], json!("IDLE"));
    assert_eq!(hk1_v["error"]["code"], json!("HOST_KEY_MISMATCH"));

    // BB06: hostkey_on_canary (T11) -> UNCERTAIN_PENDING_WATCHDOG + HOST_KEY_MISMATCH.
    let hk2 = env.run_cli(
        &[
            "apply",
            "lab",
            "--hosts-file",
            hosts,
            "--file",
            "/etc/ssh/sshd_config.d/99-hardening.conf",
            "--content-file",
            content,
            "--expected-sha256",
            "null",
        ],
        "hostkey_on_canary",
    );
    assert!(!hk2.status.success());
    let hk2_v: Value = serde_json::from_slice(&hk2.stdout).unwrap();
    assert_eq!(hk2_v["state"], json!("UNCERTAIN_PENDING_WATCHDOG"));
    assert_eq!(hk2_v["error"]["code"], json!("HOST_KEY_MISMATCH"));

    // BB07: drop_on_canary -> UNCERTAIN_PENDING_WATCHDOG.
    let drop_res = env.run_cli(
        &[
            "apply",
            "lab",
            "--hosts-file",
            hosts,
            "--file",
            "/etc/ssh/sshd_config.d/99-hardening.conf",
            "--content-file",
            content,
            "--expected-sha256",
            "null",
        ],
        "drop_on_canary",
    );
    assert!(!drop_res.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&drop_res.stdout).unwrap()["state"],
        json!("UNCERTAIN_PENDING_WATCHDOG")
    );

    // BB08: status and rollback CLI subcommands.
    let tx = "0123456789abcdef0123456789abcdef";
    let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let st = env.run_cli(&["status", "lab", tx, "--hosts-file", hosts], "happy");
    assert!(st.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&st.stdout).unwrap()["state"],
        json!("ROLLED_BACK")
    );
    let rb = env.run_cli(
        &["rollback", "lab", tx, tok, "--hosts-file", hosts],
        "happy",
    );
    assert!(rb.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&rb.stdout).unwrap()["op"],
        json!("rollback")
    );
}

#[test]
fn bb_09_and_bb_10_mcp_stdio_and_cli_measurements() {
    let env = TempBlackboxEnv::new("mcp");
    let hosts = env.hosts_file.to_str().unwrap();

    // BB09: Live `ssh-tx mcp` process over real OS stdio pipes.
    let mut child = Command::new(env!("CARGO_BIN_EXE_ssh-tx"))
        .args(["mcp", "--hosts-file", hosts])
        .env("SSH_TX_SSH_BIN", &env.fake_ssh)
        .env("FAKE_SSH_SCENARIO", "happy")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    fn mcp_rpc(stdin: &mut ChildStdin, reader: &mut BufReader<ChildStdout>, line: &str) -> Value {
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        reader.read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).unwrap()
    }

    assert_eq!(
        mcp_rpc(
            &mut stdin,
            &mut reader,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#
        )["result"]["serverInfo"]["name"],
        json!("ssh-tx")
    );
    // Notification emits zero output before next request.
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    assert_eq!(
        mcp_rpc(
            &mut stdin,
            &mut reader,
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#
        )["result"],
        json!({})
    );

    let tools = mcp_rpc(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
    );
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "ssh_tx_inspect",
            "ssh_tx_apply_firewall",
            "ssh_tx_audit",
            "ssh_tx_apply_sshd",
            "ssh_tx_apply_authorized_keys"
        ]
    );

    assert_eq!(
        mcp_rpc(&mut stdin, &mut reader, "not json")["error"]["code"],
        json!(-32700)
    );
    assert_eq!(
        mcp_rpc(
            &mut stdin,
            &mut reader,
            r#"{"jsonrpc":"1.0","id":4,"method":"ping"}"#
        )["error"]["code"],
        json!(-32600)
    );
    assert_eq!(
        mcp_rpc(
            &mut stdin,
            &mut reader,
            r#"{"jsonrpc":"2.0","id":5,"method":"nope"}"#
        )["error"]["code"],
        json!(-32601)
    );
    assert_eq!(
        mcp_rpc(
            &mut stdin,
            &mut reader,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"shell","arguments":{}}}"#
        )["error"]["code"],
        json!(-32601)
    );
    assert_eq!(
        mcp_rpc(
            &mut stdin,
            &mut reader,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ssh_tx_apply_sshd","arguments":{"host":"lab","timeout_seconds":5,"changes":[]}}}"#
        )["result"]["isError"],
        json!(true)
    );

    // Live MCP tool calls through fake_ssh.
    let m_ins = mcp_rpc(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ssh_tx_inspect","arguments":{"host":"lab"}}}"#,
    );
    assert_eq!(m_ins["result"]["structuredContent"]["ok"], json!(true));

    let m_app = mcp_rpc(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ssh_tx_apply_sshd","arguments":{"host":"lab","timeout_seconds":30,"changes":[{"path":"/etc/ssh/sshd_config.d/99-ok.conf","action":"write","content_base64":"TG9naW5HcmFjZVRpbWUgMzAK","expected_sha256":null}]}}}"#,
    );
    assert_eq!(
        m_app["result"]["structuredContent"]["state"],
        json!("COMMITTED")
    );
    assert_eq!(
        m_app["result"]["structuredContent"]["ssh_access_verified"],
        json!(true)
    );

    // BB09b: Live MCP v0.2 tools (inspect authorized_keys + apply_authorized_keys + apply_sshd verify_port).
    let m_ins_ak = mcp_rpc(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ssh_tx_inspect","arguments":{"host":"lab","resource":"authorized_keys","target_user":"linux"}}}"#,
    );
    assert_eq!(m_ins_ak["result"]["structuredContent"]["ok"], json!(true));

    let m_ak = mcp_rpc(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ssh_tx_apply_authorized_keys","arguments":{"host":"lab","timeout_seconds":30,"verify_identity":"/tmp/new_key","changes":[{"path":"/home/linux/.ssh/authorized_keys","action":"write","content_base64":"c3NoLWVkMjU1MTkgQUFBQUMzTnphQzFsWkRJMU5URTVBQUFBSVRlc3RLZXkK","expected_sha256":null}]}}}"#,
    );
    assert_eq!(
        m_ak["result"]["structuredContent"]["state"],
        json!("COMMITTED")
    );
    assert_eq!(
        m_ak["result"]["structuredContent"]["ssh_access_verified"],
        json!(true)
    );

    let m_port = mcp_rpc(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"ssh_tx_apply_sshd","arguments":{"host":"lab","timeout_seconds":30,"verify_port":2223,"changes":[{"path":"/etc/ssh/sshd_config.d/99-port.conf","action":"write","content_base64":"UG9ydCAyMjIzCg==","expected_sha256":null}]}}}"#,
    );
    assert_eq!(
        m_port["result"]["structuredContent"]["state"],
        json!("COMMITTED")
    );
    assert_eq!(
        m_port["result"]["structuredContent"]["ssh_access_verified"],
        json!(true)
    );

    // BB09c: expected_sha256 is optional in MCP (resolved by an inspect before the apply).
    let m_auto = mcp_rpc(
        &mut stdin,
        &mut reader,
        r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"ssh_tx_apply_sshd","arguments":{"host":"lab","timeout_seconds":30,"changes":[{"path":"/etc/ssh/sshd_config","action":"write","content_base64":"TG9naW5HcmFjZVRpbWUgMzAK"}]}}}"#,
    );
    assert_eq!(
        m_auto["result"]["structuredContent"]["state"],
        json!("COMMITTED")
    );

    // BB10A: 100 real stdio JSON-RPC ping round-trips measurement.
    let mut rtts_us = Vec::with_capacity(100);
    let t_mcp = Instant::now();
    for id in 100..200 {
        let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"ping"}}"#);
        let t0 = Instant::now();
        let r = mcp_rpc(&mut stdin, &mut reader, &req);
        rtts_us.push(t0.elapsed().as_micros());
        assert_eq!(r["id"], json!(id));
    }
    let mcp_total_ms = t_mcp.elapsed().as_secs_f64() * 1000.0;
    rtts_us.sort_unstable();
    let mcp_mean_us = rtts_us.iter().sum::<u128>() as f64 / rtts_us.len() as f64;
    let mcp_p95_us = rtts_us[94];

    drop(stdin);
    let st = child.wait().unwrap();
    assert!(st.success());

    // BB10B: 20 full OS CLI invocations (`ssh-tx apply` -> 2 ssh calls each).
    let content = env.content_file.to_str().unwrap();
    let mut cli_ms = Vec::with_capacity(20);
    let t_cli = Instant::now();
    for _ in 0..20 {
        let t0 = Instant::now();
        let res = env.run_cli(
            &[
                "apply",
                "lab",
                "--hosts-file",
                hosts,
                "--file",
                "/etc/ssh/sshd_config.d/99-ok.conf",
                "--content-file",
                content,
                "--expected-sha256",
                "null",
            ],
            "happy",
        );
        assert!(res.status.success());
        cli_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let cli_total_ms = t_cli.elapsed().as_secs_f64() * 1000.0;
    let cli_mean_ms = cli_ms.iter().sum::<f64>() / cli_ms.len() as f64;

    println!("[MEASUREMENT] bb_mcp_100_rtts: total_ms={mcp_total_ms:.2} mean_us={mcp_mean_us:.1} p95_us={mcp_p95_us}");
    println!(
        "[MEASUREMENT] bb_cli_apply_20_runs: total_ms={cli_total_ms:.2} mean_ms={cli_mean_ms:.2}"
    );

    // BB11: CLI --verify-port & --resource authorized-keys --verify-identity trace verification.
    let new_kh = env.root.join("kh_22");
    fs::write(
        &new_kh,
        "127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n",
    )
    .unwrap();
    let port_res = env.run_cli(
        &[
            "apply",
            "lab",
            "--target",
            "sshtx@127.0.0.1",
            "--known-hosts",
            new_kh.to_str().unwrap(),
            "--identity",
            env.root.join("id_ed25519").to_str().unwrap(),
            "--port",
            "22",
            "--file",
            "/etc/ssh/sshd_config.d/99-port.conf",
            "--content-file",
            content,
            "--expected-sha256",
            "null",
            "--verify-port",
            "2222",
        ],
        "happy",
    );
    assert!(port_res.status.success());
    let traces = env.read_traces();
    let canary_port_trace = traces.last().unwrap();
    assert!(
        canary_port_trace.contains("-p|2222"),
        "trace={canary_port_trace}"
    );
    assert!(
        canary_port_trace.contains("HostKeyAlias=127.0.0.1"),
        "trace={canary_port_trace}"
    );

    let ak_res = env.run_cli(
        &[
            "apply",
            "lab",
            "--resource",
            "authorized-keys",
            "--hosts-file",
            hosts,
            "--file",
            "/home/linux/.ssh/authorized_keys",
            "--content-file",
            content,
            "--expected-sha256",
            "null",
            "--verify-identity",
            "/tmp/id_v2",
        ],
        "happy",
    );
    assert!(ak_res.status.success());
    let traces2 = env.read_traces();
    let canary_id_trace = traces2.last().unwrap();
    assert!(
        canary_id_trace.contains("-i|/tmp/id_v2"),
        "trace={canary_id_trace}"
    );
}
