# ssh-tx

**Change sshd and firewall rules over SSH without ever locking yourself out.**
Every change is a transaction: the server applies it, a fresh *Canary* SSH login has to
succeed, and if it doesn't, the server itself restores the previous state. It works the same
whether the change comes from you, a script, or an AI agent (built-in MCP server).

[![Watch the 2-minute explainer: how ssh-tx works, with a real demo](docs/videos/ssh-tx-explainer-en-thumbnail.png)](docs/videos/ssh-tx-explainer-en.mp4)

**▶ [Watch the 2-minute explainer](docs/videos/ssh-tx-explainer-en.mp4)** (narrated, animated, real demo) ·
[vertical cut for phones](docs/videos/ssh-tx-explainer-en-vertical.mp4)

![A firewall rule that blocks SSH is applied and the server rolls it back by itself](docs/videos/02-firewall-typo-en.gif)

| Short demo | English | Português |
| :--- | :--- | :--- |
| One wrong sshd line | [MP4](docs/videos/01-ssh-lockout-en.mp4) · [GIF](docs/videos/01-ssh-lockout-en.gif) | [MP4](docs/videos/01-ssh-lockout-pt.mp4) · [GIF](docs/videos/01-ssh-lockout-pt.gif) |
| Firewall typo: 22 instead of 23 | [MP4](docs/videos/02-firewall-typo-en.mp4) · [GIF](docs/videos/02-firewall-typo-en.gif) | [MP4](docs/videos/02-firewall-typo-pt.mp4) · [GIF](docs/videos/02-firewall-typo-pt.gif) |
| An AI agent changing your firewall (scripted replay) | [MP4](docs/videos/03-ai-agent-en.mp4) · [GIF](docs/videos/03-ai-agent-en.gif) | [MP4](docs/videos/03-ai-agent-pt.mp4) · [GIF](docs/videos/03-ai-agent-pt.gif) |

All videos are recorded on a real host with real commands ([how](demo/video/record.sh));
narration scripts: [EN](docs/videos/SCRIPT-EN.md) · [PT](docs/videos/ROTEIRO-PT.md).

---

## What it protects

| Resource | Files | Validated with | Applied with |
| :--- | :--- | :--- | :--- |
| `sshd` | `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf` | `sshd -t` | reload `ssh.service` / `sshd.service`, or `ssh.socket` drop-in for `Port` |
| `authorized_keys` | `/root/.ssh/authorized_keys`, `/home/<user>/.ssh/authorized_keys` | OpenSSH key parsing | atomic write, Canary with the new key |
| `firewall` (**v0.3**) | nftables: `/etc/nftables.conf`, `/etc/nftables.d/*.nft` | `nft -c -f` | `nft -f`; rollback restores files **and** the live ruleset |
| | ufw: `/etc/ufw/{user,user6,before,before6,after,after6}.rules` | — | `ufw reload` |
| | firewalld: `/etc/firewalld/firewalld.conf`, `/etc/firewalld/zones/*.xml` | `firewall-cmd --check-config` | `firewall-cmd --reload` |

Two firewall managers fighting over the same ruleset is refused (`FIREWALL_BACKEND_CONFLICT`),
e.g. editing `/etc/nftables.conf` while ufw or firewalld is active.

## How a transaction works

1. **Precondition**: every change carries the file's expected sha256 (`null` for a new file); a concurrent edit makes the apply fail instead of being overwritten. Leave `--expected-sha256` out and the client reads it with an `inspect` just before applying; pass it yourself (from an earlier `inspect`) to also catch edits made since you last looked.
2. **Snapshot**: the guardian stores the old files (and, for nftables, the live ruleset) with fsync.
3. **Apply + validate**: write, run the validator, reload; any failure rolls back immediately.
4. **Watchdog**: a `CLOCK_MONOTONIC` timer (15–120 s) is armed *on the server*.
5. **Canary**: the client opens a **new** SSH connection. Only if it succeeds does it send `commit`.
6. Otherwise the watchdog fires and the server restores the snapshot, even if the client crashed or the network died.

Before any of that, **`--dry-run`** stages the change in a scratch directory, runs the validator
against it, shows a diff and warns about classic lockouts (`PubkeyAuthentication no`,
`AllowUsers` without `sshtx`, `tcp dport 22 drop`, a default-drop policy without an SSH accept,
`flush ruleset` removing Docker/fail2ban tables...). Nothing on the host changes.

Every apply, dry-run, commit, rollback and recovery is appended to a JSONL **audit log**
(`/var/lib/ssh-tx/audit.jsonl`), readable remotely with `ssh-tx audit`.

```text
 ssh-tx CLI / MCP client ──SSH (pinned host key, BatchMode)──► sshd
 (Linux / macOS / Windows)                                      │ ForcedCommand
                                                                ▼
                                          ssh-tx-bridge (unprivileged user sshtx)
                                                                │ /run/ssh-tx/guardian.sock (SO_PEERCRED)
                                                                ▼
                                          ssh-tx-guardian (root): snapshot → apply → validate
                                                                → watchdog → commit | rollback
                                          ssh-tx-recover.service: restores a dirty snapshot at
                                          boot, before ssh and the firewall start
```

---

## Install the server

**One command** (Debian/Ubuntu, RHEL/Fedora/Rocky/Alma, or any systemd Linux via the static
tarball). Pass the public key of the client that will drive transactions:

```bash
curl -fsSL https://raw.githubusercontent.com/manassesbinga/ssh-tx/main/deploy/get.sh \
  | sudo sh -s -- --key "$(cat ~/.ssh/sshtx_ed25519.pub)"
```

Run that `$(cat ...)` part on your client, or paste the key line itself. The script verifies
the download against the release's `SHA256SUMS.txt`, installs it, authorizes the key and
prints the `known_hosts` line and `hosts.json` entry to paste on the client. It never touches
your sshd or firewall configuration. Options: `--version vX.Y.Z`, `--format deb|rpm|tar`,
`--key-file <path>`. Prefer to read it first? `curl -fsSLO .../deploy/get.sh`, then `sudo sh get.sh --key ...`.

**Uninstall**, whichever way it was installed (deb, rpm or tarball):

```bash
curl -fsSL https://raw.githubusercontent.com/manassesbinga/ssh-tx/main/deploy/get.sh \
  | sudo sh -s -- --uninstall            # keeps the audit log, state and the sshtx user
curl -fsSL https://raw.githubusercontent.com/manassesbinga/ssh-tx/main/deploy/get.sh \
  | sudo sh -s -- --uninstall --purge    # also deletes /var/lib/ssh-tx and the sshtx user
```

It refuses while a transaction is still open (stopping the guardian would leave an unverified
change with no watchdog); wait for it, or pass `--force`. Changes that were already committed
stay in place: your sshd configuration and firewall rules are never touched.

**Packages (v0.4)** — Debian/Ubuntu and RHEL/Fedora/Rocky/Alma, from the
[releases page](https://github.com/manassesbinga/ssh-tx/releases):

```bash
sudo apt install ./ssh-tx_0.4.0-1_amd64.deb        # Debian / Ubuntu
sudo dnf install ./ssh-tx-0.4.0-1.x86_64.rpm       # RHEL / Fedora / Rocky / Alma

# Authorize the client key that will drive transactions:
sudo ssh-tx-guardian --authorize-key /path/to/client_ed25519.pub
```

The package creates the `sshtx` user, `/var/lib/ssh-tx`, and enables `ssh-tx-recover.service`
and `ssh-tx-guardian.service`. It never touches your sshd or firewall configuration.
`apt remove` keeps the audit log; `apt purge` deletes it.

**From source / tarball**:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
sudo ./deploy/install-server.sh target/x86_64-unknown-linux-musl/release /path/to/client_ed25519.pub
```

**Try it in a disposable lab** (VM or WSL distro you don't mind breaking):

```bash
sudo ./demo/lab/setup-lab.sh target/x86_64-unknown-linux-musl/release "$USER"
sudo ./demo/lab/e2e.sh "$USER"            # sshd + nftables scenarios
sudo ./demo/lab/e2e-backends.sh "$USER"   # ufw + firewalld scenarios (enables them temporarily)
```

### Client configuration

`ssh-tx` reads `SSH_TX_HOSTS_FILE`, or `~/.config/ssh-tx/hosts.json`
(`%USERPROFILE%\.config\ssh-tx\hosts.json` on Windows):

```json
{
  "prod-eu": {
    "target": "sshtx@192.0.2.10",
    "port": 22,
    "identity_file": "/home/ops/.ssh/sshtx_ed25519",
    "known_hosts_file": "/home/ops/.ssh/sshtx_known_hosts"
  }
}
```

Host keys are strictly pinned: fill `known_hosts_file` with `ssh-keyscan -t ed25519 <host>`
and check the fingerprint.

---

## CLI

Output is JSON by default (for scripts). Add `--format text` or set `SSH_TX_FORMAT=text` for
the human-readable view shown in the videos.

```bash
ssh-tx inspect prod-eu                                   # sshd files, sha256, ports, activation
ssh-tx inspect prod-eu --resource firewall               # detected backend + firewall files
ssh-tx inspect prod-eu --resource authorized-keys --user sshtx

# Firewall: dry run first, then apply with a 30 s watchdog
ssh-tx apply prod-eu --resource firewall --file /etc/nftables.conf \
  --content-file ./nftables.conf --dry-run
ssh-tx apply prod-eu --resource firewall --file /etc/nftables.conf \
  --content-file ./nftables.conf --timeout 30

# sshd drop-in; --wait blocks until the watchdog has resolved a failed Canary
ssh-tx apply prod-eu --file /etc/ssh/sshd_config.d/99-hardening.conf \
  --content-file ./99-hardening.conf --timeout 30 --wait

# Port change with the Canary on the new port
ssh-tx apply prod-eu --file /etc/ssh/sshd_config.d/99-port.conf \
  --content-file ./99-port.conf --verify-port 2222

# Key rotation, verified with the new key
ssh-tx apply prod-eu --resource authorized-keys --file /home/sshtx/.ssh/authorized_keys \
  --content-file ./authorized_keys_v2 --verify-identity ~/.ssh/sshtx_v2

ssh-tx apply prod-eu --file /etc/ssh/sshd_config.d/99-hardening.conf --delete
ssh-tx apply prod-eu --changes-json ./changes.json       # up to 16 files atomically
ssh-tx audit prod-eu --limit 20                          # who changed what, and what happened
ssh-tx status prod-eu <tx_id>
ssh-tx rollback prod-eu <tx_id> <commit_token>
```

### If a rollback itself fails

The guardian goes fail-closed (`RECOVERY_REQUIRED`) and refuses new changes; inspect, status
and audit still work. On the host:

```bash
sudo systemctl stop ssh-tx-guardian
sudo ssh-tx-guardian --resolve-recovery     # restores the preserved snapshot and reloads
sudo systemctl start ssh-tx-guardian
```

---

## AI agents (MCP)

```json
{
  "mcpServers": {
    "ssh-tx": {
      "command": "/usr/local/bin/ssh-tx",
      "args": ["mcp", "--hosts-file", "/home/ops/.config/ssh-tx/hosts.json"]
    }
  }
}
```

| Tool | Purpose |
| :--- | :--- |
| `ssh_tx_inspect` | Read-only: `resource` = `sshd`, `authorized_keys` (+ `target_user`) or `firewall` |
| `ssh_tx_apply_firewall` | Transactional nftables / ufw / firewalld change |
| `ssh_tx_audit` | Last `limit` (1–50) audit records |
| `ssh_tx_apply_sshd` | Transactional sshd change (optional `verify_port`) |
| `ssh_tx_apply_authorized_keys` | Transactional key change (optional `verify_identity`) |

Every apply tool takes `changes[]`, `timeout_seconds` (15–120), `dry_run` and
`wait_for_rollback`. `expected_sha256` in each change is optional (read just before the apply
when omitted). Applies from MCP are tagged `initiator: "mcp"` in the audit log, so you
can tell agent changes from human ones. An agent can be wrong; it cannot lock you out.

---

## Limits

| Constraint | Value |
| :--- | :--- |
| Changes per transaction | 1–16 files, one resource type, one firewall backend |
| File size | 32 KiB decoded |
| Watchdog | 15–120 s (default 45 s) |
| Filesystem guards | `O_NOFOLLOW`; symlinks, FIFOs, group/world-writable parents are refused |
| `sshtx` key guard | every key needs `restrict,command="/usr/local/bin/ssh-tx-bridge"` |
| Platforms (server) | Linux + systemd. Tested on Ubuntu 24.04 (sshd, nftables, ufw, firewalld). RHEL/Fedora (`sshd.service`, SELinux relabel, firewalld) is implemented but not yet tested on a real RHEL host. |
| Platforms (client) | Linux, macOS, Windows |

## Documentation

- [PROTOCOL.md](PROTOCOL.md) — wire protocol, error codes, MCP schemas
- [STATE_MACHINE.md](STATE_MACHINE.md) — server state machine, snapshots, boot recovery
- [TEST_PLAN.md](TEST_PLAN.md) — test matrix
- [SECURITY.md](SECURITY.md) — security model and reporting
- [CHANGELOG.md](CHANGELOG.md) · [ROADMAP.md](ROADMAP.md) · [LICENSE](LICENSE) (MIT)
