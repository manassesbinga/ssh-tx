# Narration script: ssh-tx (EN)

Three short videos (35–60 s), all recorded on a real Linux host. The `*-en.mp4` / `*-en.gif`
files here already carry on-screen captions; this script is for a voice-over (YouTube,
LinkedIn, X) or a live talk.

Regenerate: `sudo ./demo/video/record.sh <user> en` on a lab built with
`demo/lab/setup-lab.sh` (use a throwaway VM: the scenes drop SSH for a few seconds).

---

## Opening (before video 1, 10 s, camera or slide)

> "If you run servers, you've been here: you change one line in SSH or the firewall, hit
> Enter... and the session freezes. Now it's a support ticket, a rescue console, or a drive
> to the datacenter. ssh-tx makes that never happen again."

## Video 1: one wrong sshd line (38 s)

| Time | Screen | Narration |
|---|---|---|
| 0:00 | Title | "First, the classic: an sshd 'hardening'." |
| 0:04 | `cat sshd-lockout.conf` | "This config passes `sshd -t`. The syntax is fine. But it turns off key login for everyone." |
| 0:10 | `--dry-run` | "Before changing anything, a dry run. ssh-tx checks the syntax on a staged copy, shows the diff, and warns: key logins will be refused." |
| 0:20 | apply `--wait` | "Say someone ignores the warning and applies. The server applies it, then tries a fresh, independent SSH login: the Canary." |
| 0:27 | `ROLLED BACK` | "The Canary failed. So the server itself, without relying on the client, restored the previous config." |
| 0:32 | `inspect` | "Still have access. No console, no ticket." |

## Video 2: firewall, 22 instead of 23 (60 s)

| Time | Screen | Narration |
|---|---|---|
| 0:00 | Title | "Now the firewall. You meant to block telnet, port 23. You typed 22." |
| 0:06 | `grep dport` | "One key off, and the rule blocks SSH itself." |
| 0:10 | `SHA=$(sha256sum ...)` | "ssh-tx requires the file's current hash, so it never overwrites someone else's change." |
| 0:14 | `--dry-run` | "The dry run runs `nft -c` on a staged copy and warns: this rule blocks the SSH port." |
| 0:24 | apply `--wait` | "Applying anyway. The rules go live, and the Canary knocks on port 22... which is closed." |
| 0:33 | `ROLLED BACK` | "Fifteen seconds later the server restores the file **and** the ruleset that was loaded in memory." |
| 0:38 | `inspect firewall` | "SSH is open again." |
| 0:42 | correct rule | "A correct change, blocking a scanner network, commits as usual." |
| 0:50 | `audit` | "And it's all in the audit log: dry runs, applies, commits and rollbacks." |

## Video 3: an AI agent changing your firewall (35 s)

Say up front: **this is a scripted replay, not a live model. The server and responses are
real.**

| Time | Screen | Narration |
|---|---|---|
| 0:00 | Title | "More and more, it's an AI agent touching your servers. Agents make mistakes, and they're never nervous about hitting Enter." |
| 0:05 | `user > Block telnet` | "A simple request. The agent uses ssh-tx as an MCP tool." |
| 0:09 | `ssh_tx_inspect` | "It reads the current state and hash first." |
| 0:13 | dry run with warnings | "It does a dry run, and ssh-tx warns: this rule blocks SSH." |
| 0:18 | `ROLLED_BACK` | "The agent ignores the warning and applies. The server rolls it back on its own." |
| 0:26 | `COMMITTED` | "The agent sees the mistake, fixes it, applies. This time it commits." |
| 0:31 | end | "The agent's mistake never locked you out." |

## Closing (10 s)

> "ssh-tx is open source, one static binary, no dependencies on the server. It covers sshd,
> nftables, ufw and firewalld, on Debian and Ubuntu, with RHEL and Fedora support in testing.
> Link below."

## Short post text

> Changed a firewall rule and lost SSH? ssh-tx applies the change and keeps it only if a fresh
> SSH login works. If it fails, the server undoes everything itself. sshd + nftables/ufw/firewalld,
> with dry-run, audit log, and an MCP server for AI agents. Open source (MIT).
> https://github.com/manassesbinga/ssh-tx
