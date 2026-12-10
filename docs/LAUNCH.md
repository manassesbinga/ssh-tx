# Launch kit

## Videos and where each one goes

| Asset | Length | Use it on |
| :--- | :--- | :--- |
| `videos/ssh-tx-explainer-en.mp4` (16:9, narrated, animated, real demo) | 1:50 | YouTube, Hacker News "Show HN" link, Reddit (r/selfhosted, r/sysadmin, r/devops, r/homelab), blog post |
| `videos/ssh-tx-explainer-en-vertical.mp4` (9:16) | 1:50 | YouTube Shorts, LinkedIn, Instagram Reels, TikTok |
| `videos/ssh-tx-explainer-en-thumbnail.png` | — | YouTube thumbnail, link previews |
| `videos/02-firewall-typo-en.gif` | 60 s | README hero, X / Bluesky / Mastodon posts, GitHub Discussions |
| `videos/0*-pt.*` + `ROTEIRO-PT.md` | 35–60 s | Portuguese-speaking communities |

Why this mix: published analyses of developer-tool videos put the typical length around
1–2 minutes, almost always with a voice-over and a real terminal on screen; and the same
recording cut into several formats reaches more channels than a single cut.

Regenerate the explainer: `demo/video/explainer/` (`tts.ps1` with `ELEVENLABS_API_KEY`, then
`render.py`). The narration audio and timestamps are committed, so re-rendering does not need
the key.

## GitHub discoverability (measured 2026-12-10, repository search via the API)

| Query | Results | ssh-tx position |
| :--- | :--- | :--- |
| `canary ssh` | 27 | 10 |
| `ssh watchdog` | 90 | 29 |
| `ssh rollback` | 228 | 35 |
| `firewall rollback` | 127 | not in top 300 |
| `nftables rollback` | 43 | not in top 300 |
| `ssh lockout` | 54 | not in top 300 |
| `mcp ssh` | 2,149 | not in top 300 |
| `nftables` / `ufw` / `sshd` | 2,600–3,600 | not in top 300 |

Causes: the description still describes v0.2 (no "firewall", "nftables", "ufw", "lockout"),
the repository has **no topics**, and 0 stars (stars weigh heavily in "best match").

Proposed description (≤ 350 chars):

> Change sshd and firewall rules (nftables, ufw, firewalld) over SSH without locking yourself
> out: a server-side watchdog rolls back unless a fresh SSH login succeeds. Dry-run, audit
> log, and an MCP server for AI agents.

Proposed topics (max 20): `ssh`, `sshd`, `openssh`, `firewall`, `nftables`, `ufw`,
`firewalld`, `rollback`, `lockout`, `sysadmin`, `devops`, `linux`, `server-hardening`,
`mcp`, `mcp-server`, `ai-agents`, `infrastructure`, `security`, `rust`, `cli`.

Beyond GitHub search: list the project in MCP directories (the official MCP registry,
awesome-mcp-servers) and in awesome-sysadmin / awesome-selfhosted, where people searching for
"MCP SSH" actually look; and set a social preview image (Settings → Social preview) using the
thumbnail.
