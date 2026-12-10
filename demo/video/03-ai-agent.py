#!/usr/bin/env python3
"""Scripted replay of an AI agent's MCP tool calls against a real `ssh-tx mcp` server.

The "agent" lines are written in advance (this is not a live model); every tool call and
every response shown comes from the real server and the real host.
"""
import base64
import json
import os
import subprocess
import sys
import time

PT = os.environ.get("VIDEO_LANG") == "pt"
SCEN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scenarios")
CONF = "/etc/nftables.conf"


def t(pt, en):
    return pt if PT else en


def out(text="", pause=0.0):
    print(text, flush=True)
    time.sleep(pause)


def agent(pt, en):
    out(f"\033[1;35m{t('agente', 'agent')} >\033[0m {t(pt, en)}", 2.2)


class Mcp:
    def __init__(self):
        self.proc = subprocess.Popen(
            ["ssh-tx", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        self.next_id = 0
        self.request("initialize", {})

    def request(self, method, params):
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())["result"]

    def call(self, tool, shown, args):
        out(f"\033[1;36m  → MCP {tool}\033[0m {shown}", 0.8)
        result = self.request("tools/call", {"name": tool, "arguments": args})
        if "structuredContent" not in result:
            sys.exit(f"tool error: {result['content'][0]['text']}")
        return result["structuredContent"]


def change(name, sha):
    with open(os.path.join(SCEN, name), "rb") as fh:
        content = base64.b64encode(fh.read()).decode()
    return [{"path": CONF, "action": "write", "content_base64": content, "expected_sha256": sha}]


def current_sha(mcp):
    data = mcp.call("ssh_tx_inspect", "resource=firewall", {"host": "lab", "resource": "firewall"})["data"]
    return next(f["sha256"] for f in data["files"] if f["path"] == CONF)


def show(summary):
    data = summary.get("data") or {}
    if data.get("dry_run"):
        out(f"    \033[1;36m{t('ENSAIO — nada foi alterado', 'DRY RUN — nothing was changed')}\033[0m")
    else:
        state = summary.get("state")
        color = {"COMMITTED": "32", "ROLLED_BACK": "33"}.get(state, "36")
        out(f"    state: \033[1;{color}m{state}\033[0m")
    for warning in data.get("warnings", []):
        out(f"    \033[1;33m⚠ {warning}\033[0m", 0.6)
    if summary.get("error"):
        out(f"    {summary['error']['code']}: {summary['error']['message']}")
    out(pause=2.0)


def main():
    out("\033[2J\033[H", 0.3)
    out(f"\033[1;37;44m  {t('3/3  Um agente de IA a mexer no teu firewall', '3/3  An AI agent changing your firewall')}  \033[0m")
    out(f"\033[2m{t('Guião reproduzido (não é um modelo ao vivo). Servidor e respostas são reais.', 'Scripted replay (not a live model). Server and responses are real.')}\033[0m\n", 2.5)
    mcp = Mcp()

    out(f"\033[1m{t('pedido', 'user')} >\033[0m {t('Bloqueia o telnet neste servidor.', 'Block telnet on this server.')}\n", 2.0)
    agent("Vou ler o estado atual do firewall.", "Let me read the current firewall state.")
    sha = current_sha(mcp)
    out(f"    sha256: {sha[:16]}…\n", 1.5)

    agent("Escrevo a regra e faço um ensaio.", "I'll write the rule and do a dry run.")
    # The agent's mistake: port 22 instead of 23.
    show(mcp.call("ssh_tx_apply_firewall", "dry_run=true", {"host": "lab", "dry_run": True, "changes": change("nft-lockout.conf", sha)}))

    agent("Parece certo, vou aplicar. (Erro: não li o aviso.)", "Looks fine, applying. (Mistake: it ignored the warning.)")
    show(mcp.call("ssh_tx_apply_firewall", "timeout_seconds=15 wait_for_rollback=true",
                  {"host": "lab", "timeout_seconds": 15, "wait_for_rollback": True, "changes": change("nft-lockout.conf", sha)}))

    agent("O servidor reverteu: eu tinha bloqueado a porta 22. Corrijo e tento de novo.",
          "The server rolled it back: I had blocked port 22. Fixing and retrying.")
    sha = current_sha(mcp)
    show(mcp.call("ssh_tx_apply_firewall", t("(regra corrigida)", "(corrected rule)"),
                  {"host": "lab", "changes": change("nft-block-scanners.conf", sha)}))

    agent("Feito. O erro nunca te deixou sem acesso, e ficou no registo de auditoria.",
          "Done. The mistake never locked you out, and it is in the audit log.")
    time.sleep(3)
    mcp.proc.stdin.close()
    mcp.proc.wait(timeout=10)


if __name__ == "__main__":
    main()
