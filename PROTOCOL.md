# PROTOCOL.md — Especificação Normativa do Protocolo `ssh-tx` (v0.4)

**Stack:** Rust Minimalista (sem `tokio` no servidor) · **Escopo v0.4:** recursos `firewall` (nftables / ufw / firewalld, ver §5.3), `sshd` (`/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*.conf`, drop-in gerido `ssh.socket.d/99-ssh-tx-port.conf`) e `authorized_keys` (`/root/.ssh/authorized_keys`, `/home/<user>/.ssh/authorized_keys`)

Este documento define o contrato fechado de transporte, autenticação, validação de fronteira, envelope JSON e ferramentas MCP do `ssh-tx`. Qualquer comportamento não explicitamente permitido por esta especificação deve falhar de forma fechada (*fail-closed*).

---

## 1. Arquitetura e Fronteira de Comunicação (3 Componentes)

```mermaid
flowchart LR
    AI["Agente de IA (Claude / Codex / Cursor)"] -->|"MCP stdio"| CLI["ssh-tx (CLI + MCP Local)"]
    CLI -->|"1. Sessão normal / ControlMaster (SSH)"| Bridge["ssh-tx-bridge (sshtx, ForceCommand)"]
    CLI -->|"2. Ligação Canário fresca (ControlMaster=no)"| Bridge
    Bridge -->|"Unix socket 0660 + SO_PEERCRED"| Guardian["ssh-tx-guardian (root, systemd)"]
    Guardian -->|"Adaptador tipado sshd"| SSHD["/etc/ssh/sshd_config e sshd_config.d"]
```

1. **`ssh-tx` (Cliente Local):** CLI e adaptador MCP `stdio`. Invoca `/usr/bin/ssh` com argumentos fixos (sem shell intermediário).
2. **`ssh-tx-bridge` (Servidor, utilizador sem privilégios `sshtx`):** invocado exclusivamente via `ForceCommand` em `/home/sshtx/.ssh/authorized_keys`:
   ```text
   restrict,command="/usr/local/bin/ssh-tx-bridge" ssh-ed25519 AAAA... ssh-tx-agent
   ```
   Não possui permissões de escrita em `/etc/ssh/` nem em `/var/lib/ssh-tx/`.
3. **`ssh-tx-guardian` (Servidor, `root`, serviço `systemd`):** único processo privilegiado. Detém `/var/lib/ssh-tx/` (`0700 root:root`), executa snapshots, validação `sshd -t`, reload do serviço, watchdog (`CLOCK_MONOTONIC`) e verificação de Canário.

---

## 2. Regras de Transporte OpenSSH (`ssh-tx`)

### 2.1. Flags Obrigatórias em Todas as Invocações

O cliente `ssh-tx` deve invocar `ssh` sempre sem shell (`execve`/`Command::new`) com as seguintes flags obrigatórias:

- `-T`
- `-o BatchMode=yes`
- `-o IdentitiesOnly=yes`
- `-o StrictHostKeyChecking=yes`
- `-o UserKnownHostsFile=<caminho_pinado>`
- `-o CheckHostIP=yes`
- `-o ClearAllForwardings=yes`
- `-o ForwardAgent=no`
- `-o ForwardX11=no`
- `-o PermitLocalCommand=no`
- `-o RequestTTY=no`

### 2.2. Proteção contra Troca de Host Key ou Algoritmo (T11)

- O cliente deve rejeitar qualquer alteração de chave do host **ou** alteração inesperada de algoritmo de chave de host face ao `UserKnownHostsFile` pinado.
- Em qualquer falha de verificação de host key, a ligação é abortada antes da autenticação e o cliente devolve o erro `HOST_KEY_MISMATCH`.

### 2.3. Regra da Ligação Canário (`commit`)

- Operações `inspect`, `status`, `apply` e `rollback` podem reutilizar `ControlMaster`.
- A operação `commit` **tem obrigatoriamente** de abrir uma **nova ligação SSH independente** com:
  ```text
  -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=8
  ```
- **Canário com porta ou chave alternativa (v0.2):**
  - Ao validar troca de porta (`--verify-port <p>`), o Canário abre ligação para `<p>` e utiliza `-o HostKeyAlias=<host>` (ou entrada original do `known_hosts`) omitindo `CheckHostIP=yes` quando a entrada `[host]:<p>` ainda não estiver no `UserKnownHostsFile`, mantendo verificação estrita da host key pinada.
  - Ao validar rotação de chave (`--verify-identity <path>`), o Canário autentica exclusivamente com a nova chave (`IdentitiesOnly=yes`).

---

## 3. Autenticação e Validação na Fronteira `bridge` ↔ `guardian`

### 3.1. Permissões e Limites do Socket Unix

- Diretório do socket: `/run/ssh-tx/` com modo `0710`, dono `root:sshtx`.
- Socket Unix (`SOCK_STREAM`): `/run/ssh-tx/guardian.sock` com modo `0660`, dono `root:sshtx`. *(Um socket `0600 root:root` impediria o utilizador `sshtx` de se conectar ao `guardian`.)*
- Limites rígidos de I/O (alocação limitada *antes* de ler o stream):
  - `MAX_REQUEST_BYTES = 65536` (64 KiB)
  - `MAX_RESPONSE_BYTES = 65536` (64 KiB)
  - `SOCKET_IO_TIMEOUT_MS = 5000` (5 segundos)

### 3.2. Validação no `ssh-tx-bridge`

1. Se `SSH_ORIGINAL_COMMAND` estiver definido e não vazio (após trim), rejeita imediatamente sem contactar o `guardian` e devolve erro `ORIGINAL_COMMAND_FORBIDDEN`.
2. Lê do `stdin` até ao máximo de `MAX_REQUEST_BYTES` bytes. Rejeita se exceder `65536` bytes (`PAYLOAD_TOO_LARGE`), se contiver byte NUL (`\0`) ou se não for exatamente 1 linha JSON terminada por `\n` (`PROTOCOL_INVALID`).
3. Encaminha o frame validado para `/run/ssh-tx/guardian.sock`, aguarda 1 linha JSON até `MAX_RESPONSE_BYTES` dentro de `SOCKET_IO_TIMEOUT_MS` e escreve-a em `stdout`.

### 3.3. Autenticação no Kernel e Imposição do Canário no `ssh-tx-guardian`

Para cada ligação aceite em `/run/ssh-tx/guardian.sock`, o `guardian` executa por esta ordem:

1. **Verificação `SO_PEERCRED`:** obtém `ucred { pid, uid, gid }` do kernel. Exige `uid == sshtx_uid` e `gid == sshtx_gid`. Caso contrário fecha o socket e devolve `UNAUTHORIZED_PEER`.
2. **Verificação de binário do peer:** lê `/proc/<cred.pid>/exe` e exige que corresponda exatamente a `/usr/local/bin/ssh-tx-bridge`.
3. **Extração da sessão SSH (`session_instance_id`):**
   - No OpenSSH (`session.c`), `ForceCommand` pode invocar o comando via shell do utilizador (`/bin/sh -c "/usr/local/bin/ssh-tx-bridge"`), pelo que o `PPID` imediato do `bridge` pode ser um processo `/bin/sh` efémero.
   - Por isso, o `guardian` sobe a cadeia de ancestrais a partir de `cred.pid` através de `/proc/<pid>/stat` (com limite máximo de profundidade de 8 níveis) até encontrar o processo ancestral cujo `/proc/<anc>/comm` seja `sshd-session` (ou `sshd` em OpenSSH `< 9.8`).
   - Lê o campo `starttime` (campo 22 em `/proc/<anc>/stat`) desse processo ancestral e forma `session_instance_id = "<anc_pid>:<anc_starttime>"`.
   - Se atingir o limite de profundidade ou PID `1` sem encontrar `sshd-session`/`sshd`, ou se o processo já não estiver ativo, recusa com `UNAUTHORIZED_PEER`.
4. **Imposição no servidor do Canário Independente:**
   - Na operação `apply`, o `guardian` regista `apply_session_id = session_instance_id` e gera `commit_token` aleatório de 256 bits (`CSPRNG`, 64 caracteres hexadecimais lowercase, uso único).
   - Na operação `commit`, o `guardian` **só aceita** o pedido se:
     1. `commit_token` coincidir em comparação de tempo constante (caso contrário: `INVALID_COMMIT_TOKEN`); **e**
     2. `commit_session_id != apply_session_id` (caso contrário: `CANARY_SAME_SESSION`).
   - Isto impede que um cliente reutilize a sessão `ControlMaster` original para falsificar um `commit`.

---

## 4. Envelope JSON Versionado (`version: 1`) e Operações Tipadas

Todos os pedidos e respostas usam **UTF-8 estrito**, schema fechado (`deny_unknown_fields`: qualquer campo extra provoca `PROTOCOL_INVALID`) e exatamente 1 objeto JSON por linha (`\n`).

### 4.1. Formatos Primitivos

- `version`: inteiro fixo `1`.
- `op`: enum `"inspect" | "apply" | "commit" | "rollback" | "status"`.
- `resource`: enum `"sshd" | "authorized_keys"` (default `"sshd"`).
- `tx_id`: string `^[a-f0-9]{32}$` (gerado pelo cliente para idempotência).
- `commit_token`: string `^[a-f0-9]{64}$`.
- `sha256`: string `^[a-f0-9]{64}$`.

### 4.2. Sinais Separados de Verificação

Todas as respostas que reportam estado de execução separam explicitamente os dois sinais independentes:

- `service_health_ok` (`bool`): indica apenas validação sintática local (`sshd -t`) e estado ativo local do serviço (`systemctl is-active` + socket em escuta).
- `ssh_access_verified` (`bool`): passa a `true` **somente** após uma nova ligação SSH Canário autenticar e completar `commit`.

### 4.3. Operação `inspect` (Read-Only)

Não adquire lock mutável e não altera o disco.

**Pedido:**
```json
{
  "version": 1,
  "op": "inspect",
  "resource": "sshd"
}
```

- **Pedido (`authorized_keys`):**
```json
{
  "version": 1,
  "op": "inspect",
  "resource": "authorized_keys",
  "target_user": "sshtx"
}
```

**Resposta:**
```json
{
  "version": 1,
  "ok": true,
  "op": "inspect",
  "state": "IDLE",
  "service_health_ok": true,
  "ssh_access_verified": false,
  "data": {
    "activation_mode": "socket",
    "service_unit": "ssh.socket",
    "config_valid": true,
    "effective_ports": [22],
    "files": [
      {
        "path": "/etc/ssh/sshd_config",
        "present": true,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "mode": "0644"
      },
      {
        "path": "/etc/ssh/sshd_config.d/50-cloud-init.conf",
        "present": true,
        "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "mode": "0644"
      }
    ]
  }
}
```

### 4.4. Operação `apply` (Mutação Transacional)

- `timeout_seconds`: inteiro obrigatório ou default `45`, intervalo permitido `15..120`.
- `changes`: array não vazio com `1` a `16` entradas:
  - `path`: string absoluta dentro do escopo `sshd`.
  - `action`: `"write" | "delete"`.
  - `content_base64`: obrigatório e não vazio quando `action == "write"` (máximo 32 KiB descodificados); proibido/omitido quando `action == "delete"`.
  - `expected_sha256`: `sha256` (64 hex) do ficheiro atual **ou** `null` se o ficheiro não existir antes da mutação.
- `reload_service`: booleano (`true` obrigatório para `resource == "sshd"` e `resource == "firewall"`; opcional/`false` para `resource == "authorized_keys"`).
- `dry_run` *(v0.3, opcional, default `false`)*: se `true`, o guardian valida caminhos, `expected_sha256`, sintaxe numa cópia em `/var/lib/ssh-tx/dryrun/<tx_id>` (`sshd -t -f` / `nft -c -f`), corre o lint de bloqueio e devolve um diff. **Nada é alterado**, nenhum lock é mantido e não há `commit_token`. Resposta: `data = { dry_run, resource, backend, would_apply, files: [{path, action, current_sha256, new_sha256, changed, diff}], checks: [{name, status: pass|fail|skip, detail}], warnings, note }`. Se uma verificação falhar, `ok == false` com o mesmo `data`.
- `initiator` *(v0.3, opcional)*: `[a-z0-9._-]{1,32}`, registado no log de auditoria (o cliente envia `cli` ou `mcp`).
- Para `resource == "authorized_keys"`, apenas `action == "write"` é aceite (`delete` devolve `PROTOCOL_INVALID`).

**Pedido:**
```json
{
  "version": 1,
  "op": "apply",
  "resource": "sshd",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "timeout_seconds": 45,
  "reload_service": true,
  "changes": [
    {
      "path": "/etc/ssh/sshd_config.d/99-hardening.conf",
      "action": "write",
      "content_base64": "TG9naW5HcmFjZVRpbWUgMzAK",
      "expected_sha256": null
    }
  ]
}
```

**Resposta (quando validação + reload locais passam e o watchdog é armado):**
```json
{
  "version": 1,
  "ok": true,
  "op": "apply",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "state": "PENDING_COMMIT",
  "service_health_ok": true,
  "ssh_access_verified": false,
  "data": {
    "commit_token": "4f8e2c1a9b0d7e6f3a5c8b2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f",
    "deadline_monotonic_ms": 45000
  }
}
```

**Resposta (quando `sshd -t` ou `reload` falha localmente — rollback imediato):**
```json
{
  "version": 1,
  "ok": false,
  "op": "apply",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "state": "ROLLED_BACK",
  "service_health_ok": false,
  "ssh_access_verified": false,
  "error": {
    "code": "VALIDATION_FAILED",
    "message": "sshd -t failed; previous sshd configuration was restored."
  }
}
```

### 4.5. Operação `commit` (Obrigatória via Ligação Canário)

**Pedido:**
```json
{
  "version": 1,
  "op": "commit",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "commit_token": "4f8e2c1a9b0d7e6f3a5c8b2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f"
}
```

**Resposta:**
```json
{
  "version": 1,
  "ok": true,
  "op": "commit",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "state": "COMMITTED",
  "service_health_ok": true,
  "ssh_access_verified": true
}
```

### 4.6. Operação `rollback` (Reversão Explícita Antes do Timeout)

**Pedido:**
```json
{
  "version": 1,
  "op": "rollback",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "commit_token": "4f8e2c1a9b0d7e6f3a5c8b2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f"
}
```

**Resposta:**
```json
{
  "version": 1,
  "ok": true,
  "op": "rollback",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "state": "ROLLED_BACK",
  "service_health_ok": true,
  "ssh_access_verified": false
}
```

### 4.7. Operação `status` (Consulta de Estado)

**Pedido:**
```json
{
  "version": 1,
  "op": "status",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90"
}
```

**Resposta:**
```json
{
  "version": 1,
  "ok": true,
  "op": "status",
  "tx_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "state": "ROLLED_BACK",
  "service_health_ok": true,
  "ssh_access_verified": false
}
```

### 4.8. Operação `audit` (v0.3, Read-Only)

Devolve os últimos `limit` registos (`1..=50`, default `20`) de `/var/lib/ssh-tx/audit.jsonl` (JSONL, `0600`, rodado para `audit.jsonl.1` aos 5 MiB). Registos que não caibam em `65536` bytes de resposta são descartados (os mais antigos primeiro).

```json
{ "version": 1, "op": "audit", "limit": 20 }
```

Cada registo: `{ ts_unix_ms, event, tx_id?, resource?, paths[], dry_run, initiator?, peer?, ok, state, error_code? }`. Eventos: `apply`, `commit`, `rollback`, `watchdog_rollback`, `startup_recovery_rollback`, `boot_recovery_rollback`, `manual_recovery`, `manual_recovery_forced`.

---

## 5. Regras Estritas dos Recursos

### 5.1. Recurso `sshd`
1. **Whitelist exata de caminhos:**
   - `/etc/ssh/sshd_config`, **ou**
   - `/etc/ssh/sshd_config.d/<nome>.conf`, onde `<nome>.conf` corresponde a `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.conf$`.
2. **Proibição de escape e symlinks:**
   - Caminho deve ser absoluto, normalizado, sem `..`, sem barra final e sem NUL bytes.
   - Verificação por `lstat()` no alvo (ficheiro regular) e na cadeia de diretórios pais até `/` (nenhum symlink ou diretório *world-writable*).
3. **Modo de ativação `systemd` (`activation_mode: "service" | "socket"`):**
   - No Ubuntu 24.04 LTS (`ssh.socket`), alterações em diretivas `Port` são suportadas transacionalmente via drop-in gerido `/etc/systemd/system/ssh.socket.d/99-ssh-tx-port.conf` + `systemctl daemon-reload` + `systemctl restart ssh.socket` + polling em `/proc/net/tcp{,6}` (`1500ms`). Se voltar ao padrão `[22]`, o drop-in é removido.
   - No modo `"service"`, `reload` (`SIGHUP`) também faz polling de listener em `/proc/net/tcp{,6}` até `1500ms`.

### 5.2. Recurso `authorized_keys`
1. **Whitelist exata de caminhos:** `/root/.ssh/authorized_keys` ou `/home/<user>/.ssh/authorized_keys` para um utilizador POSIX existente no sistema (`getpwnam`).
2. **Validação sintática & política `sshtx`:** cada linha de chave tem de conter tipo OpenSSH suportado (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256/384/521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`), chave base64 válida (`>= 16` bytes descodificados) e pelo menos 1 chave ativa. Para `/home/sshtx/.ssh/authorized_keys`, **todas** as chaves têm de declarar `restrict` e `command="/usr/local/bin/ssh-tx-bridge"`.
3. **Permissões e cadeia `.ssh`:** rejeita `.ssh` com escrita de grupo/outros (`mode & 0o022 != 0`), cria `.ssh` com `0700` e escreve `authorized_keys` com `0600` e dono `<uid>:<gid>` do utilizador alvo.

### 5.3. Recurso `firewall` (v0.3)
1. **Whitelist por backend** (todas as alterações de uma transação têm de pertencer ao mesmo backend, senão `PROTOCOL_INVALID`):
   - **nftables:** `/etc/nftables.conf`, `/etc/nftables.d/<nome>.nft`.
   - **ufw:** `/etc/ufw/{user,user6,before,before6,after,after6}.rules`.
   - **firewalld:** `/etc/firewalld/firewalld.conf`, `/etc/firewalld/zones/<nome>.xml`.
2. **Conflito de backends:** nftables com ufw ou firewalld ativo, ufw com firewalld ativo, ou firewalld parado ⇒ `FIREWALL_BACKEND_CONFLICT` antes de qualquer escrita.
3. **Snapshot do estado em memória:** no nftables, `nft list ruleset` é guardado em `tx/<tx_id>/runtime.fw`; o rollback restaura os ficheiros e carrega `flush ruleset` + snapshot com `nft -f -`.
4. **Validação e aplicação:** nftables `nft -c -f` e `nft -f`; ufw `ufw reload` (só se ativo); firewalld `firewall-cmd --check-config` e `--reload`. Falha de validação ⇒ `VALIDATION_FAILED`; falha ao carregar ⇒ `HEALTHCHECK_FAILED`; ambos com rollback imediato.
5. **Inspeção:** `inspect` com `resource: "firewall"` devolve `backend` (`nftables` | `ufw` | `firewalld`) detetado no host; `target_user` é proibido.

### 5.4. SELinux (v0.4)
Em hosts com SELinux, cada ficheiro escrito ou restaurado passa por `restorecon`. Se o reload do sshd falhar com SELinux em modo *enforcing*, a mensagem de erro sugere `semanage port -a -t ssh_port_t -p tcp <porta>`.

---

## 6. Estados no Protocolo e Códigos de Erro

### 6.1. Estados Reportados pelo Protocolo

- **Estados de servidor:** `IDLE`, `PENDING_COMMIT`, `COMMITTED`, `ROLLED_BACK`, `ROLLBACK_FAILED`, `RECOVERY_REQUIRED`.
- **Estado exclusivo do cliente local:** `UNCERTAIN_PENDING_WATCHDOG` — emitido apenas pelo `ssh-tx` local se o pedido `apply` tiver sido enviado e a ligação SSH cair antes da resposta.

### 6.2. Catálogo Fechado de Códigos de Erro

| Código | Significado Normativo |
| :--- | :--- |
| `ORIGINAL_COMMAND_FORBIDDEN` | `SSH_ORIGINAL_COMMAND` não vazio recebido no `bridge`. |
| `PAYLOAD_TOO_LARGE` | Pedido ou resposta excede `65536` bytes. |
| `PROTOCOL_INVALID` | JSON malformado, `version != 1`, campo desconhecido, NUL byte ou base64 inválido. |
| `UNAUTHORIZED_PEER` | Falha em `SO_PEERCRED` (`uid`/`gid`), `/proc/<pid>/exe` ou `PPID`. |
| `PATH_FORBIDDEN` | Caminho fora da whitelist `sshd` ou tentativa de tocar em ficheiro protegido. |
| `SYMLINK_DETECTED` | Alvo ou diretório pai é symlink ou diretório pai *world-writable*. |
| `TX_LOCKED` | Já existe transação ativa com `flock` em `/var/lib/ssh-tx/lock`. |
| `PRECONDITION_FAILED` | `expected_sha256` não coincide com o estado atual em `/etc/ssh/` (drift externo). |
| `INSUFFICIENT_DISK_SPACE` | Espaço livre insuficiente em `/var/lib/ssh-tx` para persistir snapshot com segurança. |
| `SNAPSHOT_CORRUPTED` | Divergência de SHA-256 ou falta de ficheiro ao validar o snapshot em disco. |
| `VALIDATION_FAILED` | `sshd -t` falhou após escrita em `/etc/ssh/` (acionou rollback imediato). |
| `HEALTHCHECK_FAILED` | Reload/restart ou verificação de serviço ativo/listener de `sshd` falhou. |
| `CANARY_SAME_SESSION` | Tentativa de `commit` na mesma sessão `sshd-session` (`apply_session_id`). |
| `INVALID_COMMIT_TOKEN` | `commit_token` inválido ou diferente do token ativo. |
| `TX_NOT_PENDING` | `commit` ou `rollback` recebido quando a transação já não está em `PENDING_COMMIT`. |
| `RECOVERY_REQUIRED` | Sistema bloqueado após `ROLLBACK_FAILED`; exige inspeção/intervenção manual. |
| `HOST_KEY_MISMATCH` | Chave ou algoritmo do servidor SSH divergiu do `known_hosts` pinado. |
| `FIREWALL_BACKEND_CONFLICT` | *(v0.3)* Outro gestor de firewall está ativo e controla o mesmo ruleset (ver §5.3). |
| `SOCKET_ACTIVATED_PORT_UNSUPPORTED` | Código legado reservado no schema (v1); na v0.2 alterações de `Port` em `ssh.socket` usam drop-in gerido. |

---

## 7. Contrato do Adaptador MCP Local (`ssh-tx`)

O servidor MCP (`stdio`) expõe **5 ferramentas** (aceita linhas UTF-8 com ou sem BOM `\uFEFF`):

1. **`ssh_tx_inspect`** *(read-only)*
   - **Input:** `{ "host": "<alias>", "resource": "sshd" | "authorized_keys" | "firewall", "target_user": "<opcional>" }`
   - **Ação:** executa `inspect` no servidor e devolve estado atual, `effective_ports` (em `sshd`), `config_valid`, modos e SHA-256.
2. **`ssh_tx_apply_sshd`** *(transação protegida)*
   - **Input:** `{ "host": "<alias>", "changes": [...], "timeout_seconds": 45, "verify_port": <opcional 1..65535> }`
   - **Ação atómica do cliente:** gera `tx_id` (32 hex) → envia `apply` → se receber `PENDING_COMMIT`, abre ligação Canário independente (`ControlMaster=no`, com porta/`HostKeyAlias` se `verify_port` definido) e envia `commit` → devolve `{ "state", "tx_id", "service_health_ok", "ssh_access_verified", "error" }`.
3. **`ssh_tx_apply_authorized_keys`** *(transação protegida)*
   - **Input:** `{ "host": "<alias>", "changes": [{ "path": "...", "action": "write", "content_base64": "...", "expected_sha256": ... }], "timeout_seconds": 45, "verify_identity": "<opcional>" }`
   - **Ação atómica:** valida sintaxe OpenSSH (e `restrict,command=...` em `sshtx`), aplica com `0600` + `uid:gid` e valida Canário (opcionalmente com a nova identidade `verify_identity`).
4. **`ssh_tx_apply_firewall`** *(v0.3, transação protegida)*
   - **Input:** `{ "host": "<alias>", "changes": [...], "timeout_seconds": 45 }` com caminhos de §5.3.
5. **`ssh_tx_audit`** *(v0.3, read-only)*
   - **Input:** `{ "host": "<alias>", "limit": <1..50, default 20> }`.

**Comum às ferramentas `apply` (v0.3):** argumentos desconhecidos são rejeitados; `dry_run: true` devolve o relatório de §4.4 em `data` sem alterar nada; `wait_for_rollback: true`, se o Canário falhar, consulta `status` a cada 3 s até o watchdog resolver (máx. `timeout_seconds + 45` s) e devolve `data.watchdog = { final_state, waited_seconds }`. Todas enviam `initiator: "mcp"`. **`expected_sha256` é opcional em cada `change` (v0.5):** se omitido, o adaptador faz um `inspect` imediatamente antes do `apply` (um por recurso; em `authorized_keys`, um por utilizador deduzido do caminho) e usa o sha256 reportado, ou `null` se o ficheiro não aparecer. No fio, o pedido `apply` continua a levar sempre `expected_sha256`; o guardian não muda. Um valor explícito (`"<hex>"` ou `null`) é enviado tal como está. A ordem em `tools/list` é: `ssh_tx_inspect`, `ssh_tx_apply_firewall`, `ssh_tx_audit`, `ssh_tx_apply_sshd`, `ssh_tx_apply_authorized_keys`.
