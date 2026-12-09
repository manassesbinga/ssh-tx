# STATE_MACHINE.md — Máquina de Estados, Persistência e Recuperação `ssh-tx` (v0.2)

**Stack:** Rust Minimalista (síncrono, sem `tokio`) · **Escopo v0.2:** recursos `sshd` (`/etc/ssh/sshd_config*` + drop-in `ssh.socket.d/99-ssh-tx-port.conf`) e `authorized_keys` (`/root/.ssh/authorized_keys`, `/home/<user>/.ssh/authorized_keys`)

Este documento define os estados, transições permitidas, layout em disco, invariantes de durabilidade (`fsync`), exclusão mútua terminal, watchdog (`CLOCK_MONOTONIC`), recuperação no arranque (`systemd`) e garantias de memória constante para o `ssh-tx-guardian` e o `ssh-tx-recover`.

---

## 1. Diagrama da Máquina de Estados e Transições Permitidas

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> PREPARING: "apply válido + flock adquirido"

    PREPARING --> IDLE: "Falha antes da 1a escrita em /etc/ssh"
    PREPARING --> SNAPSHOT_READY: "Backup + manifest + fsync + validação SHA-256 OK"

    SNAPSHOT_READY --> APPLYING: "Inicia escrita em /etc/ssh"
    SNAPSHOT_READY --> ROLLING_BACK: "Reboot ou falha antes de concluir escrita"

    APPLYING --> PENDING_COMMIT: "Escrita + sshd -t + reload + listener OK"
    APPLYING --> ROLLING_BACK: "Falha de escrita, sshd -t ou healthcheck"

    PENDING_COMMIT --> COMMITTED: "Canário válido (commit_token + PPID distinto)"
    PENDING_COMMIT --> ROLLING_BACK: "Timeout watchdog, rollback manual ou reboot"

    ROLLING_BACK --> ROLLED_BACK: "Restauro idempotente + sshd -t + reload OK"
    ROLLING_BACK --> ROLLBACK_FAILED: "Falha ao restaurar ou sshd inativo"
    ROLLBACK_FAILED --> RECOVERY_REQUIRED: "Preserva evidência em recovery/"

    COMMITTED --> IDLE: "Arquiva em history/ e liberta flock"
    ROLLED_BACK --> IDLE: "Arquiva em history/ e liberta flock"
```

### Tabela Normativa de Transições Permitidas

Qualquer transição não listada nesta tabela é **proibida** (*fail-closed*).

| Estado Atual | Evento / Condição | Próximo Estado |
| :--- | :--- | :--- |
| `IDLE` | Recebe `apply` válido, adquire `flock` e verifica pré-condições | `PREPARING` |
| `PREPARING` | Erro de espaço (`INSUFFICIENT_DISK_SPACE`), caminho, SHA-256 (`PRECONDITION_FAILED`) ou falha ao gravar snapshot | `IDLE` |
| `PREPARING` | Snapshot completo, validado por releitura SHA-256 e persistido via `fsync` | `SNAPSHOT_READY` |
| `SNAPSHOT_READY` | Início da mutação em `/etc/ssh/` | `APPLYING` |
| `SNAPSHOT_READY` | Boot via `ssh-tx-recover.service` após queda/reboot | `ROLLING_BACK` |
| `APPLYING` | Escritas concluídas + `sshd -t` + `systemctl reload` + listener ativo | `PENDING_COMMIT` |
| `APPLYING` | Falha de escrita, `sshd -t`, `reload` ou reboot no boot | `ROLLING_BACK` |
| `PENDING_COMMIT` | `commit` aceite (token válido + `commit_session_id != apply_session_id`) | `COMMITTED` |
| `PENDING_COMMIT` | Expiração do watchdog (`CLOCK_MONOTONIC`), `rollback` válido ou boot | `ROLLING_BACK` |
| `ROLLING_BACK` | Restauro atómico completo + `sshd -t` + serviço SSH ativo | `ROLLED_BACK` |
| `ROLLING_BACK` | Erro irrecuperável de I/O, snapshot inválido ou falha ao reerguer `sshd` | `ROLLBACK_FAILED` |
| `ROLLBACK_FAILED` | Preserva evidência da transação em `/var/lib/ssh-tx/recovery/` | `RECOVERY_REQUIRED` |
| `COMMITTED` | Registo arquivado em `history/` (máx. 20 entradas) e `flock` libertado | `IDLE` |
| `ROLLED_BACK` | Registo arquivado em `history/` (máx. 20 entradas) e `flock` libertado | `IDLE` |

Quando o estado global está em `RECOVERY_REQUIRED`, todo novo `apply` é recusado com erro `RECOVERY_REQUIRED` até intervenção do administrador.

---

## 2. Layout em Disco e Garantias de Durabilidade (`fsync`)

Diretório raiz exclusivo do `guardian`: **`/var/lib/ssh-tx/`** (`0700 root:root`). O utilizador `sshtx` não tem qualquer acesso de leitura, escrita ou travessia.

```text
/var/lib/ssh-tx/                      (0700 root:root)
├── lock                              (ficheiro de flock exclusivo não-bloqueante)
├── active.tx                         (estado JSON persistido da transação ativa)
├── tx/
│   └── <tx_id>/                      (0700 root:root)
│       ├── manifest.json             (SHA-256, modo, uid, gid, presença, created_files)
│       └── files/                    (cópia integral de sshd_config e sshd_config.d/*.conf)
├── history/                          (máx. 20 ficheiros <seq>-<tx_id>.json; rotação FIFO)
└── recovery/                         (evidência movida para cá se RECOVERY_REQUIRED)
```

### Ordem Obrigatória de Durabilidade Antes da 1.ª Mutação em `/etc/ssh/`

Durante `PREPARING`, o `guardian` tem de cumprir rigorosamente estes 5 passos antes de transitar para `SNAPSHOT_READY`:

1. **Verificação de espaço livre (T12):** calcula o tamanho total do snapshot a criar e exige `statvfs` em `/var/lib/ssh-tx` com pelo menos **`10 MiB + 3 * tamanho_snapshot`** livres. Caso contrário aborta com `INSUFFICIENT_DISK_SPACE` e volta a `IDLE`.
2. **Cópia integral do recurso alvo:** para `sshd`, copia `/etc/ssh/sshd_config`, todos os ficheiros regulares `/etc/ssh/sshd_config.d/*.conf` e (em modo `socket`) `/etc/systemd/system/ssh.socket.d/99-ssh-tx-port.conf` (quando presente); para `authorized_keys`, copia o ficheiro alvo em `changes` para `/var/lib/ssh-tx/tx/<tx_id>/files/`, preservando `uid`, `gid` e `mode`, e executa `fsync()` em cada ficheiro copiado.
3. **Gravação do manifesto:** escreve `manifest.json` contendo para cada ficheiro `{ path, present, sha256, mode, uid, gid }` além da lista `created_files` (caminhos novos que o `apply` vai criar e deverão ser removidos no rollback). Faz `fsync()` no ficheiro e `fsync()` no diretório `tx/<tx_id>/`.
4. **Validação por releitura (T07):** reabre cada ficheiro em `files/` e confirma o SHA-256 contra `manifest.json`. Se qualquer byte divergir, limpa a pasta da transação, devolve `SNAPSHOT_CORRUPTED` e regressa a `IDLE`.
5. **Persistência de `active.tx`:** escreve `active.tx` com estado `SNAPSHOT_READY`, `tx_id`, `apply_session_id`, `commit_token_hash` (ou segredo protegido `0600`) e `timeout_seconds`, via ficheiro temporário `.active.tx.tmp` → `fsync()` → `rename()` → `fsync(/var/lib/ssh-tx)`.

---

## 3. Execução dos Adaptadores `sshd` e `authorized_keys` (`APPLYING`)

1. Para cada alteração em `changes`:
   - Revalida `expected_sha256` contra o estado atual no disco (cobre T08).
   - Se `resource == "authorized_keys"`: cria `.ssh` (`0700 <uid>:<gid>`) se ausente, valida sintaxe OpenSSH (e `restrict,command="/usr/local/bin/ssh-tx-bridge"` para `sshtx`) e aplica `atomic_write_durable` com modo `0600` e dono `<uid>:<gid>`, sem necessidade de `sshd -t` ou reload de serviço.
   - Se `resource == "sshd"` e `action == "write"`: escreve via ficheiro temporário no mesmo filesystem + `fsync()` + `rename()` + `fsync(dir)`.
   - Se `resource == "sshd"` e `action == "delete"`: executa `unlink()` e `fsync(dir)`.
2. **Validação local 1 (`sshd -t`, apenas `sshd`):** executa `/usr/sbin/sshd -t` (sem shell). Se falhar, transita imediatamente para `ROLLING_BACK` com `VALIDATION_FAILED`.
3. **Drop-in `ssh.socket` e verificação local 2 (`service_health_ok`, apenas `sshd`):**
   - **Modo `"socket"` (`ssh.socket`):** calcula as portas efetivas (`sshd -T`); se diferirem de `[22]` ou se `99-ssh-tx-port.conf` divergir no disco, grava/remove `/etc/systemd/system/ssh.socket.d/99-ssh-tx-port.conf`, assinala `socket_dropin_touched = true` em `active.tx`, executa `systemctl daemon-reload` e `systemctl restart ssh.socket` e aguarda até `1500ms` pela porta em `/proc/net/tcp{,6}`.
   - **Modo `"service"` (`ssh.service` ou `sshd.service`):** executa `systemctl reload <unit>`, verifica `systemctl is-active <unit>` e faz polling até `1500ms` por socket TCP em escuta em `/proc/net/tcp{,6}`.
   - Se qualquer verificação falhar, transita imediatamente para `ROLLING_BACK` com `HEALTHCHECK_FAILED`.
4. Se tudo passar, persiste `active.tx` em `PENDING_COMMIT`, arma o watchdog e responde ao cliente com `{ state: "PENDING_COMMIT", commit_token, service_health_ok: true, ssh_access_verified: false }`.

---

## 4. Watchdog, Relógios e Exclusão Mútua Terminal (T05)

### 4.1. Relógio Monotónico

- Em execução contínua do `guardian`, o prazo do watchdog (`timeout_seconds`) é medido exclusivamente com **`CLOCK_MONOTONIC`** (imune a ajustes retroativos ou saltos de NTP no relógio de parede).

### 4.2. Exclusão Mútua Terminal (`commit` vs. Timeout)

Para garantir que nunca ocorra transição dupla (`COMMITTED` e `ROLLED_BACK` ao mesmo tempo):

1. O `guardian` mantém **1 única thread fixa de watchdog** coordenada com o thread principal por um `Mutex<TxGuard>` + `Condvar`.
2. Tanto o handler de `commit`/`rollback` quanto o disparo do timeout do watchdog têm de:
   - Adquirir o `Mutex` em memória;
   - Ler o estado atual de `active.tx` e confirmar que ainda é `PENDING_COMMIT`;
   - Apenas o **vencedor** realiza a escrita atómica (`PENDING_COMMIT -> COMMITTED` ou `PENDING_COMMIT -> ROLLING_BACK`) e notifica a `Condvar`.
3. O **perdedor** vê que o estado já saiu de `PENDING_COMMIT`:
   - Se for o pedido `commit`/`rollback` tardio, recebe `TX_NOT_PENDING`;
   - Se for o watchdog, termina silenciosamente como *no-op*.

---

## 5. Rollback Idempotente (`ROLLING_BACK` — T06)

1. Persiste `active.tx` em `ROLLING_BACK` via escrita atómica (`tmp` + `fsync` + `rename` + `fsync`).
2. Valida novamente todos os SHA-256 de `/var/lib/ssh-tx/tx/<tx_id>/files/` contra `manifest.json`.
3. Restaura todos os ficheiros listados no manifesto (`present == true`) usando ficheiro temporário no diretório de destino + `fsync()` + `chmod`/`chown` originais + `rename()` + `fsync(dir)`.
4. Remove qualquer ficheiro listado em `created_files` ou com `present == false` no manifesto (incluindo `ssh.socket.d/99-ssh-tx-port.conf` quando criado na transação) + `fsync(dir)`.
5. Quando `resource == "sshd"`, executa `/usr/sbin/sshd -t` para confirmar que a configuração restaurada é válida.
6. Em `sshd`: no modo `"service"`, executa `systemctl reload <unit>` (ou `restart` fallback) e confirma listener em até `1500ms`. No modo `"socket"`, se `socket_dropin_touched`, executa `systemctl daemon-reload && systemctl restart ssh.socket` e confirma listener em até `1500ms`.
7. **Idempotência:** nenhum passo apaga `/var/lib/ssh-tx/tx/<tx_id>/` antes de o passo 6 passar com sucesso. Se `guardian` morrer a meio (`kill -9` ou queda de energia), reexecutar o rollback sobre o mesmo `manifest.json` produz exatamente o mesmo estado final.
8. **Falha durante o rollback:** se o snapshot estiver corrompido, houver erro de I/O ou `sshd` continuar inativo após `restart`, o `guardian` persiste `ROLLBACK_FAILED`, move a pasta da transação para `/var/lib/ssh-tx/recovery/<tx_id>/`, grava `active.tx` em `RECOVERY_REQUIRED` e recusa futuras mutações.

---

## 6. Precedência de Boot (`systemd`) e Sobrevivência a Reboot / Falha de Energia (T04, T15)

### 6.1. Unit de Recuperação no Boot: `ssh-tx-recover.service`

```ini
[Unit]
Description=ssh-tx Boot Recovery
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target ssh.socket ssh.service sshd.service ssh-tx-guardian.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/ssh-tx-guardian --recover-on-boot
TimeoutStartSec=30

[Install]
WantedBy=sysinit.target
```

### 6.2. Regra de Decisão no Boot (Sem Retomar Timer)

Após um reboot ou falha de energia, `CLOCK_MONOTONIC` reinicia do zero e o relógio de parede não é fiável. Por isso, `ssh-tx-recover.service` aplica uma política **fail-safe incondicional**:

- **`active.tx` ausente:** sai imediatamente com código `0`.
- **`active.tx` em `IDLE`, `COMMITTED` ou `ROLLED_BACK`:** conclui limpeza/arquivamento pendente e sai `0`.
- **`active.tx` em `PREPARING`:** nenhuma escrita em `/etc/ssh/` começou; remove os restos de `tx/<tx_id>/` e `active.tx`, regressa a `IDLE` e sai `0`.
- **`active.tx` em `SNAPSHOT_READY`, `APPLYING`, `PENDING_COMMIT` ou `ROLLING_BACK`:** executa **rollback incondicional imediato** (passos da Secção 5), valida `sshd -t`, arquiva em `history/` como `ROLLED_BACK` e liberta `/etc/ssh/` antes de `ssh.socket`, `ssh.service` ou `sshd.service` iniciarem. Se o rollback falhar, entra em `RECOVERY_REQUIRED`.

### 6.3. Unit Principal: `ssh-tx-guardian.service`

```ini
[Unit]
Description=ssh-tx Transactional Guardian
After=local-fs.target ssh-tx-recover.service
Requires=ssh-tx-recover.service

[Service]
Type=simple
ExecStart=/usr/local/bin/ssh-tx-guardian --serve
Restart=on-failure
RestartSec=2
MemoryMax=32M
TasksMax=16
LimitNOFILE=256
RuntimeDirectory=ssh-tx
RuntimeDirectoryMode=0710
PrivateTmp=yes
ProtectHome=no
ProtectSystem=strict
ReadWritePaths=/etc/ssh /var/lib/ssh-tx /etc/systemd/system/ssh.socket.d /home /root

[Install]
WantedBy=multi-user.target
```

---

## 7. Invariantes de Memória e Descritores em Produção (Rust Minimalista)

1. **RAM $O(1)$:** apenas **1 transação** reside em memória em qualquer instante; transações concluídas são serializadas para `history/` com retenção máxima de 20 ficheiros e descartadas da RAM.
2. **Zero `tokio` no servidor:** execução síncrona com 1 thread principal de atendimento sequencial ao socket + 1 thread fixa de watchdog.
3. **RAII estrito (`Drop`):** todos os descritores de socket, ficheiros de `manifest.json`, ficheiros temporários e o `flock` são libertados deterministicamente no fim de cada scope, inclusive em caminhos de erro (`Result::Err`).
4. **Limites fixos de alocação:** buffers de entrada/saída limitados a `65536` bytes (`MAX_REQUEST_BYTES` / `MAX_RESPONSE_BYTES`) antes de desserializar JSON, e limite de `MemoryMax=32M` / `TasksMax=16` / `LimitNOFILE=256` imposto pelo `systemd`.
