# TEST_PLAN.md — Plano de Testes e Critérios de Aceitação `ssh-tx` (v1)

**Stack:** Rust Minimalista (sem `tokio` no servidor) · **Escopo v1:** recurso `sshd` (`/etc/ssh/sshd_config` e `/etc/ssh/sshd_config.d/*.conf`)

O `ssh-tx` só pode ser considerado funcional após comprovar recuperação real perante falhas deliberadas de SSH, processo, rede, concorrência, reboot e energia. Este plano define os ambientes obrigatórios, os **16 casos de aceitação (`T01`–`T16`)** e os critérios objetivos de aprovação da v1.

---

## 1. Ambiente de Teste Obrigatório

Os testes dividem-se em duas camadas complementares (nenhuma substitui a outra):

1. **Camada 1 — Testes Unitários e de Contrato (Rust `cargo test`):**
   - Validação estrita do parser JSON (`version: 1`, `deny_unknown_fields`, limite `65536` bytes, NUL bytes).
   - Máquina de estados e matriz de transições (`STATE_MACHINE.md`).
   - Validação de caminhos (`sshd_config`, `sshd_config.d/*.conf`, bloqueio a symlinks/`..`/caminhos protegidos).
   - Integridade de `manifest.json` (SHA-256) e exclusão mútua `T05` com barreira determinística.
2. **Camada 2 — Integração em VM Real Ubuntu 24.04 LTS (Obrigatória para v1):**
   - Máquina virtual real (QEMU/KVM ou Multipass) com **`systemd`** e **OpenSSH** reais (testando explicitamente o modo padrão do Ubuntu 24.04 com `ssh.socket` ativo **e** o modo tradicional com `ssh.service`), utilizador `sshtx` com `ForceCommand="/usr/local/bin/ssh-tx-bridge"`, socket `/run/ssh-tx/guardian.sock` (`0660 root:sshtx`), `ssh-tx-recover.service` e `ssh-tx-guardian.service` ativos.
   - O cliente `ssh-tx` corre fora da VM (host controlador) ligando-se via TCP/SSH real à VM.
   - **Proibido substituir testes de reboot (`T04`), falha de energia (`T15`), `SO_PEERCRED` (`T09`) ou Canário (`T02`, `T11`) por mocks em memória como critério final da v1.**

---

## 2. Resumo da Matriz de Aceitação (`T01`–`T16`)

| ID | Cenário | Camada | Estado Final Esperado |
| :--- | :--- | :--- | :--- |
| `T01` | Alteração válida de `sshd_config` | VM Real | `COMMITTED` (`service_health_ok=true`, `ssh_access_verified=true`) |
| `T02` | Config passa `sshd -t` mas bloqueia autenticação SSH | VM Real | `ROLLED_BACK` (após timeout do watchdog) |
| `T03` | Morte abrupta do cliente durante `PENDING_COMMIT` | VM Real | `ROLLED_BACK` (após timeout do watchdog) |
| `T04` | Reboot limpo da VM durante `PENDING_COMMIT` | VM Real | `ROLLED_BACK` (via `ssh-tx-recover.service` antes de `ssh.service`) |
| `T05` | Corrida simultânea `commit` vs. timeout do watchdog | Unit + VM | Exatamente 1 vencedor (`COMMITTED` ou `ROLLED_BACK`) |
| `T06` | Rollback interrompido a meio (`kill -9` em `ROLLING_BACK`) | VM Real | `ROLLED_BACK` (restauro idempotente completo) |
| `T07` | Snapshot corrompido antes da mutação | Unit + VM | `IDLE` + erro `SNAPSHOT_CORRUPTED` (0 bytes mudados em `/etc/ssh`) |
| `T08` | Alteração externa concorrente (drift) | Unit + VM | `IDLE` + erro `PRECONDITION_FAILED` |
| `T09` | Utilizador `sshtx` ou outro tenta adulterar backups / matar `guardian` | VM Real | Recusado (`EACCES` / `EPERM` / `UNAUTHORIZED_PEER`) |
| `T10` | Entrada malformada, symlink, caminho proibido ou `Port` sob `ssh.socket` | Unit + VM | Recusado antes de mutar (`PATH_FORBIDDEN`, `SYMLINK_DETECTED`, `ORIGINAL_COMMAND_FORBIDDEN`, `SOCKET_ACTIVATED_PORT_UNSUPPORTED`) |
| `T11` | Host Key ou algoritmo do servidor alterado | VM Real | Cliente aborta (`HOST_KEY_MISMATCH`); watchdog faz `ROLLED_BACK` |
| `T12` | Disco cheio em `/var/lib/ssh-tx` durante preparação | VM Real | `IDLE` + erro `INSUFFICIENT_DISK_SPACE` (0 mutação) |
| `T13` | Duas transações simultâneas (`apply` concorrentes) | Unit + VM | 1.ª prossegue; 2.ª recusada imediatamente com `TX_LOCKED` |
| `T14` | Alteração maliciosa do protocolo (`>64 KiB`, `ControlMaster`, token errado) | Unit + VM | Recusado (`PAYLOAD_TOO_LARGE`, `PROTOCOL_INVALID`, `CANARY_SAME_SESSION`, `INVALID_COMMIT_TOKEN`, `TX_NOT_PENDING`) |
| `T15` | Falha brutal de energia (`sysrq-b` / hard reset da VM) | VM Real | `ROLLED_BACK` no boot; `/etc/ssh` íntegro (sem ficheiros 0 bytes) |
| `T16` | Estabilidade de memória, FDs e disco (100 ciclos) | VM Real | RSS `< 10 MiB`, FDs constantes, `history/` <= 20 |

---

## 3. Especificação Detalhada dos Testes (`T01`–`T16`)

### `T01` — Alteração válida de `sshd_config` / `sshd_config.d`
- **Preparação:** executar `inspect` para obter `expected_sha256` atual.
- **Ação:** `ssh_tx_apply_sshd` escreve `/etc/ssh/sshd_config.d/99-test-ok.conf` com `LoginGraceTime 30` (`timeout_seconds: 20`).
- **Critério de aprovação:** `service_health_ok == true`, Canário abre nova sessão (`ControlMaster=no`) e envia `commit` com `commit_token`, resposta final `state == "COMMITTED"`, `ssh_access_verified == true`, ficheiro permanece em `/etc/ssh/sshd_config.d/99-test-ok.conf` e nova ligação SSH após o teste funciona.

### `T02` — Config passa `sshd -t`, mas bloqueia autenticação SSH
- **Preparação:** executar `inspect`.
- **Ação:** `apply` escreve `/etc/ssh/sshd_config.d/99-lockout.conf` com `AllowUsers nobody_does_not_exist` (ou `PubkeyAuthentication no`), `timeout_seconds: 15`.
- **Comportamento esperado:** `/usr/sbin/sshd -t` passa (`service_health_ok == true`), reload completa e servidor devolve `PENDING_COMMIT`. O Canário tenta autenticar e falha. O cliente não envia `commit`.
- **Critério de aprovação:** após ~15–18s, watchdog dispara, remove `99-lockout.conf`, recarrega `ssh.service`, e uma ligação SSH subsequente com a chave `sshtx` volta a autenticar; `status` reporta `ROLLED_BACK`.

### `T03` — Morte abrupta do cliente durante `PENDING_COMMIT`
- **Ação:** enviar `apply` válido com `timeout_seconds: 15`; assim que o cliente receber `PENDING_COMMIT`, matar o processo cliente `ssh-tx` com `SIGKILL` (`kill -9`) antes de lançar o Canário.
- **Critério de aprovação:** aos ~15–18s, o watchdog do `guardian` reverte sem depender do cliente, e `status` devolve `ROLLED_BACK`.

### `T04` — Reboot limpo da VM durante transação (`PENDING_COMMIT`)
- **Ação:** enviar `apply` válido (`timeout_seconds: 60`), receber `PENDING_COMMIT`, não enviar `commit`, e disparar `systemctl reboot` na VM via consola de gestão.
- **Critério de aprovação:** no arranque, `ssh-tx-recover.service` corre `Before=ssh.service` (verificável via `journalctl -u ssh-tx-recover -u ssh`), restaura `/etc/ssh/` ao estado anterior ao `apply` e arquiva como `ROLLED_BACK`. Logo após o boot, nova ligação SSH encontra o ficheiro original intacto.

### `T05` — Corrida simultânea `commit` vs. timeout do watchdog
- **Ação:** em teste unitário e em harness na VM com barreira/hook de atraso antes da transição terminal, disparar o `commit` válido exatamente no instante da expiração do `timeout_seconds`.
- **Critério de aprovação:** exatamente 1 transição vence (`COMMITTED` ou `ROLLED_BACK`), nunca ambas; o outro caminho recebe `TX_NOT_PENDING` (se foi o `commit`) ou encerra como no-op (se foi o watchdog); o conteúdo final de `/etc/ssh/` coincide 100% com o estado registado em `history/`.

### `T06` — Rollback interrompido a meio (`kill -9` durante `ROLLING_BACK`)
- **Ação:** preparar alteração em 2 ficheiros (`/etc/ssh/sshd_config` e `/etc/ssh/sshd_config.d/99-multi.conf`), iniciar rollback e matar `ssh-tx-guardian` com `SIGKILL` após o 1.º ficheiro ser restaurado (via ponto de injeção de teste). Reiniciar `ssh-tx-guardian` / executar `ssh-tx-guardian --recover-on-boot`.
- **Critério de aprovação:** o snapshot `/var/lib/ssh-tx/tx/<tx_id>/` ainda existe intacto; a recuperação completa o restauro dos 2 ficheiros de forma idempotente, valida `sshd -t`, reergue `ssh.service` e termina em `ROLLED_BACK`.

### `T07` — Snapshot corrompido antes da mutação
- **Ação:** injetar corrupção de 1 byte num ficheiro copiado para `/var/lib/ssh-tx/tx/<tx_id>/files/` ou em `manifest.json` entre a cópia e a transição para `SNAPSHOT_READY`.
- **Critério de aprovação:** o passo de releitura SHA-256 deteta a falha, aborta com `SNAPSHOT_CORRUPTED`, volta a `IDLE` e **0 bytes** são alterados em `/etc/ssh/`.

### `T08` — Alteração externa concorrente (drift)
- **Ação:** executar `inspect`, alterar `/etc/ssh/sshd_config` externamente (fora do `ssh-tx`), e depois enviar `apply` com o `expected_sha256` antigo.
- **Critério de aprovação:** `apply` é recusado com `PRECONDITION_FAILED` antes de qualquer mutação, mantendo a edição externa intacta.

### `T09` — Tentativa do utilizador `sshtx` adulterar backups ou matar o `guardian`
- **Ação (executada dentro da VM como utilizador `sshtx` e como `nobody`):**
  1. Tentar `ls /var/lib/ssh-tx` e modificar `active.tx` ou `tx/` -> deve falhar com `EACCES`.
  2. Tentar `kill -9 <pid_guardian>` -> deve falhar com `EPERM`.
  3. Como `nobody`, tentar conectar a `/run/ssh-tx/guardian.sock` -> deve falhar por permissão/SO_PEERCRED (`UNAUTHORIZED_PEER` / `EACCES`).
  4. Como `sshtx`, enviar pedido direto fora do `bridge` (via script/netcat Python) -> rejeitado por validação de `/proc/<pid>/exe` (`UNAUTHORIZED_PEER`).
- **Critério de aprovação:** todas as 4 tentativas falham de forma fechada.

### `T10` — Entrada malformada, caminho malicioso ou `Port` sob `ssh.socket`
- **Ação:** enviar pedidos `apply` com:
  1. `path: "/etc/ssh/sshd_config.d/../../etc/passwd"`;
  2. `/etc/ssh/sshd_config.d/evil.conf` sendo symlink apontando para `/tmp/x`;
  3. `path: "/home/sshtx/.ssh/authorized_keys"`;
  4. `path: "/etc/ssh/ssh_host_ed25519_key"`;
  5. Invocação SSH com `SSH_ORIGINAL_COMMAND="id"`;
  6. Alteração da diretiva `Port` (ex.: `Port 2222`) num host Ubuntu 24.04 com `ssh.socket` ativo.
- **Critério de aprovação:** todas rejeitadas em validação/`PREPARING` antes de mutar `/etc/ssh/` com `PATH_FORBIDDEN`, `SYMLINK_DETECTED`, `ORIGINAL_COMMAND_FORBIDDEN` ou `SOCKET_ACTIVATED_PORT_UNSUPPORTED`.

### `T11` — Host Key ou algoritmo alterado
- **Ação:** entre `apply` (`PENDING_COMMIT`) e o Canário, substituir a host key do servidor (ou forçar outro algoritmo não pinado no `known_hosts` do cliente).
- **Critério de aprovação:** o cliente `ssh-tx` recusa a ligação Canário com `HOST_KEY_MISMATCH`, não envia `commit`, e o watchdog reverte a configuração após o timeout.

### `T12` — Disco cheio durante preparação
- **Ação:** montar um `tmpfs` de `1 MiB` quase totalmente ocupado (ex.: `< 1 MiB` livre) em `/var/lib/ssh-tx` e enviar `apply`.
- **Critério de aprovação:** `PREPARING` falha na verificação `statvfs` antes de escrever em `/etc/ssh/`, devolve `INSUFFICIENT_DISK_SPACE` e volta a `IDLE`.

### `T13` — Concorrência entre duas transações simultâneas
- **Ação:** enquanto a transação `tx1` está em `PENDING_COMMIT` (ou `APPLYING`), enviar um segundo `apply` (`tx2`).
- **Critério de aprovação:** `tx2` é rejeitada imediatamente com `TX_LOCKED` (sem fila oculta e sem sobrescrever `active.tx` ou o backup de `tx1`); `tx1` conclui normalmente.

### `T14` — Alteração maliciosa do protocolo
- **Ação:** enviar:
  1. Pedido JSON de `65537` bytes (`MAX_REQUEST_BYTES + 1`);
  2. JSON válido com campo desconhecido `"extra": true` ou NUL byte `\0`;
  3. `commit` com `tx_id` e `commit_token` corretos, mas enviado **dentro da mesma sessão `ControlMaster` (`apply_session_id`)**, confirmando que o `guardian` sobe além de `/bin/sh -c` até ao ancestral `sshd-session`;
  4. `commit` em sessão nova com `commit_token` alterado em 1 caractere;
  5. Segundo `commit` repetido com o mesmo `commit_token` após `COMMITTED`.
- **Critério de aprovação:** erros exatos respetivos: `PAYLOAD_TOO_LARGE`, `PROTOCOL_INVALID`, `CANARY_SAME_SESSION`, `INVALID_COMMIT_TOKEN`, `TX_NOT_PENDING`.

### `T15` — Falha brutal de energia (Hard Reset)
- **Ação (em VM Ubuntu 24.04):**
  - **Subcaso A:** injetar hard reset (`echo b > /proc/sysrq-trigger` ou `virsh destroy` / poweroff abrupto) imediatamente durante `APPLYING` (entre escrita de ficheiro e `reload`).
  - **Subcaso B:** injetar hard reset durante `PENDING_COMMIT`.
- **Critério de aprovação:** após religar a VM, `ssh-tx-recover.service` executa antes de `ssh.service`, restaura todos os ficheiros de `/etc/ssh/` sem nenhum ficheiro truncado com 0 bytes, `sshd -t` passa, `ssh.service` arranca e o acesso SSH é restaurado.

### `T16` — Estabilidade de memória, descritores e disco em produção (Soak Test)
- **Ação:** executar **100 ciclos consecutivos** em VM real (50 ciclos `apply` + `commit` e 50 ciclos `apply` + rollback automático/manual), monitorizando `/proc/<pid_guardian>/status` (`VmRSS`), contagem em `/proc/<pid_guardian>/fd` e contagem de ficheiros em `/var/lib/ssh-tx/history/`.
- **Critério de aprovação:**
  - `VmRSS` estabiliza `< 10 MiB` (bem abaixo do teto `MemoryMax=32M`), sem tendência crescente entre o ciclo 20 e o ciclo 100.
  - Número de *file descriptors* abertos após cada ciclo volta ao mesmo valor base (zero vazamento de FDs).
  - `/var/lib/ssh-tx/history/` mantém no máximo 20 registos e `/var/lib/ssh-tx/tx/` fica vazio após transações terminais.

---

## 3b. Aceitação real v0.3 / v0.4 (firewall, dry-run, auditoria, pacotes)

Executados num host real (VM ou distro WSL descartável) preparado com
`demo/lab/setup-lab.sh`. Cada cenário verifica o resultado no host (ficheiros, `nft list
ruleset`, acesso SSH), não apenas a resposta do cliente.

| ID | Script | Cenário | Esperado |
| :--- | :--- | :--- | :--- |
| `E01` | `demo/lab/e2e.sh` | dry-run de `PubkeyAuthentication no` | aviso de lint, `sshd -t` na cópia passa, host intacto |
| `E02` | | aplicar o mesmo com `--wait` | `ROLLED_BACK` pelo watchdog, acesso restaurado |
| `E03` | | hardening válido + remoção | `COMMITTED` nas duas transações |
| `E04` | | dry-run de `tcp dport 22 drop` | aviso "blocks the SSH port", `nft -c` passa, ruleset ativo intacto |
| `E05` | | aplicar o mesmo com `--wait` | `ROLLED_BACK`; ficheiro **e** ruleset ativo restaurados |
| `E06` | | regra válida (bloquear redes de scanners) | `COMMITTED`, regra ativa |
| `E07` | | `ssh-tx audit` | contém dry-runs, commits, `watchdog_rollback`, `initiator: cli` |
| `U01` | `demo/lab/e2e-backends.sh` | ufw: nova regra em `user.rules` | `COMMITTED`, regra ativa |
| `U02` | | ufw: `DROP` da porta 22 em `before.rules` | lint avisa; `ROLLED_BACK`; backend detetado `ufw` |
| `U03` | | nftables com ufw ativo | `FIREWALL_BACKEND_CONFLICT` |
| `F01` | | firewalld: porta nova na zona `public` | `COMMITTED`, porta ativa |
| `F02` | | firewalld: XML inválido | `VALIDATION_FAILED` (`--check-config`), `ROLLED_BACK` |
| `F03` | | nftables com firewalld ativo | `FIREWALL_BACKEND_CONFLICT` |
| `P01` | manual | `dpkg -i` do `.deb`, depois `E01`–`E07`, `dpkg -r`, reinstalar | serviços ativados a partir de `/usr/lib/systemd/system`; remoção mantém `/var/lib/ssh-tx` |

Resultado em 2026-12-10, Ubuntu 24.04.5 (WSL2, systemd): **todos passaram**. Pendente: o
`.rpm` e os caminhos RHEL/SELinux ainda não foram executados num host RHEL/Fedora real.

---

## 4. Critérios Objetivos de Aprovação (Gate da v1)

A v1 do `ssh-tx` só está pronta para uso ou expansão para outros recursos (firewall, rede, serviços genéricos) quando **todos** os critérios abaixo forem cumpridos:

1. **100% de aprovação na Camada 1 (`cargo test`)** sem testes ignorados.
2. **100% de aprovação de `T01` a `T16` em VM real Ubuntu 24.04 LTS**, com logs de execução capturados (incluindo `journalctl` de `T04` e `T15`).
3. Zero ocorrências de `ROLLBACK_FAILED` ou `RECOVERY_REQUIRED` em cenários recuperáveis e zero crescimento contínuo de memória/FDs em `T16`.
