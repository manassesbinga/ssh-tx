# Roteiro narrado: ssh-tx (PT)

Três vídeos curtos (35–60 s), todos gravados num servidor Linux real. Os ficheiros
`*-pt.mp4` / `*-pt.gif` desta pasta já têm legendas no ecrã; este roteiro é para quem quiser
gravar uma narração por cima (YouTube, LinkedIn, X) ou apresentar ao vivo.

Regenerar: `sudo ./demo/video/record.sh <utilizador> pt` num laboratório criado com
`demo/lab/setup-lab.sh` (use uma VM descartável: as cenas cortam o SSH por alguns segundos).

---

## Abertura (antes do vídeo 1, 10 s, câmara ou slide)

> "Quem administra servidores já passou por isto: mudas uma linha no SSH ou no firewall,
> carregas em Enter... e a sessão congela. Agora é abrir chamado, consola de emergência ou
> ir ao datacenter. O ssh-tx faz com que isso nunca mais aconteça."

## Vídeo 1: uma linha errada no sshd (38 s)

| Tempo | Ecrã | Narração |
|---|---|---|
| 0:00 | Título | "Primeiro, o clássico: um 'hardening' do sshd." |
| 0:04 | `cat sshd-lockout.conf` | "Esta configuração passa no `sshd -t`. A sintaxe está certa. Mas desliga o login por chave para toda a gente." |
| 0:10 | `--dry-run` | "Antes de mudar, faço um ensaio. O ssh-tx valida a sintaxe numa cópia, mostra o diff e avisa: isto vai recusar logins por chave." |
| 0:20 | apply `--wait` | "Imagina que alguém ignora o aviso e aplica. O servidor aplica, e depois tenta um login SSH novo e independente, o Canário." |
| 0:27 | `ROLLED BACK` | "O Canário falhou. Por isso o próprio servidor, sem depender do cliente, repôs a configuração anterior." |
| 0:32 | `inspect` | "Continuamos com acesso. Sem consola, sem chamado." |

## Vídeo 2: firewall, 22 em vez de 23 (60 s)

| Tempo | Ecrã | Narração |
|---|---|---|
| 0:00 | Título | "Agora o firewall. Querias bloquear o telnet, a porta 23. Escreveste 22." |
| 0:06 | `grep dport` | "Uma tecla de diferença, e a regra bloqueia o próprio SSH." |
| 0:10 | `SHA=$(sha256sum ...)` | "O ssh-tx exige o hash atual do ficheiro, para nunca sobrescrever uma mudança de outra pessoa." |
| 0:14 | `--dry-run` | "O ensaio corre `nft -c` numa cópia e avisa: esta regra bloqueia a porta do SSH." |
| 0:24 | apply `--wait` | "Aplicando mesmo assim. As regras entram em vigor, e o Canário bate na porta 22... que está fechada." |
| 0:33 | `ROLLED BACK` | "Quinze segundos depois, o servidor repõe o ficheiro **e** as regras que estavam carregadas em memória." |
| 0:38 | `inspect firewall` | "O SSH está aberto outra vez." |
| 0:42 | regra correta | "Uma mudança correta, bloquear uma rede de scanners, é confirmada normalmente." |
| 0:50 | `audit` | "E tudo fica no registo de auditoria: ensaios, aplicações, confirmações e reversões." |

## Vídeo 3: um agente de IA a mexer no firewall (35 s)

Dizer logo no início: **é um guião reproduzido, não um modelo ao vivo. O servidor e as
respostas são reais.**

| Tempo | Ecrã | Narração |
|---|---|---|
| 0:00 | Título | "Cada vez mais, quem mexe nos servidores é um agente de IA. Os agentes erram, e não ficam com medo de carregar em Enter." |
| 0:05 | `user > Bloqueia o telnet` | "Pedido simples. O agente usa o ssh-tx como ferramenta MCP." |
| 0:09 | `ssh_tx_inspect` | "Primeiro lê o estado atual e o hash." |
| 0:13 | dry-run com avisos | "Faz um ensaio, e o ssh-tx avisa: esta regra bloqueia o SSH." |
| 0:18 | `ROLLED_BACK` | "O agente ignora o aviso e aplica. O servidor reverte sozinho." |
| 0:26 | `COMMITTED` | "O agente percebe o erro, corrige e aplica. Desta vez é confirmado." |
| 0:31 | fim | "O erro do agente nunca te deixou sem acesso." |

## Fecho (10 s)

> "O ssh-tx é open source, um binário estático, sem dependências no servidor. Funciona com
> sshd, nftables, ufw e firewalld, em Debian e Ubuntu, com suporte a RHEL e Fedora em fase de
> testes. Link na descrição."

## Texto curto para publicação

> Mudaste uma regra de firewall e perdeste o SSH? O ssh-tx aplica a mudança e só a mantém se
> um novo login SSH funcionar. Se falhar, o próprio servidor desfaz tudo. sshd + nftables/ufw/firewalld,
> com dry-run, auditoria e servidor MCP para agentes de IA. Open source (MIT).
> https://github.com/manassesbinga/ssh-tx
