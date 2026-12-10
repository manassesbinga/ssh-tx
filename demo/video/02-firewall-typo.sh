#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"

title "2/3  Querias bloquear o telnet. Escreveste 22 em vez de 23." \
      "2/3  You meant to block telnet. You typed 22 instead of 23."

say "A regra errada:" "The bad rule:"
run "grep -B2 -A1 'dport' nft-lockout.conf" 3

say "O ssh-tx exige o sha256 atual do ficheiro (protege contra edições concorrentes):" \
    "ssh-tx requires the file's current sha256 (guards against concurrent edits):"
run 'SHA=$(sha256sum /etc/nftables.conf | cut -d" " -f1)' 1

say "O dry-run avisa antes de tocar em nada:" \
    "The dry run warns before touching anything:"
run 'ssh-tx apply lab --resource firewall --file /etc/nftables.conf --content-file nft-lockout.conf --expected-sha256 $SHA --dry-run' 7

say "Aplicando mesmo assim, com um prazo de 15 segundos:" \
    "Applying it anyway, with a 15 second deadline:"
run 'ssh-tx apply lab --resource firewall --file /etc/nftables.conf --content-file nft-lockout.conf --expected-sha256 $SHA --timeout 15 --wait' 4

say "Ficheiro e regras em memória foram restaurados. O SSH continua aberto." \
    "File and live ruleset restored. SSH is still open."
run "ssh-tx inspect lab --resource firewall" 3

say "Uma mudança correta é confirmada normalmente:" \
    "A correct change commits as usual:"
run 'ssh-tx apply lab --resource firewall --file /etc/nftables.conf --content-file nft-block-scanners.conf --expected-sha256 $SHA' 4

say "E fica tudo registado:" "And everything is on record:"
run "ssh-tx audit lab --limit 6" 6
