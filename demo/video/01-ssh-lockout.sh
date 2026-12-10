#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
DROPIN=/etc/ssh/sshd_config.d/90-demo.conf

title "1/3  Uma linha errada no sshd... e ninguém mais entra" \
      "1/3  One wrong sshd line... and nobody can log in"

say "Este 'hardening' passa no sshd -t, mas desliga o login por chave:" \
    "This 'hardening' passes sshd -t, but turns off key login:"
run "cat sshd-lockout.conf" 3

say "Primeiro um ensaio (dry-run): nada é alterado no servidor." \
    "First a dry run: nothing changes on the server."
run "ssh-tx apply lab --file $DROPIN --content-file sshd-lockout.conf --expected-sha256 null --dry-run" 6

say "E se alguém ignorar o aviso e aplicar na mesma?" \
    "And if someone ignores the warning and applies it anyway?"
run "ssh-tx apply lab --file $DROPIN --content-file sshd-lockout.conf --expected-sha256 null --timeout 15 --wait" 4

say "O login de teste falhou, por isso o próprio servidor desfez a mudança." \
    "The test login failed, so the server itself undid the change."
run "ssh-tx inspect lab" 3
say "Continuamos com acesso. Sem consola de emergência, sem chamado." \
    "Still have access. No rescue console, no support ticket."
sleep 3
