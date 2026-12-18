# pspy — monitor de processos sem privilégios por varredura rápida de /proc: mostra crons e comandos de outros usuários sem precisar de root

Igual ao pspy clássico: mostra comandos executados por outros usuários (crons,
jobs de sync, timers) sem precisar de root. Lê /proc/<pid>/cmdline direto (sem
spawnar subprocessos — ao contrário de um laço em bash com `tr`/`cat`, que gera
ruído próprio e perde processos curtos). Varre em altíssima frequência para
capturar processos de vida curta.
