# ntpprobe — sonda NTP sem credencial: hora/stratum/refid (mode 3), readvar (mode 6) e monlist (mode 7), só leitura

Sonda NTP (UDP) sem credencial: hora/stratum/refid (mode 3), consulta de controle readvar (mode 6) e monlist (mode 7). Só leitura; não escreve no alvo; no máximo 3 pedidos pequenos.

Uso: `ntpprobe [flags] host[:porta]` (as flags vêm antes do alvo).
