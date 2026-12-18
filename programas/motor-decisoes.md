# Trilha de decisão do motor

Gerado por `ctfmotor` em 2026-07-27 14:52:36. Modo `plan`, orçamento 1h30m0s.

Cada entrada responde à pergunta que o relatório de decisões exige: **o que já se sabia** (o fato que acordou a regra), **o que foi feito** (o comando literal) e **o que se aprendeu** (fatos novos). Execução que não produziu nada continua registrada — hipótese descartada vale tanto quanto a confirmada.

## Resumo

- base final: 1 host(s), 0 porta(s), 0 web, 0 nome(s), 0 usuário(s), 0 credencial(is), 0 achado(s)
- ações registradas: 1
- duração: 0s

## Decisões

### 1. seed-portscan — planejado

- **fato que acordou a regra:** alvo 172.20.9.99 ainda sem varredura
- **o que se esperava aprender:** portas abertas e serviços do alvo
- **comando:** `portscan -p- --min-rate 600 -T3 --open -json 172.20.9.99`

## Base de fatos

### Hosts

| host | portas abertas | nomes | domínio | SO | DC |
|---|---|---|---|---|---|
| 172.20.9.99 |  |  |  |  |  |

