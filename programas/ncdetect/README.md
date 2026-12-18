# ncdetect — acha listener nc sem se conectar

**Por que existe:** num CTF, um `nc -lvnp 4444 -e /bin/sh` deixado no alvo é uma shell
de graça, mas o nc aceita **uma** conexão só. O `portscan` faz connect scan: completa o
aperto de mão, o nc recebe a conexão, vê o RST e morre. A varredura gasta a shell antes
de alguém usá-la.

**Como funciona:** só manda SYN (pacote cru, como o `nmap -sS`). SYN-ACK = a porta
escuta; o RST vai logo atrás, a entrada meio-aberta some da fila do alvo e o `accept()`
do nc nunca retorna. O listener continua esperando.

**O limite:** sem conexão não há banner. "É nc" é suspeita medida pela porta:

| achado | sev | quando |
|---|---|---|
| `nc-listener-provavel` | med | porta clássica de listener (4444, 9001, 1337, 31337, 1234, 5555…) |
| `nc-listener-possivel` | low | porta aberta sem serviço conhecido naquela porta |

Porta com serviço conhecido (22, 80, 445…) e a faixa dinâmica do RPC do Windows
aparecem só como porta aberta. Confirmar com `nc -nv alvo porta` **consome** o
listener se ele for um nc sem `-k`: rode quando for usar a shell.

Precisa de root ou `CAP_NET_RAW` (o contêiner do visual-web já roda como root). Só IPv4.

## Uso

```bash
ncdetect -h
ncdetect 172.20.2.67                          # todas as portas, 800 SYN/s
ncdetect -p 1-10000 --rate 2000 172.20.2.67
ncdetect -p 4444,9001 -json 172.20.2.67 | jq -c .
```

| opção | padrão | |
|---|---|---|
| `-p` | `-` | portas: `-` (todas), `4444,9001`, `1-10000` |
| `--rate` | 800 | SYNs por segundo |
| `-t` | 2s | espera pelas respostas depois de cada passada |
| `--retries` | 1 | passadas extras nas portas que não responderam |
| `-json` | | NDJSON em stdout (`begin`, `port`, `finding`, `end`); a tabela vai para o stderr |

## Testes

`go test ./...` dentro do contêiner do visual-web. `TestAchaListenerSemConectar`
sobe um listener de verdade, roda a ferramenta e falha se a conexão chegar ao
`accept()`. Sem `CAP_NET_RAW` ele é pulado.
