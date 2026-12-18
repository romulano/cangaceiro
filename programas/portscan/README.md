# portscan — scanner TCP connect paralelo

**Substitui:** `nmap -Pn -sT -p- --min-rate N -T4 -oN arquivo <ip>`

**Por que existe:** o `nmap` é o primeiro comando de toda máquina (usado nas 5 CTFs),
mas some assim que você cai dentro de um container/jump box. Sem root não dá para fazer
`-sS` mesmo onde ele existe, então o que realmente se usa é o connect scan — que em Go
fica trivialmente paralelo e vira um binário estático de ~2 MB para jogar no alvo.

## Build

```bash
cd programas/portscan && go build -o portscan .
# binário estático para levar ao alvo:
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags='-s -w' -o portscan .
```

## Compatibilidade com o nmap

As linhas de comando registradas nos relatórios rodam sem alteração — basta trocar o
nome do binário:

| nmap | portscan |
|---|---|
| `-Pn -sT` | aceito (é o comportamento padrão) |
| `-p-`, `-p 1-1000`, `-p 80,443`, `-p T:80,U:53` | idêntico (`U:` é descartado) |
| `--top-ports N` | idêntico |
| `-T0..-T5` | idêntico (afeta timeout e paralelismo) |
| `--min-rate N` | pacer real: limita o disparo e dimensiona o pool (Lei de Little) |
| `--max-retries N` | idêntico (padrão 2) |
| `-sV` | versão leve: lê banner ou faz `GET /` e extrai `Server:` |
| `-oN` / `-oG` / `-oJ` | saída normal / grepável / JSON |
| `-iL`, `--open`, `-v` | idênticos |
| `-json` | não existe no nmap: NDJSON em stdout para o motor (ver abaixo) |
| `-sS`, `-sC`, `-A`, `-O`, `-sU`, `--script` | aceitos, avisados e ignorados |

Diferenças conscientes:

- **Só TCP connect.** Sem raw socket não existe SYN scan nem UDP; o aviso é impresso.
- **Sem host discovery** (equivale a `-Pn` sempre). Ping ICMP exige root.
- `--verify` não existe no nmap: re-testa em ritmo baixo tudo que ficou sem resposta.
  É a heurística "a varredura rápida mente" (`ctf.md` §6) automatizada — foi ela que
  escondeu portas decisivas nas máquinas 328 e 331.
- Ao terminar imprime `# open: 22,80,445`, pronto para colar no `-p` do próximo comando.

## Uso

```bash
portscan -h                       # ajuda completa com exemplos

# varredura completa como no playbook
portscan -Pn -sT -p- --min-rate 3000 -T4 -oN logs/01-nmap-fullports.txt 172.20.2.67

# portas de AD, com banner, só as abertas
portscan -p 53,88,135,139,389,445,464,593,636,3268,3269,3389,5985,9389 -sV --open 172.20.2.67

# re-scan lento das que não responderam
portscan -p- --min-rate 400 -T3 --max-retries 4 --verify -oN logs/51-slow-full.txt 172.20.11.5

# sweep de /24 nas portas web
portscan -p 80,443,8000,8080,8443 --open 172.20.2.0/24

# alimentando o motor: NDJSON em stdout
portscan -p 80,443,8080 -sV -json 172.20.2.67 | jq -c .
```

## Saída NDJSON (`-json`)

`-json` **acrescenta** um modo; sem a flag nada muda (a saída de texto é byte-a-byte a
de sempre). Com a flag o stdout vira NDJSON — um evento JSON por linha, escrito **na hora
em que o fato aparece**, não no fim — conforme `programas/EVENTOS.md`. O progresso e os
avisos continuam em stderr e `-oN`/`-oG`/`-oJ` continuam gravando o mesmo conteúdo.

```console
$ portscan -p 3000,8123,8124-8130 --min-rate 1 -sV -json 127.0.0.1 | jq -c .
{"argv":["-p","3000,8123,8124-8130","--min-rate","1","-json","127.0.0.1"],"kind":"begin","start":"2026-07-26T21:50:00Z","tool":"portscan","v":1}
{"host":"127.0.0.1","kind":"port","port":3000,"proto":"tcp","service":"http-alt","state":"open","tool":"portscan"}
{"host":"127.0.0.1","kind":"port","port":8123,"proto":"tcp","state":"open","tool":"portscan"}
{"ip":"127.0.0.1","kind":"host","source":"portscan","tool":"portscan"}
{"count":3,"dur_ms":9001,"kind":"end","ok":true,"tool":"portscan"}
```

Eventos emitidos:

| kind | quando | campos |
|---|---|---|
| `begin` | primeira linha, sempre | `v`, `argv`, `start` |
| `port` | assim que a porta aberta sai do canal de resultados (streaming) | `host`, `port`, `proto`, `state`, `service`?, `banner`? |
| `host` | ao fechar o relatório do alvo, se houve prova de que está vivo | `ip`, `name`?, `source` |
| `log` | alvo por nome que não resolveu para IP | `lvl`, `msg` |
| `end` | última linha, inclusive em erro e em Ctrl+C | `ok`, `count`, `dur_ms`, `err`? |

Detalhes que importam para quem consome:

- `service` sai só quando a porta está na tabela; porta sem nome conhecido **omite** o
  campo em vez de mandar `"unknown"`. `banner` só existe com `-sV`.
- `host` sai mesmo com `--open` filtrando o alvo do texto: porta `closed` já prova host
  vivo, e isso é fato útil. Alvo 100% sem resposta não vira evento.
- `-h` e erro de uso continuam em texto puro no stderr, sem NDJSON. Erro fatal depois do
  `begin` (CIDR inválido, por exemplo) fecha o stream com `end`/`ok:false` e sai com 2.
- Ctrl+C encerra a varredura, imprime `end` com `ok:false` e mantém tudo que já foi
  emitido: o motor aproveita o parcial.

## Performance

Pool de goroutines com dimensionamento automático (`--min-rate` × timeout), teto de 4096
conexões simultâneas (acima disso o gargalo é fd/conntrack, não CPU), `context` cancelável
por Ctrl+C e retry só em timeout — porta que devolve RST é decidida na primeira tentativa.
65535 portas em LAN saem em poucos segundos com `-T4`.

## Estados reportados

| estado | como é detectado | significado |
|---|---|---|
| `open` | handshake completou | serviço escutando |
| `closed` | `ECONNREFUSED`/`ECONNRESET` | host vivo, porta sem serviço |
| `filtered` | timeout após todos os retries | firewall dropando |
