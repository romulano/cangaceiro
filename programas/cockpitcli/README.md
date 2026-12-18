# cockpitcli — executa comandos num host pelo Cockpit (painel na porta 9090) usando só a credencial de login, que é um usuário do sistema

Executa comandos num host via **Cockpit** (painel de administração, tipicamente
na porta 9090), usando só a credencial de login. Cockpit autentica pelo **PAM**:
uma credencial que loga no painel é um **usuário do sistema**, e o painel dá
**terminal** como esse usuário.

Nasceu em um desafio de CTF: `admin:admin` logava no Cockpit, não
havia SSH em escopo, e o único jeito de rodar comando era o WebSocket interno do
Cockpit — protocolo próprio, sem cliente de linha de comando. A flag estava em
`/flag.txt`, legível pelo usuário `admin` (uid 1000).

Implementa o mínimo do **RFC 6455** (handshake, frames de texto mascarados pelo
cliente) e o **protocolo de canais do Cockpit** (init → open payload=stream/spawn
→ data → close), tudo sobre a biblioteca padrão, zero dependência externa.

## Uso

```bash
cockpitcli -u <url> -user <usuário> -pw <senha> [-c <comando>]
```

| flag | descrição |
|---|---|
| `-u` | URL base do Cockpit, ex `http://172.20.14.1:9090` (obrigatório) |
| `-user` / `-pw` | credencial (obrigatórios) |
| `-c` | comando a executar (`sh -c`); vazio = só valida a credencial |
| `-login` | apenas valida a credencial e sai |
| `-host` | host alvo dentro do Cockpit (padrão `localhost`) |
| `-k` | ignora TLS inválido · `-json` NDJSON · `-timeout` |

## Exemplos

```bash
# valida a credencial (login PAM = usuário do sistema)
cockpitcli -u http://172.20.14.1:9090 -user admin -pw admin -login

# roda um comando e imprime a saída
cockpitcli -u http://172.20.14.1:9090 -user admin -pw admin \
  -c 'id; sudo -l; cat /flag* /root/flag* 2>/dev/null'
```

## NDJSON

Com `-json` emite `cred` (`service:"cockpit"`, `valid:true`), o `finding`
`cockpit-login` (`high`) e um `loot` com a saída do comando. A senha **nunca** vai
no `argv` do evento `begin` (é trocada por `***`).

## Relação com o motor

O `ctfmotor` tem a regra `cockpit-detect`: reconhece o Cockpit pelo fingerprint
(`/ping` → `{"service":"cockpit"}` + `/cockpit/login` 401) e, sob `-brute`, valida
a credencial default. O motor para no fato "esta credencial de sistema é válida";
quem pega o terminal e roda comando é o `cockpitcli`.
