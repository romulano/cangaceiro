# ldapenum — cliente LDAP para Active Directory

**Substitui:** `ldapsearch` (ctf-07/ctf-08: rootDSE anônimo, enum de usuários) e
`ctf-08/exploits/ldapq.py` (consulta com **pass-the-hash** — o `ldapsearch` não faz PtH,
que era exatamente o motivo do script existir).

## Build

```bash
cd programas/ldapenum && go build -o ldapenum .
go test ./...   # verifica a cripto NTLMv2 e o NT hash
```

Go puro (sem OpenLDAP nem go-ldap): [ber.go](ber.go) (codec BER),
[filter.go](filter.go) (parser RFC 4515), [ldap.go](ldap.go) (cliente + paged results),
[ntlm.go](ntlm.go) (NTLMSSP/PtH), [md4.go](md4.go) (NT hash).

## O que foi verificado

- **Bind simples, bind anônimo, busca e filtros** foram testados contra um servidor LDAP
  real: rootDSE anônimo, `(uid=x)`, `(&(objectClass=person)(uid=eins*))`, presença
  `(uid=*)` e **paginação** (paged results 1.2.840.113556.1.4.319) — todos corretos.
- **NTLMv2 (pass-the-hash)** tem a cripto conferida bit-a-bit contra referência em
  `go test`. A troca SASL `GSS-SPNEGO`/NTLMSSP segue o MS-NLMP, mas **não foi validada
  contra um DC ao vivo neste ambiente** — teste no alvo antes de confiar no resultado
  do bind NTLM. Bind simples é a via testada de ponta a ponta.

## Autenticação

| forma | flags |
|---|---|
| anônimo | (nenhuma) |
| bind simples por DN | `-D 'CN=svc,...' -w senha` |
| bind simples por UPN | `-u user -d dominio -w senha` |
| NTLM | `-u user -d dominio -w senha` |
| **pass-the-hash** | `-u user -d dominio -H <nthash>` |

## Presets (`-preset`)

`rootdse` (naming contexts — ótimo anônimo), `users`, `computers`, `spns`
(Kerberoastáveis), `asrep` (pré-auth desabilitada), `admins` (adminCount=1). Cada um já
traz filtro e atributos úteis; a baseDN é auto-detectada pelo rootDSE quando omitida.

## Uso

```bash
ldapenum -h

# rootDSE anônimo (ctf-07/339)
ldapenum -s 172.20.2.67 -preset rootdse

# usuários com bind simples
ldapenum -s 172.20.2.67 -D 'CN=svc,CN=Users,DC=corp-a,DC=lab' -w 'Senha123' -preset users

# PASS-THE-HASH: ler a Configuration NC (o caso do ldapq.py)
ldapenum -s 172.20.2.67 -u svc_scada -d corp-a.lab -H <nthash> \
         -b 'CN=Configuration,DC=corp-a,DC=lab' -f '(objectClass=pKICertificateTemplate)'

# Kerberoastáveis via Global Catalog
ldapenum -s 172.20.2.67 -gc -u svc_scada -d corp-a.lab -H <nthash> -preset spns
```

Saída em formato LDIF-like (`dn:` + `attr: valor`); valores binários (objectSid, GUID)
saem em `0x...` para não sujar o terminal. Paginação de 1000 por padrão fura o limite do AD.

## `-json` (NDJSON para o motor)

`-json` **acrescenta** um modo: sem a flag a saída de texto é exatamente a de sempre. Com
ela, o stdout vira NDJSON (uma linha por evento, com flush a cada linha) conforme
[EVENTOS.md](../EVENTOS.md); o progresso continua no **stderr** e o arquivo de `-o` não é
afetado.

```bash
# enumerar computadores e mandar cada evento para o jq
ldapenum -s 172.20.2.67 -b 'DC=corp-a,DC=lab' -preset computers -json | jq -c .
```

```
{"argv":["-s","127.0.0.1","-p","13890","-b","DC=test,DC=local","-json"],"kind":"begin","start":"2026-07-26T21:50:29Z","tool":"ldapenum","v":1}
{"attrs":{"objectClass":["top","person","user"],"sAMAccountName":["alice"]},"dn":"CN=alice,CN=Users,DC=test,DC=local","kind":"entry","tool":"ldapenum"}
{"domain":"test.local","kind":"user","source":"ldapenum","tool":"ldapenum","user":"alice"}
{"attrs":{"dNSHostName":["ws01.test.local"],"objectClass":["top","computer"],"operatingSystem":["Windows Server 2019 Standard"],"sAMAccountName":["WS01$"]},"dn":"CN=WS01,CN=Computers,DC=test,DC=local","kind":"entry","tool":"ldapenum"}
{"kind":"host","name":"ws01.test.local","os":"Windows Server 2019 Standard","source":"ldapenum","tool":"ldapenum"}
{"count":4,"dur_ms":1,"kind":"end","ok":true,"tool":"ldapenum"}
```

Eventos emitidos:

| kind | quando |
|---|---|
| `begin` / `end` | sempre a primeira e a última linha, inclusive em erro (`ok:false` + `err`) e em Ctrl+C |
| `entry` | uma por entrada LDAP, com `dn` e `attrs` (valores binários em `0x...`, como no texto) |
| `user` | derivado de `sAMAccountName`; `domain` vem dos componentes `DC=` do DN (ou do `-d`) |
| `host` | derivado de objeto de computador: `name` (`dNSHostName`) e `os` (`operatingSystem`) |

O `entry` sai **assim que a entrada chega do servidor**, sem esperar o fim da paginação —
uma varredura morta no meio (timeout, Ctrl+C) ainda deixa aproveitável tudo que já saiu. A
saída de texto continua sendo impressa no fim, como sempre foi.

Campo desconhecido é **omitido**, nunca zerado: `host` sai sem `ip` porque o LDAP não
devolve endereço, e conta de máquina (`sAMAccountName` terminado em `$`) vira `host`, não
`user`. `-h` e erro de uso continuam em texto puro no stderr, sem NDJSON.
