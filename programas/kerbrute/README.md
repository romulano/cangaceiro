# kerbrute — userenum e password spray via Kerberos (AS-REQ)

**Substitui:** `ctf-08/exploits/kerbenum.py` (userenum) e `kerbspray.py` (passwordspray),
além do `kerbrute`/impacket quando não estão instalados.

**Por que um binário só com subcomandos:** os dois scripts são as duas faces do mesmo
tool (o kerbrute real também é um binário com subcomandos) e compartilham todo o núcleo
Kerberos. Separá-los duplicaria o código de cripto sem ganho — é o caso oposto do
`dirfuzz`/`vhostfuzz`, onde o oráculo é que difere.

**Por que Kerberos e não SMB:** na ctf-08 a null session SMB/LDAP/SAMR do DC estava
totalmente bloqueada. A porta 88 (KDC) é a única superfície **pré-auth** que revela
existência de conta, e o spray por AS-REQ não dispara o lockout como o SMB.

## Build

```bash
cd programas/kerbrute && go build -o kerbrute .
go test ./...   # verifica a cripto (RC4-HMAC, NTLM, AS-REQ)
```

Go puro, sem dependência: [main.go](main.go) (CLI/pool), [krb5.go](krb5.go) (AS-REQ,
envio UDP/TCP, RC4-HMAC), [der.go](der.go) (DER na mão — a stdlib não emite GeneralString
nem os tags Kerberos), [md4.go](md4.go) (NT hash).

## Correção verificada

`go test` confirma, contra referência independente:
- **RC4-HMAC** (arcfour-hmac, etype 23) bit-a-bit igual ao impacket — o pré-auth do spray;
- **NTLM** contra os vetores canônicos;
- o **AS-REQ** emitido é DER válido (conferido também com `openssl asn1parse`): realm em
  maiúsculas como GeneralString, `krbtgt/REALM`, PA-ENC-TIMESTAMP com EncryptedData etype 23.

## Subcomandos

### `userenum` — AS-REQ **sem** pré-auth
Classifica cada usuário pela resposta do KDC:

| resposta | significado |
|---|---|
| `KDC_ERR_PREAUTH_REQUIRED` | conta **existe** (`VALID`) |
| AS-REP (sem erro) | existe e **não exige pré-auth** → `ASREP_ROASTABLE` |
| `KDC_ERR_CLIENT_REVOKED` | existe mas **desabilitada** (`VALID_DISABLED`) |
| `KDC_ERR_C_PRINCIPAL_UNKNOWN` | não existe |

### `passwordspray` / `bruteuser` — AS-REQ **com** PA-ENC-TIMESTAMP
Cifra o timestamp com o NT hash da senha candidata. AS-REP = credencial válida;
`PREAUTH_FAILED` = senha errada; `KEY_EXPIRED` = senha correta porém expirada. O spray
percorre **uma senha em todos os usuários** antes da próxima (anti-lockout).

## Uso

```bash
kerbrute -h

# enumerar usuários (ctf-08)
kerbrute userenum -d corp-a.lab --dc 172.20.2.67 users.txt -t 20 -o loot/valid-users.txt

# spray de uma senha
kerbrute passwordspray -d corp-a.lab --dc 172.20.2.67 valid-users.txt -p 'Summer2026!'

# spray de uma wordlist de senhas
kerbrute passwordspray -d corp-a.lab --dc 172.20.2.67 users.txt -P senhas.txt -t 16

# brute de um único usuário (para no primeiro acerto)
kerbrute bruteuser -d corp-a.lab --dc 172.20.2.67 -u m.stroud -P rockyou.txt
```

Achados vão para stdout (`[+] user : senha`); progresso, para stderr. Combine com o
[`hashcrack`](../hashcrack) para o AS-REP roast e com o [`dnsenum -srv`](../dnsenum) para
achar o DC.

## `-json` — saída NDJSON para o motor

`-json` (ou `--json`) **acrescenta** um modo: sem a flag a saída de texto é exatamente a de
sempre. Com a flag, o stdout vira um evento JSON por linha, escrito à medida que o resultado
aparece; o progresso e os erros continuam no stderr e o `-o` não é afetado. Contrato completo
em [`../EVENTOS.md`](../EVENTOS.md).

```bash
kerbrute userenum -d corp-a.lab --dc 172.20.2.67 users.txt -json | jq -c .
kerbrute passwordspray -d corp-a.lab --dc 172.20.2.67 valid-users.txt -p 'Summer2026!' -json | jq -c .
```

```
{"kind":"begin","tool":"kerbrute","v":1,"argv":["userenum","-d","corp-a.lab",...],"start":"..."}
{"kind":"user","tool":"kerbrute","user":"alice","domain":"corp-a.lab","source":"kerbrute","valid":true,"state":"enabled"}
{"kind":"user","tool":"kerbrute","user":"carol","domain":"corp-a.lab","source":"kerbrute","valid":true,"state":"asrep"}
{"kind":"finding","tool":"kerbrute","ftype":"asrep-roastable","sev":"high","title":"...","host":"172.20.2.67","port":88}
{"kind":"end","tool":"kerbrute","ok":true,"count":3,"dur_ms":812}
```

| situação | evento |
|---|---|
| `VALID` | `user` com `state:"enabled"` |
| `VALID_DISABLED` | `user` com `state:"disabled"` |
| `ASREP_ROASTABLE` | `user` com `state:"asrep"` **+** `finding` `asrep-roastable` (`sev:high`) |
| senha aceita (spray/bruteuser) | `cred` `type:"password"`, `valid:true`, `target:<dc>` |
| senha correta porém expirada | o mesmo `cred` com `expired:true` |

Erro de rede não aparece na saída de texto (DC inacessível dá 0 linhas e exit 0). Com `-json`,
o primeiro erro vira um `log` `lvl:"warn"` e o `end` carrega `net_err` com o total — é assim
que o motor distingue *"nenhuma conta válida"* de *"não falei com o DC"*. `-h` e erro de uso
continuam em texto puro no stderr, sem NDJSON.
