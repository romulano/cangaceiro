# smbinfo — fingerprint SMB e checagem de credencial/hash

**Substitui:** a parte mais usada do `nxc`/`netexec smb` (ctf-07, ctf-08, 19 usos):
`nxc smb <ip>` (nome/domínio/OS/signing/Null-Auth) e `nxc smb -u -p` / `-H` (validar
credencial ou NT hash — o `(Pwn3d!)`).

**Por que existe:** o netexec depende de impacket + Python, ausentes em host mínimo. O
fingerprint e a checagem de credencial cabem num binário estático que fala SMB2 + NTLM.

## Build

```bash
cd programas/smbinfo && go build -o smbinfo .
```

Go puro: [smb2.go](smb2.go) (NEGOTIATE + SESSION_SETUP), [ntlm.go](ntlm.go) (NTLMSSP,
parse do Type2 com AV pairs e Version), [md4.go](md4.go) (NT hash).

## O que foi verificado

Testado **de ponta a ponta contra um servidor SMB real** (Samba em contêiner):
- fingerprint: dialeto negociado, nome NetBIOS (dos AV pairs do Type2), flag de signing;
- **Null Auth** detectado corretamente;
- credencial válida → `(Pwn3d!)`; credencial inválida → `logon falhou`.

A versão do SO sai do campo *Version* do NTLM Type2 (contra um DC Windows real aparece
"Server 2019 (17763)" etc.; um Samba reporta uma versão fake, e é isso que o programa mostra
— fielmente).

## Escopo

| faz | não faz |
|---|---|
| fingerprint (nome/domínio/OS/signing) | `--shares` (precisa de DCE/RPC srvsvc) |
| Null Auth | `--rid-brute` / `--users` (DCE/RPC lsat/samr) |
| validar credencial (senha) | dump de segredos |
| validar/usar **NT hash** (pass-the-hash) | |
| spray de senha em vários usuários/hosts | |

As flags `--shares`, `--rid-brute`, `--users` são reconhecidas e recusadas com uma
mensagem apontando o nxc/impacket — elas exigem a pilha DCE/RPC sobre named pipes, fora
do escopo deste utilitário.

## Uso

```bash
smbinfo -h

# fingerprint + null auth (nxc smb 172.20.15.122)
smbinfo 172.20.15.122

# faixa inteira
smbinfo 172.20.2.0/24 -t 40

# validar credencial (o "(Pwn3d!)")
smbinfo 172.20.15.122 -u svc_mgmt -p 'St1ngOps_Svc24' -d alvo-d.lab

# pass-the-hash
smbinfo 172.20.2.67 -u administrator -H <nthash> -d corp-a.lab

# spray de uma senha em vários usuários
smbinfo 172.20.2.67 -U users.txt -p 'Summer2026!' -d corp-a.lab
```

## `-json` (NDJSON para o motor)

`-json` (ou `--json`) **acrescenta** um modo: sem a flag a saída de texto é exatamente a de
sempre. Com ela o stdout vira NDJSON — uma linha por evento, com flush a cada linha —
conforme [EVENTOS.md](../EVENTOS.md); erro e aviso continuam no **stderr**.

```bash
# fingerprint + null auth de um alvo, um evento JSON por linha
smbinfo 172.20.15.122 -json | jq -c .

# faixa inteira, alimentando o motor enquanto varre
smbinfo 172.20.2.0/24 -t 40 -json | jq -c .

# validar credencial e capturar o (Pwn3d!) como evento cred
smbinfo 172.20.15.122 -u svc_mgmt -p 'St1ngOps_Svc24' -d alvo-d.lab -json | jq -c .
```

```
{"argv":["127.0.0.1:14450","-json"],"kind":"begin","start":"2026-07-26T21:57:58Z","tool":"smbinfo","v":1}
{"domain":"test.local","ip":"127.0.0.1","kind":"host","name":"DC01","netbios":"DC01","os":"Windows Server 2019 (17763) [10.0 build 17763]","signing":true,"source":"smbinfo","tool":"smbinfo"}
{"detail":"sessão SMB anônima (usuário e senha vazios) aceita pelo alvo","ftype":"smb-null","host":"127.0.0.1","kind":"finding","port":14450,"sev":"med","title":"Null Auth permitido","tool":"smbinfo"}
{"count":2,"dur_ms":1,"kind":"end","ok":true,"tool":"smbinfo"}
```

Eventos emitidos:

| kind | quando |
|---|---|
| `begin` / `end` | sempre a primeira e a última linha, inclusive em erro (`ok:false` + `err`) e em Ctrl+C |
| `host` | um por alvo que completou o handshake: `ip`, `name`/`netbios`, `domain`, `os`, `signing` |
| `finding` | `ftype:"smb-null"`, `sev:"med"` — só quando **Null Auth: True** |
| `cred` | credencial que o alvo **aceitou**: `type:"password"` ou `"nthash"`, `valid:true`, `admin:true` no `(Pwn3d!)` |
| `log` | primeiro erro de rede de cada etapa (`lvl:"warn"`); o total vai em `net_err` no `end` |

Tentativa de logon que falhou **não** vira evento. Campo desconhecido é **omitido**, nunca
zerado: sem o campo *Version* no Type2 não sai `os` (o texto mostra "Windows (versão n/d)",
que é placeholder, não fato), e sem AV pairs não saem `name`/`netbios`/`domain`. `-h` e erro
de uso continuam em texto puro no stderr, sem NDJSON.

Combine com o [`hashcrack`](../hashcrack) (quebrar o NT hash) e o [`kerbrute`](../kerbrute)
(quando o SMB está bloqueado e sobra só o Kerberos, como na ctf-08).
