# winrm-exec — execução remota num host Windows via WinRM (WS-Management)

**Substitui:** o uso one-shot do `evil-winrm`/`nxc winrm`/`pywinrm` para rodar **um**
comando num host Windows com WinRM (5985/5986) — `whoami`, `hostname`, um comando de
coleta — a partir de credencial, UPN ou **pass-the-hash**. Para sessão interativa
(shell que mantém estado entre comandos) use o irmão [`winrmcli`](../winrmcli).

**Por que existe:** `evil-winrm` e `pywinrm` arrastam Ruby/Python + gems/impacket, ausentes
em host mínimo. O ciclo WS-Man (Shell→Command→Receive→Delete) com NTLM cabe num binário
estático de stdlib.

## Build

```bash
cd programas/winrm-exec && go build -o winrm-exec .
go test ./...   # cripto NT/NTLMv2, psEncode, parser XML e envelope
```

Go puro (sem pywinrm): [httpc.go](httpc.go) (HTTP/1.1 cru sobre uma conexão persistente
+ handshake NTLM), [winrm.go](winrm.go) (envelopes WS-Man e parser XML), [ntlm.go](ntlm.go)
(NTLMSSP/NTLMv2/PtH), [md4.go](md4.go) (NT hash).

## O que foi verificado

- **Cripto NT/NTLMv2, `psEncode` (base64 de UTF-16LE), o parser XML e o envelope SOAP**
  têm os vetores conferidos em `go test` (NT hash de `password`, parsing de respostas
  Create/Receive de exemplo, boa-formação do envelope).
- **O fluxo inteiro é exercitado ponta-a-ponta** (`TestEndToEndScripted`) contra um
  servidor TCP roteirizado que encena o WS-Man: o handshake NTLM (Type1 → **401**+Type2 →
  Type3 **na mesma conexão**), a reutilização keep-alive do socket e o ciclo
  Create → Command → Receive(Done) → Delete, conferindo o `ShellId`, o `CommandId`, o
  stdout decodificado e o exit code.
- **Ainda não foi validado contra um host Windows ao vivo neste ambiente.** O fluxo segue
  MS-WSMV/MS-NLMP e passa contra o servidor roteirizado, mas um WinRM real pode exigir
  `AllowUnencrypted` (HTTP) ou `-ssl`, e detalhes do alvo variam — **teste no alvo antes
  de confiar** no resultado do bind NTLM.

## Autenticação

| forma | flags |
|---|---|
| senha (NTLM) | `-u user -d dominio -w senha` |
| UPN / `DOMINIO\user` | `-u 'DOMINIO\user' -w senha` (ou `-u user@dominio`) |
| **pass-the-hash** | `-u user -d dominio -H <nthash>` |
| HTTP Basic | `-basic -u user -w senha` (precisa de AllowUnencrypted, ou `-ssl`) |

O NTLM **autentica a conexão**: o programa abre um socket e reusa ele para todo o ciclo
(Type1 → 401+Type2 → Type3 + corpo → requisições seguintes). Por isso não usa `net/http`.

## Transporte

- **HTTP (5985), padrão.** Sem message-encryption, o WinRM só aceita se
  `AllowUnencrypted=true`. Se o host recusar, use `-ssl`.
- **HTTPS (5986), `-ssl`.** O TLS encripta o WS-Man; certificado auto-assinado é aceito
  por padrão (use `-verify` para exigir validação).

## PowerShell (padrão) vs `cmd.exe` (`-cmd`)

- **Padrão:** manda `powershell.exe -EncodedCommand <base64(UTF-16LE)>` — imune a
  problemas de aspas/escape, bom para comandos com caracteres especiais.
- **`-cmd`:** manda a linha crua para o `cmd.exe` (`WINRS_SKIP_CMD_SHELL=FALSE`).

## Escopo

| faz | não faz |
|---|---|
| executar **um** comando e devolver stdout/stderr/exit | sessão interativa com estado (→ `winrmcli`) |
| senha, UPN, `DOMINIO\user`, **pass-the-hash** | Kerberos / CredSSP |
| HTTP e HTTPS; NTLM e Basic | PSRP / upload-download de arquivo |
| propagar o exit code remoto (quando cabe em 1–125) | message-encryption NTLM (use `-ssl`) |

## Uso

```
winrm-exec -s 10.0.0.5 -u 'CORP\Administrador' -w 'Senha123' -c 'whoami /all'
winrm-exec -s dc01.corp.lab -ssl -u svc -d corp.lab -H <nthash> -c 'hostname'
winrm-exec -s 10.0.0.5 -u user -w pass -cmd -c 'ipconfig /all' -json | jq -c .
```

Saída (texto): stdout/stderr do comando no stdout, progresso no stderr, exit code remoto
no `[*]`. O processo propaga o exit code remoto quando está entre 1 e 125.

`-json`: NDJSON em stdout (ver `../EVENTOS.md`). Emite `port` (service `wsman`), `finding`
`winrm-exec` (`high` — execução remota autenticada confirma foothold) e `loot`
(`winrm-stdout`, a saída do comando).
