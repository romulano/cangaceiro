# winrmcli — cliente WinRM interativo (vários comandos num shell só)

**Substitui:** o uso interativo do `evil-winrm`/`winrs` — abrir **um** shell remoto e rodar
vários comandos nele (REPL ou roteiro de comandos), a partir de credencial, UPN ou
**pass-the-hash**. Para rodar um único comando e sair, use o irmão
[`winrm-exec`](../winrm-exec).

**Por que existe:** `evil-winrm` arrasta Ruby + gems e o `winrs` é só Windows. O ciclo
WS-Man com um shell persistente cabe num binário estático de stdlib, compartilhando o
núcleo (HTTP cru + NTLM + envelopes) com o `winrm-exec`.

## Build

```bash
cd programas/winrmcli && go build -o winrmcli .
go test ./...   # núcleo compartilhado: cripto, parser XML, fluxo WS-Man ponta-a-ponta
```

Go puro: [httpc.go](httpc.go) (HTTP/1.1 cru + handshake NTLM na conexão persistente),
[winrm.go](winrm.go) (WS-Man), [ntlm.go](ntlm.go) (NTLMSSP/NTLMv2/PtH), [md4.go](md4.go).

## O que foi verificado

Mesma base de testes do `winrm-exec`: cripto NT/NTLMv2, `psEncode`, parser XML e envelope
conferidos por vetor, e o **fluxo inteiro exercitado ponta-a-ponta** (`TestEndToEndScripted`)
contra um servidor roteirizado — handshake NTLM na mesma conexão + ciclo
Create → Command → Receive → Delete. **Não validado contra um host Windows ao vivo neste
ambiente**: teste no alvo antes de confiar.

## Modos

- **REPL (padrão):** sem `-c`/`-x`, lê comandos do stdin (um por linha) e roda cada um no
  **mesmo** shell remoto. `exit`/`quit` encerra. O prompt sai no stderr (o stdout fica
  limpo para pipe).
- **Roteiro (`-x <arquivo>`):** roda os comandos de um arquivo, um por linha (linhas em
  branco são ignoradas). Bom para coleta scriptada.
- **Um comando (`-c <cmd>`):** roda e sai (propaga o exit code remoto de 1 a 125).

## cmd.exe (`-cmd`, estado persistente) vs PowerShell (padrão)

- **`-cmd`:** cada linha vai para o `cmd.exe` do shell (`WINRS_SKIP_CMD_SHELL=FALSE`), então
  **`cd`, `set` e o diretório atual PERSISTEM** entre comandos — a experiência de shell de
  verdade. Use este para navegar o host.
- **Padrão (PowerShell):** cada linha vira `powershell.exe -EncodedCommand` (base64 de
  UTF-16LE) — robusto para aspas/caracteres especiais, mas **sem estado entre linhas** (não
  é PSRP; cada comando é um processo novo).

## Autenticação e transporte

Idênticos ao `winrm-exec`: senha/UPN/`DOMINIO\user`/**pass-the-hash** (`-H`), NTLM (padrão)
ou `-basic`, HTTP (5985) ou HTTPS (`-ssl`, 5986). O NTLM autentica a **conexão**, reusada
para todo o ciclo.

## Escopo

| faz | não faz |
|---|---|
| **muitos** comandos num shell só (REPL/roteiro) | PSRP / estado PowerShell persistente |
| cwd/ambiente persistentes em `-cmd` | Kerberos / CredSSP |
| senha, UPN, **pass-the-hash**; HTTP/HTTPS; NTLM/Basic | upload/download de arquivo |

## Uso

```
# shell interativo (use -cmd p/ cwd persistente)
winrmcli -s 10.0.0.5 -u 'CORP\Administrador' -w 'Senha123' -cmd

# roteiro de coleta via pass-the-hash sobre HTTPS
winrmcli -s dc01 -ssl -u svc -d corp.lab -H <nthash> -x recon.txt

# um comando, NDJSON para o motor
winrmcli -s 10.0.0.5 -u user -w pass -c 'whoami /all' -json | jq -c .
```

`-json`: NDJSON em stdout (ver `../EVENTOS.md`). Emite `port` (service `wsman`), um
`finding` `winrm-exec` (`high`, o foothold, uma vez) e um `loot` `winrmcli-out` por comando
(com `cmd`, `exit` e a saída).
