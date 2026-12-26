# adwsprobe

Testador de transporte para o serviço **ADWS** (Active Directory Web Services),
normalmente em `9389/tcp` nos Domain Controllers. Útil quando o LDAP (389/636)
está bloqueado e você quer verificar se o canal ADWS está aberto e se o servidor
responde ao handshake do **.NET Message Framing Protocol (MC-NMF)**.

> Uso estritamente **AUTORIZADO**. O alvo e qualquer credencial vêm sempre por
> flag/argumento — nada é embutido no binário.

## O que faz

1. **TCP connect** em `host:port` com timeout (padrão 5s). Falhou? imprime
   `TCP_CONNECT_FAILED` e sai com código !=0.
2. Lê por 500ms um eventual **banner não solicitado** (`UNSOLICITED_BANNER`).
3. Monta e envia um **preamble MC-NMF mínimo**:
   - `VERSION_RECORD` (`0x00 0x01 0x00`)
   - `MODE_RECORD` duplex (`0x01 0x02`)
   - `VIA_RECORD` (`0x02` + string com tamanho em *7-bit encoded int* .NET)
     apontando para
     `net.tcp://<host>:<port>/ActiveDirectoryWebServices/Windows/Enumeration`
   - `KNOWN_ENCODING_RECORD` (`0x03 0x06`)
   - `PREAMBLE_END_RECORD` (`0x0C`)
4. Lê até 64 bytes da resposta e emite um **veredito**:
   - `GOT_BYTES` — recebeu dados (mostra hex; tenta interpretar o record:
     `0x0B` PREAMBLE_ACK, `0x07` FAULT, etc.).
   - `NO_RESPONSE` — nenhum byte (timeout/silêncio, como LDAP bloqueado).
   - `TCP_RESET` — conexão resetada pelo servidor.

Não implementa SOAP completo nem Kerberos. Com `-k`, imprime
`KERBEROS_NOT_IMPLEMENTED` e segue testando apenas o canal de transporte.

## Flags

| Flag        | Default | Descrição |
|-------------|---------|-----------|
| `-host`     | (obrig.)| host/IP do DC alvo |
| `-port`     | `9389`  | porta TCP do ADWS |
| `-k`        | `false` | usar Kerberos (não implementado) |
| `-ccache`   | `""`    | caminho do credential cache (usado só com `-k`) |
| `-timeout`  | `5s`    | timeout de conexão/leitura |
| `-json`     | `false` | saída NDJSON |

`adwsprobe -h` mostra a ajuda completa.

## Exemplos

```sh
# Saída humana
adwsprobe -host dc01.corp.exemplo -port 9389

# NDJSON (consumível pelo painel/motor)
adwsprobe -host 10.0.0.10 -json

# Simula tentativa Kerberos (apenas testa canal)
adwsprobe -host dc01.corp.exemplo -k -ccache /tmp/krb5cc_1000 -json
```

## Formato `-json`

Um objeto JSON por linha (NDJSON). Campos:

- `time`    — timestamp RFC3339
- `event`   — `TCP_CONNECTED`, `PREAMBLE_SENT`, `RESPONSE`, etc.
- `host`, `port`
- `verdict` — `GOT_BYTES` | `NO_RESPONSE` | `TCP_RESET`
- `hex`     — bytes em hexadecimal
- `bytes`   — quantidade de bytes
- `detail`  — texto auxiliar

Exemplo:

```json
{"time":"2026-12-25T12:00:00Z","event":"TCP_CONNECTED","host":"dc01","port":9389}
{"time":"2026-12-25T12:00:00Z","event":"PREAMBLE_SENT","hex":"00010001...","bytes":80}
{"time":"2026-12-25T12:00:00Z","event":"RESPONSE","verdict":"GOT_BYTES","bytes":2,"hex":"0b00","detail":"PREAMBLE_ACK (servidor fala MC-NMF)"}
```

## Códigos de saída

- `0`  sucesso (inclui `GOT_BYTES` e `NO_RESPONSE`).
- `1`  falha de conexão/escrita ou `TCP_RESET`.
- `2`  erro de uso (ex.: faltou `-host`).

## Build

```sh
go build -o adwsprobe .
```

Somente biblioteca padrão. Go 1.23.
