# pgprobe — verifica se o PostgreSQL aceita autenticação trust: envia um StartupMessage v3 sem senha e interpreta a resposta

Ferramenta de linha de comando em Go (somente biblioteca padrao) para uso em
**pentests autorizados**. Verifica se a porta do PostgreSQL (padrao 5432)
esta aberta e, se estiver, envia um `StartupMessage` do protocolo PostgreSQL
v3 (sem senha) para descobrir se o servidor aceita autenticacao `trust`
(sem senha) ou qual metodo de autenticacao exige.

> Use apenas contra sistemas para os quais voce tem autorizacao explicita.

## Build

```sh
go build -o pgprobe .
```

Requer Go 1.23+. Nao ha dependencias externas (so stdlib: `net`,
`encoding/binary`, `encoding/json`, `bytes`, `fmt`, `os`, `flag`, `time`).

## Uso

```
pgprobe <host> [flags]
```

### Flags

| Flag        | Default    | Descricao                                             |
|-------------|------------|--------------------------------------------------------|
| `-port`     | `5432`     | Porta TCP do PostgreSQL                                |
| `-timeout`  | `3`        | Timeout em segundos para conexao e leitura             |
| `-user`     | `postgres` | Usuario enviado no StartupMessage                      |
| `-db`       | `postgres` | Banco de dados enviado no StartupMessage               |
| `-json`     | `false`    | Saida em NDJSON (um objeto JSON por linha)             |
| `-h`/`--help` | -        | Mostra a ajuda                                         |

### Exemplos

Saida legivel por humano:

```sh
./pgprobe 192.0.2.10
./pgprobe 192.0.2.10 -port 5432 -timeout 2 -user postgres -db postgres
```

Saida NDJSON (para integracao com paineis/motores):

```sh
./pgprobe 192.0.2.10 -port 5432 -timeout 2 -json
```

## Comportamento

1. Tenta `net.DialTimeout("tcp", host:porta, timeout)`.
   - Falha -> imprime `CLOSED host:port erro` e sai com codigo **1**.
   - Sucesso -> imprime `TCP-CONNECT-OK host:port`.
2. Monta e envia um `StartupMessage` do protocolo PostgreSQL v3:
   - corpo = `user\0<user>\0database\0<db>\0\0`
   - prefixo = `int32BE(len(corpo)+8)` + `int32BE(0x00030000)` (protocolo 3.0)
3. Le a resposta (ate 512 bytes) com `SetReadDeadline`.
4. Classifica o primeiro byte da resposta:
   - **`R`** (AuthenticationRequest): le o `int32BE` de tamanho e o `int32BE`
     seguinte (auth code):
     - `0` -> `OPEN-NOAUTH: autenticacao aceita sem senha`
     - `3` -> `OPEN-AUTHREQUIRED: cleartext password`
     - `5` -> `OPEN-AUTHREQUIRED: md5 password`
     - outro -> `OPEN-AUTHREQUIRED: auth code N`
   - **`E`** (ErrorResponse): `OPEN-ERROR: <bytes em hex>` (porta aberta, mas
     o servidor recusou o handshake, ex: pg_hba.conf bloqueando).
   - **sem resposta** (timeout/EOF): `OPEN-NORESPONSE: porta aceitou TCP mas
     nao respondeu ao protocolo`.
   - qualquer outro primeiro byte: `OPEN-UNKNOWN: <bytes em hex>`.

Codigos de saida:

- `0` — porta TCP aberta (`TCP-CONNECT-OK`), independente do resultado da
  autenticacao.
- `1` — porta fechada/inacessivel (`CLOSED`), ou erro de uso de flags/args.

## Formato do `-json` (NDJSON)

Cada execucao imprime 1 ou 2 linhas JSON (uma por evento), por exemplo:

Porta fechada:

```json
{"event":"closed","host":"192.0.2.10","port":5432,"status":"CLOSED","error":"dial tcp 192.0.2.10:5432: i/o timeout","line":"CLOSED 192.0.2.10:5432 dial tcp 192.0.2.10:5432: i/o timeout"}
```

Porta aberta, sem autenticacao (trust):

```json
{"event":"tcp_connect_ok","host":"192.0.2.10","port":5432,"status":"TCP-CONNECT-OK","line":"TCP-CONNECT-OK 192.0.2.10:5432"}
{"event":"auth_response","host":"192.0.2.10","port":5432,"status":"OPEN-NOAUTH","auth_code":0,"line":"OPEN-NOAUTH: autenticacao aceita sem senha"}
```

Porta aberta, exige senha md5:

```json
{"event":"tcp_connect_ok","host":"192.0.2.10","port":5432,"status":"TCP-CONNECT-OK","line":"TCP-CONNECT-OK 192.0.2.10:5432"}
{"event":"auth_response","host":"192.0.2.10","port":5432,"status":"OPEN-AUTHREQUIRED","auth_code":5,"line":"OPEN-AUTHREQUIRED: md5 password"}
```

Porta aberta, mas sem resposta ao protocolo:

```json
{"event":"tcp_connect_ok","host":"192.0.2.10","port":5432,"status":"TCP-CONNECT-OK","line":"TCP-CONNECT-OK 192.0.2.10:5432"}
{"event":"no_response","host":"192.0.2.10","port":5432,"status":"OPEN-NORESPONSE","line":"OPEN-NORESPONSE: porta aceitou TCP mas nao respondeu ao protocolo"}
```
