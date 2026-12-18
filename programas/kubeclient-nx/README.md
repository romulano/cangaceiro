# kubeclient-nx

Cliente HTTP minimo (somente biblioteca padrao do Go) para falar **direto** com o apiserver
do k3s, que normalmente usa certificado self-signed. Para uso **autorizado** em pentest /
operacao de cluster proprio.

## O que faz

- Envia uma requisicao HTTP com `Authorization: Bearer <token>` opcional.
- **TLS skip-verify**: nao valida a cadeia do certificado (aceita self-signed).
- **Proxy desabilitado**: o `http.Transport` e criado com `Proxy: nil`, portanto as variaveis
  `HTTP_PROXY`, `HTTPS_PROXY` e `NO_PROXY` do ambiente sao **ignoradas**.
- Imprime `STATUS <code>`, o `Content-Type` e o corpo (truncavel).
- Opcionalmente grava o corpo da resposta em arquivo.
- Com `-json`, emite NDJSON (um objeto JSON por linha) para consumo pelo painel/motor.

## Build

```
go build -o kubeclient-nx .
```

Sem dependencias externas, compila offline com Go 1.23.

## Flags

| Flag | Default | Descricao |
|---|---|---|
| `-url string` | (obrigatorio) | URL completa do alvo, ex.: `https://10.0.0.1:6443/version` |
| `-tokfile string` | vazio | Arquivo com o bearer token; lido e passado por `TrimSpace`. Vazio = sem header `Authorization` |
| `-method string` | `GET` | Metodo HTTP (GET, POST, PUT, PATCH, DELETE, HEAD) |
| `-body string` | vazio | Corpo da requisicao. Se comecar com `@`, o corpo e lido do arquivo indicado |
| `-timeout duration` | `20s` | Timeout total da requisicao |
| `-save string` | vazio | Grava o corpo da resposta neste arquivo (perm 0600) |
| `-max int` | `4000` | Trunca o corpo impresso em stdout, em bytes (`0` = sem limite) |
| `-json` | `false` | Saida NDJSON em vez de texto humano |
| `-h`, `--help` | | Ajuda com descricao de cada flag e exemplo |

## Exemplos

```
# versao do apiserver (sem token e sem proxy do ambiente)
kubeclient-nx -url https://10.0.0.1:6443/version

# listar nodes com service account token
kubeclient-nx -url https://10.0.0.1:6443/api/v1/nodes -tokfile token.txt

# corpo completo, sem truncar, e NDJSON
kubeclient-nx -url https://10.0.0.1:6443/api/v1/pods -tokfile token.txt -max 0 -json

# POST com corpo vindo de arquivo
kubeclient-nx -url https://10.0.0.1:6443/api/v1/namespaces/default/pods \
  -method POST -body @pod.json -tokfile token.txt -timeout 10s

# gravar resposta em disco
kubeclient-nx -url https://10.0.0.1:6443/api/v1/secrets -tokfile token.txt -save secrets.json -max 0
```

## Saida humana (sem -json)

```
STATUS 200 OK
Content-Type: application/json
Tamanho: 1284 bytes em 34 ms

{ ... corpo ... }
```

Se o corpo for maior que `-max`, aparece um aviso `... truncado: N de M bytes`.

## Saida NDJSON (-json)

Um objeto JSON por linha, sempre com o campo `event`:

```json
{"auth":true,"body_len":0,"event":"request","method":"GET","url":"https://10.0.0.1:6443/version"}
{"body":"{\"major\":\"1\"...}","content_type":"application/json","duration_ms":34,"event":"response","method":"GET","save_path":"","saved":false,"size":1284,"status":200,"status_text":"OK","truncated":false,"url":"https://10.0.0.1:6443/version"}
```

Erros:

```json
{"elapsed_ms":10,"error":"dial tcp 10.0.0.1:6443: connect: connection refused","event":"error","method":"GET","network_error":true,"stage":"do","url":"https://10.0.0.1:6443/version"}
```

Campos do evento `response`: `status`, `status_text`, `content_type`, `duration_ms`, `size`,
`saved`, `save_path`, `truncated`, `method`, `url`, `body` (preview truncado por `-max`, com
bytes invalidos de UTF-8 trocados por `?`).

## Codigos de saida

- `0` — obteve uma resposta HTTP (qualquer status, inclusive 4xx/5xx).
- `1` — erro de rede / leitura de corpo / gravacao de arquivo (mensagem impressa em stderr).
- `2` — erro de uso (URL ausente ou invalida, tokfile/corpo ilegivel).

## Aviso

Use somente contra alvos para os quais voce tem autorizacao explicita. A ferramenta apenas
faz uma requisicao HTTP; nao altera nada por conta propria alem do metodo/corpo que voce
informar.
