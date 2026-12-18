# kubeclient

Cliente HTTP genérico, mínimo e sem dependências externas (só `stdlib`), pensado para falar
com apiservers/APIs protegidas por **Bearer token** e com **certificado TLS self-signed**
(sem IP SAN), situação comum em clusters Kubernetes acessados por IP.

Faz **uma** requisição HTTP, **nunca segue redirect** e imprime `STATUS`, alguns headers
e o corpo (truncado). Também emite NDJSON com `-json` para ser consumido pelo painel/motor
do arsenal.

> Ferramenta genérica: **nenhum host/serviço está embutido**. O alvo vem sempre de `-url`.
> Use apenas em ambientes **autorizados**.

## Compilação

```sh
go build -o kubeclient .
```

(Go 1.23, sem rede, sem `go get`.)

## Flags

| Flag | Tipo | Default | Descrição |
|---|---|---|---|
| `-url` | string | *(obrigatório)* | URL completa do alvo, ex.: `https://198.51.100.10:6443/api/v1/namespaces/default/pods` |
| `-tokfile` | string | `""` | Arquivo com o bearer token. É feito `TrimSpace`; se o conteúdo ficar vazio, **nenhum** header `Authorization` é enviado. Se o arquivo não existir, sai com código 1. |
| `-method` | string | `GET` | Verbo HTTP (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`...). Convertido para maiúsculas. |
| `-body` | string | `""` | Corpo da requisição como string literal. |
| `-bodyfile` | string | `""` | Lê o corpo da requisição de um arquivo. Mutuamente exclusivo com `-body`. |
| `-insecure` | bool | `true` | Não valida o certificado TLS (cert self-signed / sem IP SAN). `-insecure=false` volta à validação normal. |
| `-timeout` | duration | `30s` | Timeout total da requisição, incluindo leitura do corpo (`0` = sem timeout). |
| `-save` | string | `""` | Grava o corpo **íntegro** da resposta neste arquivo (independente do `-max`). |
| `-max` | int | `4000` | Trunca o corpo impresso no stdout a N bytes. `0` = imprime tudo. |
| `-contenttype` | string | `application/json` | `Content-Type` enviado quando há corpo (`""` = não envia). |
| `-json` | bool | `false` | Emite **NDJSON** (um objeto JSON por linha) no stdout em vez de texto legível. |

## Exemplos

```sh
# GET simples com token de arquivo
kubeclient -url https://198.51.100.10:6443/api/v1/namespaces/default/pods -tokfile ./token

# POST JSON (ex.: SelfSubjectAccessReview), saída NDJSON
kubeclient -url https://198.51.100.10:6443/apis/authorization.k8s.io/v1/selfsubjectaccessreviews \
  -tokfile ./token -method POST \
  -body '{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{"namespace":"default","verb":"list","resource":"pods"}}}' \
  -json

# Criar um objeto a partir de um manifesto JSON
kubeclient -url https://198.51.100.10:6443/api/v1/namespaces/default/pods \
  -tokfile ./token -method POST -bodyfile ./pod.json -json

# Ler logs de um pod, salvar tudo em arquivo e mostrar tudo no stdout
kubeclient -url https://198.51.100.10:6443/api/v1/namespaces/default/pods/meu-pod/log \
  -tokfile ./token -save ./pod.log -max 0

# Sem seguir redirect e com validação de TLS ligada
kubeclient -url https://api.exemplo.internal:6443/version -insecure=false -timeout 10s

# Com proxy do ambiente (HTTP_PROXY/HTTPS_PROXY/NO_PROXY)
HTTPS_PROXY=http://127.0.0.1:8080 NO_PROXY=.interno kubeclient -url https://api.exemplo.internal:6443/version -tokfile ./token

# Ajuda
kubeclient -h
```

## Saída humana (sem `-json`)

stdout:

```
STATUS 200
Content-Type: application/json
Content-Length: 1234
Audit-Id: 6f0b1f0e-...

{"kind":"PodList", ...}
```

- `STATUS <code>` é sempre a primeira linha do stdout (o texto do status não é incluído).
- Só são impressos os headers `Content-Type`, `Content-Length` e `Audit-Id` (omitidos se ausentes).
- O corpo é truncado em `-max` bytes; quando truncado, um aviso vai para **stderr**
  (`[corpo truncado: exibindo N bytes (limite -max=M)]`).
- A linha de requisição (`REQ ...`) e os avisos de `-save` vão para **stderr**, mantendo o
  stdout limpo para parsing.

## Formato do `-json` (NDJSON)

Um objeto JSON por linha no stdout, na ordem dos eventos. Bytes inválidos em UTF-8 no corpo
são substituídos por `\ufffd`.

**Evento de requisição:**

```json
{"event":"request","method":"POST","url":"https://198.51.100.10:6443/apis/...","insecure":true,"has_token":true,"body_bytes":182,"timeout":"30s","ts":"2025-01-01T12:00:00.123456789Z"}
```

**Evento de resposta:**

```json
{"event":"response","status":201,"status_text":"Created","content_type":"application/json","content_length":"512","audit_id":"6f0b1f0e-...","bytes_shown":512,"bytes_read":512,"truncated":false,"saved_to":"out.json","saved_bytes":512,"duration_ms":42,"body":"{\"kind\":\"Pod\"}","ts":"2025-01-01T12:00:00.170000000Z"}
```

Campos de resposta:

| Campo | Descrição |
|---|---|
| `status` / `status_text` | Código HTTP e texto padrão. |
| `content_type`, `content_length`, `audit_id` | Headers homônimos (vazios/omitidos se ausentes). |
| `bytes_shown` | Quantidade de bytes do corpo incluídos em `body`. |
| `bytes_read` | Total de bytes lidos nesta execução (com `-save` é o tamanho real do corpo; sem `-save` a leitura para em `-max+1`). |
| `truncated` | `true` se o corpo excedeu `-max`. |
| `saved_to`, `saved_bytes` | Presentes apenas quando `-save` foi usado. |
| `duration_ms` | Tempo total da requisição, em milissegundos. |
| `body` | Corpo em string, limitado a `-max` bytes. |
| `ts` | Timestamp UTC (RFC3339 nano). |

**Evento de erro:**

```json
{"event":"error","stage":"request","error":"dial tcp 198.51.100.10:6443: connect: connection refused","ts":"2025-01-01T12:00:00.170000000Z"}
```

`stage` pode ser `token`, `body`, `request` ou `save`.

## Comportamento de rede

- **Redirects não são seguidos** (`http.ErrUseLastResponse`): a resposta 3xx é devolvida como está.
- **Proxy**: usa `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` do ambiente (`http.ProxyFromEnvironment`).
- **TLS**: `-insecure` (default) desliga a validação do certificado; HTTP/2 é tentado via ALPN.
- **Timeout**: `-timeout` cobre conexão, TLS, headers e leitura do corpo.
- **HEAD** e respostas sem corpo funcionam normalmente (corpo vazio).

## Códigos de saída

| Código | Significado |
|---|---|
| `0` | Houve resposta HTTP, **qualquer que seja o status** (200, 403, 404, 500, 3xx...). |
| `1` | Erro de rede/IO: DNS, connect, TLS, timeout, leitura do corpo, token/bodyfile ilegível, falha ao gravar `-save`. |
| `2` | Erro de uso: `-url` ausente/inválida, `-method` vazio, `-max` negativo, `-body` + `-bodyfile` juntos, argumentos posicionais. |

## Notas

- Nenhum arquivo temporário é criado; tudo é feito em memória (exceto `-save`).
- Sem `-save`, a leitura do corpo para em `-max+1` bytes, evitando baixar respostas gigantes.
- O token nunca é impresso; apenas o flag booleano `has_token`. Em `url` é usado `Redacted()`.
- Nada é enviado a terceiros e nenhuma ação destrutiva é realizada: é um cliente HTTP puro.
