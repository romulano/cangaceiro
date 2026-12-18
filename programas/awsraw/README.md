# awsraw

Transportador HTTP **raw** para requisicoes **ja assinadas** (tipicamente AWS SigV4):
le uma especificacao JSON (`-spec`), envia a requisicao **exatamente como esta** por HTTPS
via proxy (`HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY`) com verificacao de certificado desligada
e imprime status / request-id / corpo em uma linha JSON.

Use somente em testes de seguranca **autorizados** (ex.: saida por proxy de interceptacao
MITM proprio, ou verificacao de bloqueio de egress). Nada e re-assinado e nada e enviado
a alvos fixos: o alvo vem da spec.

## Build

```bash
go build            # Go 1.23, somente biblioteca padrao, sem rede
go build -o awsraw .
```

## Spec (`-spec`, default `/tmp/awsraw.json`)

```json
{
  "method": "POST",
  "url": "https://servico.us-east-1.amazonaws.com/",
  "headers": {
    "Authorization": "AWS4-HMAC-SHA256 Credential=.../20240101/us-east-1/servico/aws4_request, SignedHeaders=...",
    "X-Amz-Date": "20240101T000000Z",
    "Content-Type": "application/x-amz-json-1.1"
  },
  "body": "{}"
}
```

* `method` — `GET` ou `POST` (case-insensitive). Obrigatorio.
* `url` — obrigatoria, **precisa ser `https://`**.
* `headers` — mapa `string -> string`, enviado como esta (um valor por header).
* `body` — string opcional. `Content-Length` e derivado do tamanho do corpo (caso a spec
tambem traga o header, o valor enviado e o do corpo).

O caminho da spec tambem pode ser passado como argumento posicional.

## Garantias de "exatamente como esta"

* O unico header derivado da URL e o **Host** (header `Host` presente na spec e ignorado).
* `Accept-Encoding` automatico e desativado (`DisableCompression: true`).
* `User-Agent: Go-http-client/1.1` e suprimido quando a spec nao traz `User-Agent`.
* Redirects **nao** sao seguidos (`3xx` e devolvido como resposta). HTTP/2 desativado (HTTP/1.1).
* `http.Transport` com `Proxy: http.ProxyFromEnvironment` e
  `TLSClientConfig.InsecureSkipVerify = true`.

## Flags

| Flag | Default | Descricao |
|---|---|---|
| `-spec` | `/tmp/awsraw.json` | caminho do JSON de especificacao |
| `-dump` | `false` | imprime tambem os headers enviados (evento NDJSON `request`) |
| `-timeout` | `30s` | timeout total da requisicao (conexao + envio + leitura) |
| `-json` | `false` | modo NDJSON: emite um evento `start` antes do resultado (a saida ja e sempre JSON por linha) |
| `-h`, `--help` | — | ajuda com exemplos |

## Saida

A saida e **sempre NDJSON em stdout** — um objeto JSON por linha.

Sucesso (codigo de saida `0` para **qualquer** status HTTP recebido):

```json
{"tool":"awsraw","status":200,"request_id":"0a1b2c3d-...","body":"{\"ok\":true}","body_len":12,"elapsed_ms":45}
```

* `status` — status HTTP da resposta (`200`, `403`, `400`, ...).
* `request_id` — valor de `x-amzn-requestid` ou `x-amz-request-id` (string vazia se ausente).
* `body` — ate **4000 caracteres** do corpo, com quebras de linha/tabs virados espaco.
* `body_len` — bytes lidos do corpo (leitura limitada a 1 MiB).
* `elapsed_ms` — tempo total (Do + leitura do corpo) em milissegundos.

Evento extra com `-dump` (antes do resultado):

```json
{"tool":"awsraw","event":"request","method":"POST","url":"https://...","host":"servico.us-east-1.amazonaws.com","headers":{"Authorization":"AWS4-HMAC-SHA256 ..."},"body_len":2}
```

Evento extra com `-json` (antes de tudo):

```json
{"tool":"awsraw","event":"start","spec":"/tmp/awsraw.json","method":"POST","url":"https://..."}
```

Erro (conexao bloqueada, timeout, spec invalida, TLS recusado) — **codigo de saida 2**:

```json
{"tool":"awsraw","error":"falha na conexao: proxyconnect tcp: dial tcp 127.0.0.1:8080: connect: connection refused"}
```

Erros de uso de flag tambem saem com codigo `2` (mensagem em stderr).

## Codigos de saida

| Codigo | Significado |
|---|---|
| `0` | resposta HTTP recebida (qualquer status, corpo lido ao menos parcialmente) |
| `2` | erro de uso, spec invalida ou falha de conexao/leitura |

## Exemplos

```bash
# envio direto via proxy do ambiente, mostrando os headers enviados
HTTPS_PROXY=http://127.0.0.1:8080 ./awsraw -spec /tmp/awsraw.json -dump

# spec como argumento posicional, timeout curto para detectar bloqueio de egress
./awsraw -timeout 5s /tmp/awsraw.json

# NDJSON com evento start
./awsraw -spec /tmp/awsraw.json -json

# esperando um 403 do servico (assinatura invalida/expirada): codigo de saida 0
./awsraw -spec /tmp/awsraw.json | head -1
```

## Notas

* Se o proxy de interceptacao for usado, o certificado dele pode ser invalido — por isso
  `InsecureSkipVerify` esta ligado. Os bytes assinados (headers + corpo) nao mudam.
* Se a spec trouxer `Accept-Encoding`, a resposta pode vir comprimida e sera exibida como
  esta (o transporte nao descomprime automaticamente).
* Producao: nao use este binario como cliente AWS normal; ele existe para diagnostico
  e testes autorizados.
