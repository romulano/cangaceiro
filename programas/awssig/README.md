# awssig

Cliente AWS SigV4 minimalista, escrito em Go puro (somente biblioteca padrão), que **não valida TLS**
(`InsecureSkipVerify = true`) para atravessar proxies de inspeção (MITM) em testes autorizados.

O objetivo é separar, de forma inequívoca, três cenários:

| Cenário | Sinal | Exit code |
|---|---|---|
| Requisição chegou e a AWS respondeu (200, 403 de auth, 400 etc.) | linha `STATUS ...` | `0` |
| Egress bloqueado / DNS / timeout / TLS negado no proxy | linha `NETERR ...` | `2` |
| Erro de uso (flag inválida, credenciais ausentes) | mensagem em stderr + usage | `1` |

Ou seja: **403 não é bloqueio de rede**; `NETERR` é.

## Build

```sh
go build -o awssig .
```

Sem dependências externas, sem `go get`, sem rede.

## Flags

| Flag | Default | Descrição |
|---|---|---|
| `-service` | `sts` | Serviço AWS (usado no host default e na chave de assinatura): `ssm`, `iam`, `sts`, `ec2`, `s3`, `secretsmanager`, `lambda`, ... |
| `-region` | `us-east-1` | Região usada no escopo da credencial. |
| `-host` | `<service>.<region>.amazonaws.com` | Override do host ou URL base. Aceita `host:porta` ou `https://host/base`. |
| `-method` | `POST` | `GET` ou `POST`. |
| `-path` | `/` | Caminho da requisição. |
| `-query` | `""` | Query string (sem `?`). É canonizada e assinada. |
| `-body` | `""` | Corpo da requisição. |
| `-ctype` | auto | `application/x-amz-json-1.1` se `-target` for dado, senão `application/x-www-form-urlencoded`. |
| `-target` | `""` | Vira o header `X-Amz-Target`. |
| `-key` / `-secret` / `-token` | env | Credenciais; caem para `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`. |
| `-json` | `false` | Saída NDJSON (um objeto por linha). |
| `-raw` | `false` | Imprime também todos os headers da resposta. |
| `-timeout` | `30s` | Timeout total da requisição. |

`-h` / `--help` mostra a mesma tabela com exemplo.

## Assinatura

SigV4 `AWS4-HMAC-SHA256`:

1. **Canonical request** — método, path canonicalizado (RFC 3986), query canonicalizada e ordenada,
   bloco de headers assinados e `SHA256(body)`.
2. Headers assinados presentes: `host`, `x-amz-content-sha256`, `x-amz-date`, e, quando aplicável,
   `content-type`, `x-amz-target`, `x-amz-security-token`.
3. **String to sign** com escopo `<data>/<região>/<serviço>/aws4_request` e chave derivada
   (`AWS4+secret` → data → região → serviço → `aws4_request`).
4. `Authorization: AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...`

O cliente respeita `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` (`http.ProxyFromEnvironment`).

## Saída humana

Uma única linha por requisição:

```
STATUS 200 REQUESTID 8f3c...-... BODY {"Account":"123456789012",...}
```

- `REQUESTID` vem de `x-amzn-requestid`, com fallback para `x-amz-request-id` e `x-amz-id-2`; `-` se ausente.
- `BODY` mostra até 2000 caracteres, com quebras de linha/tabs trocadas por espaço.
- Com `-raw`, cada header aparece em uma linha extra no formato `HDR Nome: valor` (ordenados).

Em falha de rede:

```
NETERR Post "https://ssm.us-east-1.amazonaws.com/": proxyconnect tcp: dial tcp 10.0.0.1:3128: i/o timeout
```

## Saída `-json` (NDJSON)

Sucesso (resposta HTTP recebida — qualquer status):

```json
{"tool":"awssig","method":"POST","url":"https://ssm.us-east-1.amazonaws.com/","status":403,"request_id":"abc-123","body":"{\"__type\":\"AccessDeniedException\"}","body_len":33,"elapsed_ms":184}
```

Com `-raw`, inclui `"headers":{...}` no mesmo objeto.

Falha de rede (exit `2`):

```json
{"tool":"awssig","url":"https://ssm.us-east-1.amazonaws.com/","error":"proxyconnect tcp: dial tcp 10.0.0.1:3128: i/o timeout"}
```

## Exemplos

Identidade via STS (query string + `GET`):

```sh
awssig -service sts -method GET \
  -query 'Action=GetCallerIdentity&Version=2011-06-15'
```

Chamada JSON-RPC (SSM) por um proxy MITM, saída NDJSON:

```sh
HTTPS_PROXY=http://10.0.0.1:3128 awssig \
  -service ssm -target AmazonSSM.GetParameters \
  -body '{"Names":["/app/db/password"],"WithDecryption":true}' -json
```

S3 com host global e listagem de buckets:

```sh
awssig -service s3 -host s3.amazonaws.com -method GET -path / -raw
```

Host de teste/destino explícito (ex.: listener de proxy):

```sh
awssig -service sts -host 127.0.0.1:8443 -method GET \
  -query 'Action=GetCallerIdentity&Version=2011-06-15'
```

## Interpretação rápida

- `STATUS 200` → credencial válida e serviço alcançável.
- `STATUS 403` com `__type` de auth (`AccessDenied`, `InvalidClientTokenId`, `SignatureDoesNotMatch`)
  → o tráfego **saiu**; o problema é credencial/permissão/política.
- `NETERR ...` → não chegou: proxy, DNS, timeout, firewall. Investigue egress, não a assinatura.
- `STATUS 403` com corpo HTML de proxy/bloqueio (`blocked by ...`) → bloqueio no meio do caminho,
  apesar do HTTP chegar: leia o `BODY`.

## Aviso

Use somente em ambientes com autorização explícita. A ferramenta não faz nada destrutivo; apenas
assina e envia requisições HTTP que você especificar, imprimindo a resposta.
