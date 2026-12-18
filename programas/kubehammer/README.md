# kubehammer

Martelo HTTP para alvo intermitente (VPN instável). Repete uma requisição até que o
caminho instável para o apiserver abra uma janela e uma resposta HTTP real chegue —
e então imprime essa primeira resposta.

Útil quando o túnel de VPN cai e o proxy responde `502` com `no route to host`:
kubehammer insiste até a rota voltar, sem precisar ficar rodando `curl` na mão.

Só biblioteca padrão. Nada destrutivo: apenas requisições HTTP repetidas contra o
alvo informado (nunca embutido no código).

## Build

```sh
go build -o kubehammer .
# ou
GOFLAGS=-mod=mod go build
```

Go 1.23, sem rede, sem dependências externas.

## O que conta como resposta

- **Ruim (continua martelando):** `502 Bad Gateway` cujo corpo contém `no route to host`
  (case-insensitive). É o proxy/rede dizendo que o upstream caiu.
- **Boa (encerra com sucesso):** qualquer outra resposta HTTP, incluindo 4xx/5xx que não
  sejam esse 502 específico, e também qualquer 502 cujo corpo não contenha a marca.
- Erros de rede/timeout por tentativa não abortam: são reportados e o laço segue até `-dur`.

Detalhes de transporte:

- TLS com `InsecureSkipVerify` (certificado do apiserver não é verificado).
- Proxy lido do ambiente (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) via `http.ProxyFromEnvironment`.
- Timeout por tentativa limitado a 20s e ao tempo restante de `-dur`.

## Flags

| flag | default | descrição |
|---|---|---|
| `-url string` | — | **obrigatório**. URL a martelar (ex.: `https://10.0.0.10:6443/healthz`) |
| `-tokfile string` | vazio | arquivo com o bearer token; enviado como `Authorization: Bearer <tok>` |
| `-method string` | `GET` | método HTTP usado em cada tentativa |
| `-body string` | vazio | corpo da requisição, reenviado em cada tentativa |
| `-dur duration` | `90s` | tempo total martelando |
| `-gap duration` | `1s` | intervalo entre tentativas |
| `-out string` | vazio | grava o corpo da resposta boa nesse arquivo (modo 0600) |
| `-json` | `false` | emite NDJSON (um objeto JSON por linha) em vez de texto humano |
| `-h`, `--help` | — | ajuda com descrição de cada flag e exemplos |

## Exemplos

```sh
# martela o healthz por até 2 minutos, a cada 500ms
kubehammer -url https://10.0.0.10:6443/healthz -tokfile token.txt -dur 120s -gap 500ms

# mesma coisa em NDJSON, para o painel/motor consumirem
kubehammer -url https://10.0.0.10:6443/version -tokfile token.txt -dur 60s -json

# POST com corpo e gravando a resposta em disco
kubehammer -url https://10.0.0.10:6443/api/v1/namespaces -method POST -body '{}' \
  -out resp.json -dur 30m -gap 2s
```

## Saída humana

Uma linha por tentativa, depois o resultado:

```
i=1 502 no route to host
i=2 502 no route to host
i=3 200 ok
OK 200
ok
```

Mensagens de erro de rede aparecem como `i=<n> ERR <mensagem>`. Quando uma resposta
boa chega, o corpo é impresso até 6000 bytes. Se `-dur` se esgotar sem sucesso, sai
com `FAIL dur`.

## Formato do `-json`

NDJSON: um objeto JSON por linha, no stdout. Erros de uso/avisos continuam no stderr.

Linha de início:

```json
{"event":"start","method":"GET","url":"https://10.0.0.10:6443/healthz","dur":"2m0s","gap":"500ms","token":true,"tls_verify":"skip"}
```

Uma linha por tentativa (`status` omitido em erro de rede; `ms` é a duração da tentativa):

```json
{"event":"attempt","i":1,"status":502,"ms":143,"good":false,"snippet":"no route to host"}
{"event":"attempt","i":2,"ms":30012,"good":false,"error":"Get \"https://...\": context deadline exceeded"}
```

Sucesso (encerra com código 0; `body` é o corpo truncado em 6000 bytes; `out` só aparece se `-out` foi gravado):

```json
{"event":"ok","i":3,"status":200,"ms":88,"body":"ok","out":"resp.json"}
```

Falha por tempo esgotado (encerra com código 1):

```json
{"event":"fail","dur":"2m0s","attempts":240,"reason":"dur exhausted"}
```

## Códigos de saída

| código | significado |
|---|---|
| `0` | resposta boa obtida (corpo impresso e, se pedido, gravado em `-out`) |
| `1` | `-dur` esgotado sem nenhuma resposta boa |
| `2` | erro de uso (flag inválida, `-url` ausente, `-tokfile` ilegível/vazio, URL malformada) |
