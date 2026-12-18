# rawauthclient — faz um POST JSON numa URL e imprime o status, todos os headers e o corpo bruto, respeitando o proxy do ambiente

Cliente HTTP minimo (somente biblioteca padrao do Go) que faz um `POST` JSON para uma URL e imprime a linha de status, **todos** os response headers (cada valor de cada chave, inclusive varios `Set-Cookie`) e o body completo.

Usa `http.Transport{Proxy: http.ProxyFromEnvironment}`, entao respeita `HTTPS_PROXY`, `HTTP_PROXY` e `NO_PROXY`. TLS com `InsecureSkipVerify` ligado por padrao (desligue com `-insecure=false`). Redirecionamentos nao sao seguidos por padrao.

Use apenas contra alvos que voce esta autorizado a testar.

## Build

    go build -o rawauthclient .

## Flags

| Flag | Descricao |
|------|-----------|
| `-url` | URL de destino http/https (obrigatorio) |
| `-body` | corpo JSON (obrigatorio, validado) |
| `-out` | grava a saida completa (status+headers+body) no arquivo |
| `-quiet` | com `-out`, nao imprime no stdout |
| `-json` | saida NDJSON |
| `-timeout` | timeout total (padrao 30s) |
| `-insecure` | ignora validacao TLS (padrao true) |
| `-follow` | segue redirecionamentos (padrao false) |

Codigos de saida: 0 ok, 1 erro de requisicao/IO, 2 erro de uso.

## Exemplos

    rawauthclient -url https://alvo.exemplo/api/login -body '{"user":"a","pass":"b"}'
    HTTPS_PROXY=http://127.0.0.1:8080 rawauthclient -url https://alvo.exemplo/login -body '{}' -out resp.txt -json

## Saida humana

    HTTP/1.1 200 OK
    Content-Type: application/json
    Set-Cookie: a=1; Path=/
    Set-Cookie: b=2; HttpOnly

    {...body...}

Observacao: `resp.Header` e um mapa Go, entao a ordem exata de chegada entre chaves diferentes nao e preservada; os headers saem ordenados por nome. A ordem dos varios valores da mesma chave (ex.: `Set-Cookie`) e preservada.

## Formato `-json` (NDJSON)

    {"event":"status","url":"...","proto":"HTTP/1.1","status":200,"status_text":"200 OK"}
    {"event":"header","name":"Set-Cookie","value":"a=1; Path=/"}
    {"event":"set_cookie","value":"a=1; Path=/"}
    {"event":"body","length":12,"body":"..."}

Bodies que nao sao UTF-8 valido vem em `body_b64` (base64). Em erro de requisicao: `{"event":"error","error":"..."}` e saida com codigo 1.
