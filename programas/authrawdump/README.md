# authrawdump — faz um POST JSON numa URL e imprime o status, todos os headers (cada Set-Cookie numa linha) e o corpo bruto

Cliente HTTP mínimo (só biblioteca padrão Go) que faz um `POST` JSON em uma URL e imprime o status, **todos** os headers de resposta (inclusive múltiplas ocorrências de `Set-Cookie`, uma por linha) e o body bruto, sem parsear.

Para uso em ambientes de teste autorizados.

## Build

    go build -o authrawdump .

## Uso

    authrawdump [flags] <url> <json-body>

Flags (antes dos argumentos posicionais):

| Flag | Descrição |
|---|---|
| `-json` | Saída NDJSON |
| `-timeout 30s` | Timeout total da requisição |
| `-insecure` (padrão `true`) | Não verifica o certificado TLS (aceita o cert do proxy). `-insecure=false` para verificar |
| `-h`, `--help` | Ajuda |

Proxy: usa `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` do ambiente; se não definidas, conexão direta.

## Exemplos

    HTTPS_PROXY=http://127.0.0.1:8080 ./authrawdump https://alvo.exemplo/api/login '{"user":"a","pass":"b"}'
    ./authrawdump -json -timeout 10s https://alvo.exemplo/api/login '{"user":"a"}'

## Saída humana

    Status: 200 (200 OK)
    Set-Cookie: a=1; Path=/
    Set-Cookie: b=2; HttpOnly
    Content-Type: application/json

    {...body bruto...}

## Formato `-json` (NDJSON)

    {"type":"response","status":200,"status_text":"200 OK","proto":"HTTP/1.1"}
    {"type":"header","name":"Set-Cookie","value":"a=1; Path=/"}
    {"type":"header","name":"Content-Type","value":"application/json"}
    {"type":"body","length":123,"body":"..."}

Em falha de rede: `{"type":"error","error":"..."}`.

## Códigos de saída

- `0` sucesso (qualquer status HTTP)
- `1` erro de rede/leitura
- `2` erro de uso
