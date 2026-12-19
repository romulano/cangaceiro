# exfilcatcher

Servidor HTTP minimo para capturar requisicoes (GET/POST/OPTIONS, qualquer metodo), tipicamente
exfiltracao de XSS durante testes **autorizados**, e grava tudo em arquivo. Somente biblioteca padrao (Go 1.23).

## Build

    go build -o exfilcatcher .

## Flags

| Flag | Padrao | Descricao |
|------|--------|-----------|
| `-addr` | `127.0.0.1` | endereco/IP onde escutar |
| `-port` | `9877` | porta TCP |
| `-out` | `exfil_capture.txt` | arquivo de saida (append; diretorios sao criados) |
| `-duration` | `60s` | encerra apos esse tempo; `0` = indefinido |
| `-max-body` | `1048576` | maximo de bytes do corpo gravado por requisicao |
| `-json` | off | saida NDJSON |
| `-h`, `--help` | | ajuda |

Erros de uso saem com codigo 2; erros de runtime (listen, arquivo) com codigo 1.
Ctrl+C / SIGTERM encerram de forma limpa.

## Exemplo

    ./exfilcatcher -addr 172.17.0.1 -port 9877 -out /tmp/arauto-598lmkmg/exfil_capture.txt -duration 60s

Teste:

    curl 'http://172.17.0.1:9877/c?cookie=abc'
    curl -X POST -d 'dado=segredo' http://172.17.0.1:9877/x

## Resposta

Responde `200` a qualquer metodo, com:

- `Access-Control-Allow-Origin: *`
- `Access-Control-Allow-Headers: *`
- `Access-Control-Allow-Methods: *`

(O cabecalho correto e `Access-Control-Allow-Headers`; o `Access-Allow-Headers` do pedido foi tratado como erro de digitacao.)

## Formato do arquivo

    METHOD: POST
    PATH: /x?a=1
    BODY:
    dado=segredo
    ---

## Formato do -json (NDJSON)

    {"event":"start","addr":"172.17.0.1:9877","out":"...","duration":"1m0s"}
    {"event":"request","n":1,"time":"...","remote":"ip:porta","method":"GET","path":"/c?cookie=abc","body_len":0,"body":"","truncated":false}
    {"event":"stop","reason":"duration","requests":1}
    {"event":"error","error":"..."}

## Notas

- Escritas no arquivo sao serializadas por mutex, entao e seguro sob concorrencia.
- Use apenas em ambientes e alvos para os quais voce tem autorizacao.
