# myrtille_cred

Testa credenciais em um gateway [Myrtille](https://github.com/cedrozor/myrtille) via
`POST Default.aspx?auth=1`, captura o cookie de sessao e observa se a sessao RDP
conecta (`"Type":0` / recebimento de tela) ou falha (`"Type":1`) atraves de
`SendInputs.aspx` e do `LongPollingHandler.ashx`.

> **Uso estritamente AUTORIZADO.** Ferramenta de pentest. O alvo vem sempre por
> argumento; nada e embutido.

## Build

```sh
go build -o myrtille_cred .
```

Somente biblioteca padrao. Sem dependencias externas. Go 1.23.

## Flags

| Flag        | Descricao                                                        |
|-------------|------------------------------------------------------------------|
| `-base`     | URL base do gateway (ex: `http://access.cryoline.hc`) **obrig.** |
| `-server`   | Alvo RDP (ex: `127.0.0.1`) **obrig.**                            |
| `-domain`   | Dominio                                                          |
| `-user`     | Usuario **obrig.**                                               |
| `-pass`     | Uma senha a testar                                               |
| `-passfile` | Arquivo com uma senha por linha                                  |
| `-timeout`  | Timeout por request (default `30s`)                              |
| `-json`     | Saida NDJSON (um objeto JSON por linha)                          |
| `-h`        | Ajuda                                                            |

Informe `-pass` ou `-passfile` (ou ambos).

## Comportamento

Para cada senha:

1. `POST {base}/Default.aspx?auth=1` com corpo urlencoded contendo
   `server`, `domain`, `user`, `password`, `connect=Connect!`, etc.
   O redirect 302 **nao** e seguido (`CheckRedirect` retorna
   `http.ErrUseLastResponse`) para preservar o cookie `ASP.NET_SessionId`
   da resposta do POST.
2. `GET {base}/SendInputs.aspx?data=FSUinitial&imgIdx=0&latency=0&imgReturn=1&noCache=<ts>`
   com o cookie.
3. `GET {base}/handlers/LongPollingHandler.ashx?longPollingDuration=6000&imgIdx=0&noCache=<ts>`.
4. Ate 6 iteracoes de `SendInputs.aspx` (com ~800ms entre elas), analisando o corpo:
   - contem `"Type":0` => **CONNECTED**
   - contem `"Type":1` => **DISCONNECTED**
   - corpo > 100 bytes, nao-JSON e com virgulas (dados de imagem) => **CONNECTED**

Delay de 1s entre senhas distintas. O `http.Transport` respeita
`ProxyFromEnvironment` (honra `HTTP_PROXY`/`HTTPS_PROXY`).

Para cada tentativa imprime: a senha, o cookie usado, o status HTTP de cada
passo e os primeiros 120 bytes de cada corpo. No final, uma linha de RESUMO por
senha: `CONNECTED`, `DISCONNECTED` ou `INCONCLUSIVE`.

## Formato -json (NDJSON)

Cada linha e um objeto JSON. Campo `type` indica o evento:

- `attempt`  — inicio do teste de uma senha (`pass`).
- `cookie`   — cookie de sessao capturado (`cookie`).
- `step`     — um passo HTTP (`step`, `status`, `body_head`).
- `result`   — veredito da senha (`result`).
- `summary`  — resumo final por senha (`pass`, `result`).
- `error`    — erro recuperavel (`message`).

Exemplo:

```json
{"time":"2026-12-20T12:00:00Z","type":"attempt","pass":"Verao2025!"}
{"time":"2026-12-20T12:00:00Z","type":"step","step":"POST login","status":302,"body_head":""}
{"time":"2026-12-20T12:00:00Z","type":"cookie","cookie":"ASP.NET_SessionId=abc123"}
{"time":"2026-12-20T12:00:07Z","type":"result","result":"CONNECTED"}
{"time":"2026-12-20T12:00:07Z","type":"summary","pass":"Verao2025!","result":"CONNECTED"}
```

## Exemplos

```sh
# senha unica
myrtille_cred -base http://access.cryoline.hc -server 127.0.0.1 \
  -domain CORP -user admin -pass 'Verao2025!'

# lista de senhas, saida NDJSON (para o painel/motor do arsenal)
myrtille_cred -base http://access.cryoline.hc -server 127.0.0.1 \
  -domain CORP -user admin -passfile senhas.txt -json

# via proxy
HTTP_PROXY=http://127.0.0.1:8080 myrtille_cred -base http://access.cryoline.hc \
  -server 127.0.0.1 -user admin -pass teste123
```

## Codigos de saida

- `0` sucesso (execucao concluida).
- `2` erro de uso (flags obrigatorias ausentes, arquivo invalido, etc).
