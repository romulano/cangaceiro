# paramfuzz

Fuzza nomes de parâmetro GET/POST contra rotas e compara cada resposta com o baseline da rota, para achar parâmetros ocultos reativos (por exemplo, candidatos a LFI).

**Use somente em alvos para os quais você tem autorização.** A ferramenta envia POSTs para todas as rotas informadas: evite rotas em que um POST altere dados.

## Compilar

    go build -o paramfuzz .

Requer Go 1.23. Só biblioteca padrão.

## Uso

    paramfuzz -base http://host -routes /,/services,/tickets,/admin/login \
      -wordlist /caminho/arquivo.txt -value index -concurrency 40

Com segunda passada, só nos pares rota/parâmetro que deram hit:

    paramfuzz -base http://host -routes / -wordlist params.txt \
      -value index -value2 'C:\Windows\win.ini' -json

## Flags

| Flag | Padrão | Descrição |
|---|---|---|
| `-base` | (obrigatório) | URL base, http ou https |
| `-routes` | `/` | Rotas separadas por vírgula |
| `-wordlist` | (obrigatório) | Um nome de parâmetro por linha |
| `-ua` | Mozilla/5.0 ... | User-Agent |
| `-value` | `index` | Valor enviado em cada parâmetro |
| `-value2` | vazio | Valor da segunda passada; vazio pula |
| `-concurrency` | `40` | Máximo de requisições simultâneas |
| `-timeout` | `5s` | Timeout por requisição |
| `-tolerance` | `5` | Diferença de bytes tolerada |
| `-post-baseline` | `false` | Compara POST com um baseline POST de corpo vazio |
| `-insecure` | `false` | Não valida o certificado TLS |
| `-json` | `false` | Saída NDJSON |
| `-v` | `false` | Baselines e erros detalhados no stderr |

Na wordlist, linhas vazias, duplicadas e iniciadas por `#` são ignoradas.

## Funcionamento

1. GET sem parâmetro extra em cada rota: grava status, tamanho e SHA-256 do corpo.
2. Para cada parâmetro, um GET (`rota?nome=valor`) e um POST (`nome=valor` no corpo), com nome e valor codificados para URL.
3. É hit se o status mudar ou se o tamanho diferir em mais de `-tolerance` bytes.
4. Com `-value2`, repete GET e POST nos pares rota/parâmetro com hit.

Redirects não são seguidos: o 30x é reportado como está. São lidos até 20 MiB por corpo. O SHA-256 é informativo e não decide hits.

### Falsos positivos

- Por padrão o POST é comparado com o baseline **GET**. Se a rota responde diferente a qualquer POST (405, por exemplo), todos os parâmetros darão hit em POST. Nesse caso, use `-post-baseline`.
- Páginas de tamanho variável ou que refletem a URL pedem um `-tolerance` maior.

Um hit indica apenas que a resposta mudou; confirme manualmente.

## Saída legível

    HIT method=GET route=/ param=page status=200 len=5120 baseline_len=1042
    done: 1 rotas, 200 params, 1 hits

Avisos e erros vão para o stderr. O resumo conta as rotas com baseline obtido e os hits das duas passadas.

## Formato do -json

Um objeto por linha no stdout, identificado por `type`:

- `baseline`: `method`, `route`, `status`, `len`, `sha256`
- `hit`: `pass` (1 ou 2), `method`, `route`, `param`, `value`, `status`, `len`, `sha256`, `baseline_status`, `baseline_len`
- `error`: `stage` (`baseline` ou `fuzz`), `method`, `route`, `param` (se houver), `error`
- `summary`: `routes`, `params`, `hits`, `errors`, `interrupted`

Exemplo:

    {"type":"summary","routes":1,"params":200,"hits":1,"errors":0,"interrupted":false}

## Códigos de saída

| Código | Significado |
|---|---|
| 0 | Execução concluída, com ou sem hits |
| 1 | Nenhum baseline obtido ou falha ao escrever a saída |
| 2 | Erro de uso |
| 130 | Interrompido (Ctrl-C ou SIGTERM), resultado parcial |
