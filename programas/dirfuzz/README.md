# dirfuzz — fuzzer de conteúdo HTTP

**Substitui:** `ffuf -u http://alvo/FUZZ -w wordlist -mc all -fc 404 -t 40 -s -o out.json`
(gobuster/feroxbuster/dirsearch no mesmo papel)

**Por que existe:** o `ffuf` aparece em ctf-05, ctf-06 e ctf-04 (dir fuzz, files fuzz,
rotas de API) e é a primeira coisa que falta num container comprometido. Aqui é um binário
único, sem dependência, com **JSON de saída idêntico ao do ffuf** — os `logs/ffuf-*.json`
já existentes continuam sendo lidos pelos mesmos `jq`.

**Não faz fuzz de vhost.** Isso é outro oráculo (baseline por tamanho, não por status) e
está em [`../vhostfuzz`](../vhostfuzz).

## Build

```bash
cd programas/dirfuzz && go build -o dirfuzz .
```

## Compatibilidade com o ffuf

Flags idênticas: `-u -w -X -d -H -b -r -x -timeout -mc -ms -mw -ml -mr -fc -fs -fw -fl -fr
-ac -e -t -rate -p -mode -recursion -recursion-depth -maxtime -ic -o -of -s -v`.
(`-json` é acréscimo local, não existe no ffuf — veja a seção mais abaixo.)

- `-w arquivo:KEYWORD` para nomear a palavra-chave (padrão `FUZZ`), igual ao ffuf.
- Matcher padrão igual ao do ffuf: `200,204,301,302,307,401,403,405,500`.
- `-mc all -fc 404` funciona como esperado (matcher primeiro, filtro depois).
- `-of json` gera `{commandline, time, results[], config}` com os mesmos campos por
  resultado (`input`, `position`, `status`, `length`, `words`, `lines`, `content-type`,
  `redirectlocation`, `duration`, `url`, `host`).
- Flags cosméticas do ffuf (`-c`, `-noninteractive`, `-se`, `-sf`, `-sa`) são aceitas
  e ignoradas, para não quebrar comando copiado.

Diferenças conscientes:

- `-ac` faz autocalibração própria: dispara 5 caminhos impossíveis e só filtra o tamanho
  que **se repetiu** (tamanho único pode ser resposta legítima).
- Deduplica por `url|status|length` — recursão não reimprime o mesmo achado.
- `-s` imprime só a palavra encontrada em stdout (o progresso vai para stderr), então
  `dirfuzz ... -s | ctf-host add ...` ou `| while read p` funcionam limpos.

## Uso

```bash
dirfuzz -h    # ajuda completa

# diretórios com sessão autenticada (linha real do ctf-04)
dirfuzz -u http://alvo-g.lab/FUZZ -w seclists/Discovery/Web-Content/raft-medium-directories.txt \
        -H "Cookie: session_token=abc" -mc all -fc 404 -t 40 -s -o logs/ffuf-dirs.json

# arquivos + extensões, recursivo, com autocalibração
dirfuzz -u http://alvo/FUZZ -w seclists/Discovery/Web-Content/raft-medium-files.txt \
        -e .php,.txt,.bak,.zip,.old -recursion -recursion-depth 2 -ac

# rotas de API por POST JSON
dirfuzz -u http://alvo/api/v1/FUZZ -w rotas.txt -X POST -d '{}' \
        -H "Content-Type: application/json" -mc all -fc 404 -fs 21

# dois eixos de fuzz (clusterbomb): parâmetro x valor
dirfuzz -u 'http://alvo/index.php?PARAM=VAL' -w params.txt:PARAM -w vals.txt:VAL -fs 0
```

## `-json` — eventos NDJSON para o motor

`-json` (ou `--json`) **acrescenta** um modo: em vez do texto tabulado, o stdout vira
uma linha JSON por evento, escrita na hora em que o hit acontece. Sem a flag nada muda.
O progresso e os erros continuam no **stderr**, e `-o`/`-of` continuam gerando o arquivo
idêntico ao do ffuf — dá para usar os dois juntos.

Contrato completo em [`../EVENTOS.md`](../EVENTOS.md). O dirfuzz emite:

- `begin` — sempre a primeira linha (`tool`, `v`, `argv`, `start`).
- `http` — um por hit aceito: `url`, `status`, `len`, `words`, `lines`, `sim`, `ms`, e
  `method`/`redirect`/`ctype` quando existem. Campo desconhecido é **omitido**, nunca
  preenchido com `""`/`0`.
- `end` — sempre a última linha, inclusive em erro e em Ctrl+C: `ok`, `count`, `dur_ms`
  e `err` quando falhou.

Os dois campos que o motor usa para separar achado de ruído:

- **`sim`** — SimHash de 64 bits do corpo, 16 dígitos hex em caixa baixa
  (ex. `"8b2bd70d85492835"`). Ao contrário de sha1/md5, ele **muda pouco quando o
  conteúdo muda pouco**: duas respostas do mesmo 404 falso que só diferem no caminho
  ecoado ficam a 0–3 bits de distância de Hamming, mesmo tendo tamanhos diferentes —
  que é justamente o caso em que `-fs`/`-ac` não têm o que filtrar. O algoritmo é o de
  [`../ctfmotor/simhash.go`](../ctfmotor/simhash.go), copiado **idêntico** em
  `simhash.go` aqui (`diff` entre os dois tem de sair vazio); se as cópias divergirem,
  o agrupamento do motor cala em silêncio. Sai em todo hit — o corpo já é lido para os
  matchers de regex e para contar `len`/`words`/`lines`.
- **`ms`** — duração da requisição em **milissegundos**, o mesmo número que a coluna
  `Duration:` da saída de texto. Latência fora da distribuição costuma marcar o caminho
  que bate em banco ou back-end, em vez do erro estático.

`ok:false` sai quando a varredura foi interrompida (Ctrl+C ou `-maxtime`) ou quando
**todas** as requisições falharam — nesses casos "0 achados" não é fato sobre o alvo,
é varredura incompleta. `-h` e erro de uso continuam em texto puro no stderr, sem NDJSON.

```bash
dirfuzz -u http://127.0.0.1:8000/FUZZ -w words.txt -mc all -fc 404 -json | jq -c .
```

```json
{"argv":["-u","http://127.0.0.1:8000/FUZZ","-w","words.txt","-mc","all","-fc","404","-json"],"kind":"begin","start":"2026-07-26T21:48:16Z","tool":"dirfuzz","v":1}
{"kind":"http","len":0,"lines":0,"method":"GET","ms":1,"redirect":"/admin/","sim":"0000000000000000","status":301,"tool":"dirfuzz","url":"http://127.0.0.1:8000/admin","words":0}
{"ctype":"text/plain","kind":"http","len":31,"lines":2,"method":"GET","ms":1,"sim":"e54d82858228c0c0","status":200,"tool":"dirfuzz","url":"http://127.0.0.1:8000/robots.txt","words":4}
{"count":2,"dur_ms":3,"kind":"end","ok":true,"tool":"dirfuzz"}
```

`sim` em ação — todas as respostas abaixo são a mesma página de erro ecoando o caminho,
então o tamanho é inútil como filtro e o sha1 é diferente em todas; o `sim` agrupa:

```
url                                             len   sim                hamming vs /admin
http://alvo/admin                               449   8b2bd70d85492835   0
http://alvo/config.php                          454   8b2bd70d85492835   0
http://alvo/backup-do-banco-2024.sql            468   8b23df0d85492835   2
```

```bash
# NDJSON no stdout para o motor + o mesmo JSON do ffuf em arquivo, na mesma corrida
dirfuzz -u http://alvo/FUZZ -w raft-medium-directories.txt -mc all -fc 404 \
        -json -o logs/ffuf-dirs.json | jq -r 'select(.kind=="http" and .status==200).url'
```

## Performance

`http.Transport` com keep-alive e pool dimensionado pelas threads, corpo lido com
`io.LimitReader` (8 MB) para não estourar memória em resposta gigante, pacer opcional
(`-rate`) e cancelamento por Ctrl+C/`-maxtime` via `context`.
