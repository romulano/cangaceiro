# desync — o front-end e o back-end discordam sobre onde a requisição termina

HTTP request smuggling (WSTG-INPV-15, CWE-444). A pergunta é sempre a mesma —
*onde acaba o corpo desta requisição?* — e a falha existe quando a borda e a
aplicação respondem coisas diferentes. O que sobra da requisição de um vira o
começo da requisição do próximo cliente daquela conexão.

**Esta ferramenta nunca procura o próximo cliente.** Ela cola o prefixo na sua
própria requisição seguinte, no seu próprio socket, e fecha o socket drenado.

```bash
# laboratório local, matriz inteira, com os bytes crus na tela
desync -u http://127.0.0.1:18080/ -dump

# bug bounty: teto de 20 req/s, sem envenenar fila de ninguém
desync -u https://alvo.exemplo.com/ -bounty -H "Authorization: Bearer eyJ..."

# só as classes de downgrade de HTTP/2, que são as que ainda acertam em 2026
desync -u https://alvo.exemplo.com/ -var h2.cl,h2.te,h2.crlf

# as 16 ofuscações de Transfer-Encoding, uma por vez, sem oráculo de tempo
desync -u http://alvo.lab/api -todas -c 1 -sem-tempo

# NDJSON para o motor
desync -u http://127.0.0.1:18080/ -json | jq -c 'select(.kind=="finding")'
```

## A prova é o auto-envenenamento

Status code não é prova. 500 não é achado. A prova é o que o alvo **não
produziria sozinho**: um caminho de 32 hex sorteado neste processo, que não
existia dez segundos atrás.

A ferramenta escreve **duas** requisições no mesmo socket. A #1 carrega, dentro
do corpo, um pedido de `/<nonce>` com o último cabeçalho **pendurado** (sem o
`CRLF CRLF` que o fecharia). A #2 é um `GET /` banal — e é a vítima, que é
nossa. Se a resposta da #2 for a de `/<nonce>`, os dois hops discordaram.

```
──────── CL.TE/padrao — CONFIRMADO
mecanismo : o caso base: os dois hops vêem o cabeçalho, e a discordância está em qual deles vence o Content-Length
prova     : a resposta à requisição #2 (um GET limpo, sem nada de estranho) traz o nonce
            c7b265ff019d1c5e4eaebe8163cabda3, que só o prefixo contrabandeado pediu — e vieram
            DUAS respostas para as duas requisições, então a fila está fora de fase, não em pipeline
nonce     : c7b265ff019d1c5e4eaebe8163cabda3 (sorteado neste processo; nenhum alvo o produz sozinho)
socket    : 127.0.0.1:52130 — as duas requisições saíram da MESMA porta local,
            zero reconexão: é o socket nº 3 aberto por este processo antes das duas requisições e ainda
            o mesmo, com a mesma porta local, depois das duas respostas
controle+ : /c7b265ff019d1c5e4eaebe8163cabda3 numa conexão limpa → 404 Not Found · 48 bytes · content-length

--- requisição #1 (a que carrega o prefixo) ---
POST / HTTP/1.1\r\n
Host: 127.0.0.1:18080\r\n
User-Agent: desync/1 (teste autorizado de smuggling)\r\n
Content-Length: 141\r\n
Transfer-Encoding: chunked\r\n
\r\n
0\r\n
\r\n
GET /c7b265ff019d1c5e4eaebe8163cabda3 HTTP/1.1\r\n
Host: 127.0.0.1:18080\r\n
X-Desync-Marker: c7b265ff019d1c5e4eaebe8163cabda3\r\n
X-Desync-Pad: 

--- requisição #2 (um GET limpo: a vítima somos nós) ---
GET / HTTP/1.1\r\n
Host: 127.0.0.1:18080\r\n
User-Agent: desync/1 (teste autorizado de smuggling)\r\n
X-Desync-Seq: 2\r\n
Accept: */*\r\n
\r\n

--- resposta #2 ---
HTTP/1.1 404 Not Found\r\n
Content-Type: text/html\r\n
Content-Length: 48\r\n
Connection: keep-alive\r\n
X-Echo-Marker: c7b265ff019d1c5e4eaebe8163cabda3\r\n
\r\n
no such path: /c7b265ff019d1c5e4eaebe8163cabda3\n
```

Três coisas nesse bloco são a prova, e nenhuma delas é o status:

1. o **nonce** na resposta da #2, que só o prefixo pediu;
2. a **mesma porta local**, com o socket ainda no mesmo número de ordem: as duas
   requisições saíram do mesmo fio, sem reconexão no meio;
3. o **controle positivo** — como o alvo responde a `/<nonce>` pela porta da
   frente, numa conexão limpa. Sem ele, "a resposta veio diferente" nunca vira
   "a resposta veio DO PREFIXO".

## Duas respostas para duas requisições: a contagem é controle

Se voltarem **três** respostas para as nossas duas requisições, quem estava do
outro lado leu as duas requisições **e** o "prefixo" como três requisições em
fila. Isso é *pipelining* do HTTP/1.1, ninguém foi enganado sobre nada, e a
ferramenta responde `nada` — mesmo com o nonce na resposta #2.

No contrabando de verdade a contagem não fecha: duas entram, duas saem, e uma
delas é de um caminho que jamais foi pedido naquele socket. A terceira fica
presa na fila do back-end, que é exatamente o envenenamento que atinge terceiro.

Isto não é teoria: um `net/http` **correto** produzia `confirmado` na variante
do sublinhado antes desta regra existir (`Transfer_Encoding:` não é
`Transfer-Encoding:`, então ele enquadrava pelo `Content-Length` e respondia à
fila). O teste de controle negativo pegou; está em `desync_test.go`
(`TestPipeliningNaoEhContrabando`).

## Os controles que PARAM a ferramenta

| controle | o que ele mede | o que acontece |
|---|---|---|
| reuso de conexão | duas respostas no mesmo socket, com enquadramento explícito | não reusa → **para**: sem fila, nenhuma variante teria onde acontecer |
| `GET` canônico estável | a mesma requisição, `-controle` vezes, tem a mesma assinatura (status + sha1 do corpo) | instável → o oráculo diferencial é desligado; só a prova literal do nonce vale, e o relatório diz isso |
| ALPN | o que o TLS negociou de verdade | negociou `h2` e você mediu em 1.1 → **falso negativo declarado** em stderr |
| controle positivo | `/<nonce>` pela porta da frente, em conexão limpa | é o que separa "resposta diferente" de "resposta do prefixo" |
| contagem de respostas | 2 requisições → quantas respostas? | 3 → pipelining, não contrabando |
| tempo pareado | `-rodadas` medidas alternadas de base / CL.TE / base / TE.CL | pendurou nas **duas** direções → é alvo lento, veredito `invalido` |

## As classes

| classe | quem discorda com quem |
|---|---|
| `cl.te` | o front acredita no `Content-Length`; o back acredita no `Transfer-Encoding` |
| `te.cl` | o inverso: o front acredita no TE, o back no CL |
| `te.te` | 16 ofuscações do TE (espaço antes do `:`, tab, `chunked, identity`, duplicado, `\rchunked`, `xchunked`, LF nu, obs-fold, sublinhado…); cada uma vira uma sonda `cl.te` **e** uma `te.cl`, porque não se sabe qual hop honra o cabeçalho torto |
| `chunk-ext` | extensão na linha de tamanho do chunk (`0;ext=val`): um hop lê a extensão, o outro fecha o corpo no `0` — a TE.TE clássica ressurgida no **corpo**, não no cabeçalho (CVE-2025-55315, F5, nov/2025). Também vira uma `cl.te` **e** uma `te.cl` |
| `cl.0` | o back não lê corpo naquele caminho; o front lê |
| `0.cl` | o front ignora o `Content-Length`; o back espera por ele |
| `h2.cl` | downgrade de HTTP/2 com `content-length` menor que o `DATA` |
| `h2.te` | downgrade com `transfer-encoding: chunked`, proibido em h2 (RFC 9113 §8.2.2) |
| `h2.crlf` | CR/LF dentro de um **valor** de cabeçalho h2, que vira quebra de linha real no HTTP/1.1 do back |

Nem `net/http` nem `golang.org/x/net/http2` conseguem emitir esses bytes — os
dois sanitizam CRLF em valor, recusam CL+TE juntos e reescrevem o
enquadramento. Um cliente que sanitiza produz falso negativo **no cliente**,
antes de a rede entrar na conta. Por isso o socket, o HPACK (literal sem
indexação, sem Huffman) e os quadros h2 são escritos à mão aqui.

## Tempo é indício, nunca achado

O oráculo de tempo mede o back-end esperando bytes que nunca chegam. Um alvo
apenas sobrecarregado produz o mesmo número. Por isso ele é pareado com a mesma
requisição bem-formada, alternado rodada a rodada (base, CL.TE, base, TE.CL —
medir todas as bases primeiro deixa a carga do alvo entrar como se fosse sinal),
e **invertido**: quem demora nas duas direções é lento, não vulnerável.

Ele nem roda quando já há prova literal: pendurar worker do alvo sem necessidade
é custo dele, não nosso.

## O freio

O modo padrão é **seguro**: a vítima do prefixo é sempre a requisição seguinte
da própria ferramenta, na própria conexão, e a conexão é drenada e fechada antes
de voltar ao pool. Nada fica pendurado na fila do alvo.

`-envenenar` é a exceção e mora sozinho atrás de duas flags: ele deixa o prefixo
na fila **compartilhada** sem completá-lo, e a próxima requisição a chegar
naquela conexão do back-end pode ser de outra pessoa. Exige `-confirmo`, imprime
o texto do risco, e é **recusado com `-bounty`** (sai 2, sem tocar no alvo).

`-rate` vem ligado em 20 req/s — diferente do resto do catálogo, porque cada
sonda ocupa um worker do back-end até o timeout. Com `-bounty` o teto é
obrigatório. `429`/`503` freiam a ferramenta e entram no `end` do NDJSON como
`rate_limited`: resposta freada **não** vale como "não vulnerável".

## Como isto foi validado

Contra o laboratório `labs/lab-prog-desync/` (dois processos que discordam de
propósito, mais o par corrigido) e contra o `net/http` do Go. Números medidos,
não estimados:

| experimento | resultado |
|---|---|
| `go test -race ./...` (14 testes, servidores de mentira + `httptest`) | **passa em 57,4 s** |
| lab CL.TE — front(CL) + back(TE), matriz curada | **8 de 8 confirmadas**, todas pelo nonce na resposta #2 |
| lab TE.CL — front(TE) + back(CL), matriz curada | **8 de 8 confirmadas** |
| lab CL.TE, o que cada hop CONTOU | front: 1 requisição (`POST /`, 141 bytes de corpo); back: **2** (`POST /` + `GET /<nonce>`) |
| **lab corrigido** — os dois hops recusam o ambíguo, `-todas` (36 variantes) | **0 confirmadas, 0 indícios**: o par CL+TE, incluindo as chunk-ext, é recusado com 400/501 |
| `httptest` — `net/http` num hop só, `-todas` | **0 confirmadas, 0 indícios**, 25 defendidas, 9 `nada` |
| `httputil.ReverseProxy` + `net/http` — dois hops corretos, `-todas` | **0 confirmadas, 0 indícios**, 25 defendidas, 9 `nada` |
| `python3 -m http.server` (HTTP/1.0, fecha a cada resposta) | **PARADO no controle de reuso**, com o motivo impresso |
| alvo que aceita a conexão e nunca responde | controle sem pânico: `estabilidade não medida`, ferramenta para |
| oráculo de tempo no lab corrigido | base 910 µs · CL.TE 930 µs · TE.CL 930 µs → `nada` |
| host inexistente com `-json` | `begin` … `end` com `ok:false` + `err`, **exit 1** |
| `--flag-que-nao-existe` | ajuda no **stderr**, stdout vazio, **exit 2** (`-h` sai 0, como no resto do catálogo) |

### O que o controle negativo pegou

O par corrigido não existe para decorar o README. Ele reprovou duas vezes a
própria ferramenta, e as duas correções estão no código:

1. **`confirmado` em cima de pipelining.** `net/http` respondendo `200`, `404
   /<nonce>`, `200` — três respostas para duas requisições — virava achado
   crítico. Hoje a contagem de respostas é controle, e o veredito é `nada`.
2. **`indício` em cima de eco.** O corpo da requisição #1 **contém** o nonce
   (é onde o prefixo viaja) e o `X-Desync-Marker` também. Alvo que ecoa o que
   recebe devolvia o nonce sem dessincronia nenhuma. Hoje o nonce na resposta
   **#1** só conta quando ela bate, byte a byte, com a resposta de `/<nonce>`
   pela porta da frente.

Ainda em correção localizada, durante esta rodada: o controle de reuso derrubava
a ferramenta (`Assinaturas[1:]` em fatia vazia) contra alvo que aceita a conexão
e nunca responde; e a "prova de socket único" usava um contador global do
processo, que com `-c > 1` media as conexões das **outras** sondas — hoje ela é
por socket (número de ordem + porta local, antes e depois das duas trocas).

## O que a ferramenta NÃO faz

- **Não prova quantos hops existem.** Ela prova discordância de enquadramento na
  fila de respostas. Um servidor único e leniente (que honra o TE ofuscado sem
  fechar a conexão, contra a RFC 9112 §6.1) produz, do lado do cliente, o mesmo
  retrato que um par front+back discordando. O impacto para terceiro depende de
  a conexão ser compartilhada, e isso se confirma olhando a arquitetura.
- **Escolhe o falso negativo.** Borda que repassa ao cliente **todas** as
  respostas do back-end (mais respostas do que requisições nossas) é
  indistinguível de pipelining daqui de fora, e a ferramenta responde `nada`. É
  uma decisão declarada: falso positivo em smuggling manda alguém abrir
  incidente crítico contra uma borda que está certa.
- **Não captura requisição de terceiro** no modo padrão — por desenho. A vítima
  é sempre a nossa própria requisição. `-envenenar` faz outra coisa, e por isso
  é recusado em bounty.
- **Não fala HTTP/3 nem QUIC**: não há transporte para eles na biblioteca padrão
  do Go. Alvo que só fala h3 fica sem medição, e o relatório diz isso.
- **As classes de h2 não foram exercitadas contra um gateway real que faz
  downgrade.** O laboratório é HTTP/1.1 nos dois hops; o que está testado de h2
  aqui é a codificação (HPACK ida-e-volta em `go test`) e a leitura de quadros,
  não o veredito ponta a ponta. Um alvo público que dessincronize só no
  downgrade é a lacuna conhecida desta ferramenta.
- **Não tenta caminho autenticado sozinho**: `-H`/`-b` são seus; o prefixo
  contrabandeado pede sempre `/<nonce>`, nunca uma rota de escrita.
- "Nada encontrado" **não** é "o alvo é seguro". O fechamento sempre lista o que
  ficou de fora daquela execução — variantes não selecionadas, ofuscações não
  rodadas, oráculo desligado, respostas freadas por 429.

## Técnicas de 2024-2026 avaliadas e o que entrou

O modelo que a pesquisa atual usa (James Kettle, *HTTP/1.1 Must Die: The Desync
Endgame*, Black Hat USA 2025) já não fala em pares CL/TE, e sim em **V-H**
(*Visible→Hidden*) e **H-V**: um hop **vê** um cabeçalho que o outro **esconde**.
`cl.te`/`te.cl`/`te.te` são casos particulares disso, e é por isso que a matriz
desta ferramenta é toda "a mesma frase dita de dois jeitos".

- **Chunk-extension (CVE-2025-55315)** — *entrou* (`chunk-ext`). É a única das
  novas que se prova pelo auto-envenenamento sem falso positivo: carrega os dois
  cabeçalhos, então o servidor único correto a recusa com 400.
- **TE.0** (quebrou vários CDNs em 2024) — *avaliada e não incluída*. Como sonda
  de auto-envenenamento ela é **indistinguível de pipelining** contra um servidor
  correto (o prefixo depois de um `0\r\n\r\n` válido é uma requisição em fila,
  não uma dessincronia), e confirmá-la seria exatamente o falso positivo que esta
  casa recusa. Ela depende de um *early-response gadget* específico do alvo, que a
  ferramenta não descobre sozinha.
- **Expect: 100-continue (vanilla e ofuscado, CVE-2025-32094)** — *avaliada e não
  incluída*. O `100 Continue` é uma resposta interina 1xx: o leitor a conta como
  uma resposta a mais e a contagem "duas requisições, duas respostas" — que é o
  coração da prova — deixa de valer. Adicioná-la exigiria um leitor que descartasse
  1xx e um teste de regressão contra ela; ficou registrado como o próximo passo.
- **Client-side / browser-powered desync** — fora de escopo: é do `navprobe`
  (precisa de navegador), não de um cliente de socket.

## Contrato `-json`

Primeira linha `begin`, última **sempre** `end` (com `ok`, `count`, `dur_ms`, e
`err` quando falhou). Eventos no meio: `controle`, `variante` (uma por sonda,
com `veredito`, `mesmo_socket`, `status_1`, `status_2`, `ms`), `tempo`,
`finding` (`desync-confirmado` crit, `desync-indicio` med, `desync-tempo-indicio`
low, `desync-borda-fecha` info, `desync-fila-envenenada` crit) e `log`. Campo
que não foi medido fica **fora** do evento — nunca vira `""` nem `0`. Detalhes
do vocabulário em [`../EVENTOS.md`](../EVENTOS.md).

## O laboratório

[`labs/lab-prog-desync/`](../../labs/lab-prog-desync/) sobe os dois pares que
discordam (CL.TE e TE.CL), o par corrigido, e imprime no log o que **cada hop
contou** — que é a maneira mais direta de ver a falha acontecer.

```bash
cd labs/lab-prog-desync && docker compose up -d --build   # ou ./subir.sh, sem Docker
desync -u http://127.0.0.1:18080/ -var cl.te -c 1 -rate 0   # confirma
desync -u http://127.0.0.1:18081/ -http1 -todas -c 1 -rate 0 # não acha nada
```
