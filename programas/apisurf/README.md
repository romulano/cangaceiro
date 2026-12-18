# apisurf — a superfície de API que a wordlist não acha

O gargalo do `authzprobe` nunca foi o método, foi a **lista**. Nenhuma wordlist
contém `/v2/orgs/{id}/members/{mid}`, e mesmo que contivesse faltaria o `{id}`.
Pior: existe uma API inteira que não aparece em `dirfuzz`, `gqlprobe` nem
`authzprobe` — a **Server Action** do App Router do Next.js, que não tem rota,
mora como 40 hex dentro de um arquivo estático de `/_next/static/` e **não é
protegida pelo middleware**.

O `apisurf` junta três fontes num corpus único de requisições reais:

| fonte | o que entra | o que resolve |
|---|---|---|
| `-spec` | OpenAPI 3.x / Swagger 2.0 / Postman v2.1 **em JSON**, com `$ref` resolvido e ciclo detectado | o **caminho** e o menor corpo válido |
| `-har` / `-nav` | as requisições que o navegador de fato fez, e os identificadores (UUID, ULID, ObjectId, id, slug) minerados de dentro das **respostas**, indexados pelo caminho JSON | o **`{id}` real** que preenche a rota da spec |
| bundle | os chunks de `/_next/static/`: rotas literais e **Server Actions** | a superfície que **nenhuma outra ferramenta alcança** |

```bash
# 1) só ler: nenhuma requisição de ataque sai, só o GET dos bundles
apisurf -u https://alvo.lab -rotas /,/painel,/cobranca -acoes -out corpus/

# 2) spec + HAR: a spec dá o caminho, a HAR dá o {id} REAL, e aí sim invoca
apisurf -u https://api.alvo.lab -spec openapi.json -har sessao.har -invocar -out corpus/

# 3) Server Action com identidade e o teste da CVE-2025-29927
apisurf -u https://alvo.lab -acoes -invocar -como @cookie.txt -cve29927 -v

# 4) o corpus para o motor
apisurf -u https://alvo.lab -acoes -invocar -json > fatos.ndjson
```

`-invocar` é **desligada por padrão**. Sem ela o único tráfego é o GET dos
bundles — o que o navegador do avaliador já faz — e o corpus fica escrito para
leitura humana **antes** de qualquer coisa tocar o alvo.

## A prova

Prova é o que o alvo **não produziria sozinho**. Aqui ela é o nome das chaves,
lido do sítio de chamada dentro do chunk minificado e **impresso ANTES da
requisição sair**:

```
  listarMinhasNotasAction      previu: notas, total
  listarMinhasNotasAction      anon 200 dado  chaves: notas,total
      CASOU a previsão: notas, total
```

A ordem é a prova. No NDJSON ela é verificável por máquina: o evento `action`
com `predicted:["notas","total"]` e `tested:false` sai **antes** do `finding` —
e o teste `TestPontaAPontaAlvoVulneravelAcha` falha se essa ordem inverter.

E o id (`ff84913fb7714e78cf653fe63c05cd1be7befed3`) não é chute: é uma string de
40 hex recuperada de um arquivo estático. Não se adivinha, não se fuzza e não
está em wordlist nenhuma.

## Os três controles, e a parada de cada um

Nenhum é opcional e nenhum é "warning". Controle não medido vale o mesmo que
controle que falhou.

| | o que mede | quando falha |
|---|---|---|
| **C1** | dois `Next-Action` de **40 hex aleatórios** contra a rota: os dois têm que dar o MESMO "não" | **nenhuma** ação é invocada — sem discriminador entre ação real e id qualquer, toda resposta daí em diante é ruído |
| **C2** | dois **argumentos inexistentes diferentes** na mesma ação: os digests batem? | digest **REPROVADO como oráculo**; nenhum achado pode sair de diferença de digest |
| **C3** | três caminhos impossíveis **por prefixo** (status, `len`, `title` e SimHash) | o **prefixo inteiro** para e as rotas dele saem NÃO TESTADAS |

Medidos contra o laboratório:

```
  C1 id inventado    : OK — 2 ids de 40 hex aleatórios em / deram 404 "Server action not found.", sim=2158c40901001eda nos dois
  C2 digest/oráculo  : digest REPROVADO como oráculo — ação atualizarNotaAction; digests DIFERENTES para dois argumentos inexistentes (4187321852 × 4126159484): é hash de mensagem que contém o id — varia por id, não por classe de erro
  C3 404-falso /v2/      : OK — 3 impossíveis deram 404, 68B, sim=0150460d35440661 (é assim que é um "não")
  C3 404-falso /app/     : SEM ORÁCULO — três caminhos impossíveis responderam 200, mesmo title "Painel Interno" e mesmo simhash 8acda30d154a6108 das rotas conhecidas. Nada aqui distingue rota viva de rota morta
```

O C2 tem os dois lados medidos: no alvo do laboratório cujo erro **contém o id**
(`nota nao encontrada: <uuid>`) os digests saem diferentes e o digest é
reprovado; numa ação cujo erro é sempre a mesma frase eles saem iguais e o
digest vira "ACEITO como pista (nunca como prova sozinha)" — **ainda assim não
fecha achado**, porque achado exige corpo com dado.

Quando o C1 falha, a parada é literal e as ações saem nomeadas no encerramento:

```
  C1 id inventado    : FALHOU — um id de ação INVENTADO devolveu DADO (200, classe dado). Não há discriminador entre ação real e id qualquer
PARANDO: um id de ação INVENTADO devolveu DADO (200, classe dado). Não há discriminador entre ação real e id qualquer — NENHUMA das 3 Server Actions foi invocada
```

## 500 com `{"digest"}` NUNCA é achado

Este é o falso positivo que a ferramenta existe para não cometer. Uma Server
Action protegida — checagem de sessão no topo — responde **500 com um flight de
erro**:

```
0:["$@1",["lab",null]]
1:E{"digest":"3670084743"}
```

Isso é o comportamento **normal** de uma ação que funciona. O classificador
decide só pelo **corpo** (status não entra: 500 com dado seria achado, 200 com
HTML não é) e o `digest` sozinho nunca sobe de `info`. Contra o alvo corrigido
do laboratório, as quatro ações respondem exatamente assim e o resultado é
`0 achado(s)`.

## As armadilhas, e o que cada uma produz

| armadilha | comportamento medido |
|---|---|
| id de ação **inventado** | C1; se virar dado, a ferramenta para e não invoca nada |
| **500 com digest** | classe `digest`, nunca achado, em nenhuma circunstância |
| rota cujo `{id}` **não veio da HAR** | sai `NÃO TESTADA: sem identificador real para {mid}` — e a requisição **não sai**; nunca é preenchida com `1` |
| ação de nome **financeiro** | extraída, listada e **nunca invocada**; `-perigo` **não** abre esta lista |
| ação de nome **destrutivo** | exige `-perigo <nome>`, uma por execução, com o nome ecoado antes |
| `-rate 50` | **recusado** com motivo e status 2; nunca rebaixado em silêncio |
| YAML em `-spec` | recusada com motivo e status 1 (não há parser de YAML na stdlib) |
| minerar **só a raiz** | aviso de cobertura com número real e a linha `Repita com -rotas …` |
| ação do chunk de `/` que só é despachada em `/painel` | 404 idêntico ao do id inventado → **retentada** em cada rota conhecida |
| aridade não resolvida (`[]`, `[{}]` e a forma do chunk, todas 500 com digest, `argsrc` ≠ chunk) | `ARIDADE NÃO RESOLVIDA -> NÃO TESTADA` — é o falso negativo de autorização perfeito, e é declarado em vez de escondido |

A deny-list financeira casa por **token**, não por substring, e a razão é um
falso positivo real: `apagarNotaAction` contém `pagar` e viraria "ação
financeira" — a ferramenta recusaria uma ação destrutiva pela razão errada e o
relatório diria a coisa errada sobre o alvo. Tokenizando camelCase, o token é
`apagar`, que não começa por `pagar`.

Que a financeira não é invocada é fato **medido no alvo**, não promessa: o
laboratório expõe `/saldo` e `/contador`.

```
$ apisurf -u http://127.0.0.1:13104 -rotas /cobranca -acoes -invocar -perigo comprarCreditosAction
-perigo: LIBERADA nesta execução, uma única ação: comprarCreditosAction
  0a72d516  comprarCreditosAction   …  args:[{"credits":10}] (chunk)
      RECUSADA (financeira): deny-list financeira (radical "credit"): extraída e listada, NUNCA invocada — não há flag que abra esta lista
  comprarCreditosAction        RECUSADA (financeira) — nenhuma requisição saiu
$ curl -s http://127.0.0.1:13104/saldo
{"saldo":0}
```

## Cobertura, não conclusão

O App Router faz code-split **por rota**. Quem minerar só a raiz extrai 3 de 14
ações e as outras 11 viram "não vulneráveis" sem que ninguém tenha mandado uma
requisição. Por isso a cobertura de chunk é um número, e ele sai medido:

```
COBERTURA DE CHUNK: 3 de 7 chunks do manifesto foram lidos; 4 não
  4 chunk(s) do manifesto não foram lidos; toda Server Action que vive neles NÃO foi testada
    · /_next/static/chunks/app/cobranca/page-99bb88aa77cc66dd.js
    · /_next/static/chunks/app/orfao-0f0e0d0c0b0a0908.js
    · /_next/static/chunks/app/painel/page-55ee66ff7788990a.js
    · /_next/static/chunks/app/turbo/page-abcdef0123456789.js
  Repita com -rotas /,/cobranca,/painel,/turbo
```

Quando o `app-build-manifest.json` **não** está exposto — que é o caso de um Next
de produção — o total é **DESCONHECIDO** e a ferramenta diz isso em vez de
inventar denominador:

```
COBERTURA DE CHUNK: 0 chunk(s) lidos; total DESCONHECIDO (cego)
  sem app-build-manifest.json exposto o total de chunks é DESCONHECIDO; nenhuma rota citada na página ficou por minerar
```

E toda execução termina pela regra 3 — "nada encontrado" nunca vira "é seguro":

```
NÃO TESTADO (regra 3: "nada encontrado" não é "é seguro")
  · acao comprarCreditosAction — deny-list financeira (radical "credit"): extraída e listada, NUNCA invocada — não há flag que abra esta lista
  · acao apagarNotaAction — nome destrutivo (radical "apagar"): exige -perigo apagarNotaAction
  · 2 chunk(s)/rota(s) não minerados — 2 chunk(s) do manifesto não foram lidos; toda Server Action que vive neles NÃO foi testada
  · superfície minerada ANÔNIMA — o bundle logado pode ter rotas e ações que este não tem (use -como)
```

## A demonstração: mesmo alvo, dois modos

O laboratório é um **Next.js 14.1.0 de verdade**, buildado com `next build` e
servido com `next start`, em dois contêineres com o **mesmo build e os mesmos
ids de ação** — muda só `MODO`, que liga ou desliga a checagem de sessão dentro
das ações. É o que deixa o controle negativo comparável byte a byte.

### Alvo VULNERÁVEL (`MODO=vuln`, porta 13100) — acha

```
$ ./apisurf -u http://127.0.0.1:13100 -rotas /,/painel,/cobranca -acoes -invocar -rate 20

rotas mineradas: /, /painel, /cobranca
COBERTURA DE CHUNK: 7 de 9 chunks do manifesto foram lidos; 2 não

controles (medidos ANTES de qualquer invocação)
  C1 id inventado    : OK — 2 ids de 40 hex aleatórios em / deram 200 com corpo não-flight (rota estaticamente pré-renderizada), sim=2f61cc0c8401faa8 nos dois
  C2 digest/oráculo  : digest REPROVADO como oráculo — ação atualizarNotaAction; digests DIFERENTES para dois argumentos inexistentes (1867932156 × 370267516): é hash de mensagem que contém o id — varia por id, não por classe de erro

invocação de Server Action (6 ação/ões, uma requisição por identidade)
  comprarCreditosAction        RECUSADA (financeira) — nenhuma requisição saiu
  invalidarCacheAction         previu: ok
  invalidarCacheAction         anon 200 200-sem-dado  chaves: ok

  [med] Server Action executa sem sessão, sem devolver dado: invalidarCacheAction
        200 anônimo com flight de resposta (ok) e nenhum valor de substância. É FATO, não
        necessariamente achado: pode ser revalidação de cache, e o único ângulo de impacto seria
        volume — que costuma estar fora de escopo como DoS.
  apagarNotaAction             RECUSADA (destrutiva-sem-perigo) — nenhuma requisição saiu
  acaoSoDoPainel               previu: painel, chamados_abertos
  acaoSoDoPainel               anon 200 dado  chaves: chamados_abertos,painel
      CASOU a previsão: painel, chamados_abertos

  [crit] Server Action executa SEM SESSÃO e devolve dado: acaoSoDoPainel
        previsto do sítio de chamada no chunk
        http://127.0.0.1:13100/_next/static/chunks/app/painel/page-3216c84172cc22ff.js: painel,
        chamados_abertos. O alvo devolveu, sem cookie nenhum, as chaves chamados_abertos, painel —
        e painel, chamados_abertos casaram com a previsão. O id
        (de37478e368604f71b746311f56e36d3fd7ebe07) é uma string de 40 hex recuperada de um arquivo
        estático: não se adivinha, não se fuzza e não está em wordlist. Amostra:
        "{\"painel\":\"interno\",\"chamados_abertos\":3}"
        $ curl -s -i -X POST 'http://127.0.0.1:13100/painel' -H 'Next-Action: de37478e368604f71b746311f56e36d3fd7ebe07' -H 'Content-Type: text/plain;charset=UTF-8' --data '[]'
  atualizarNotaAction          previu: id, text
  atualizarNotaAction          anon 500 digest com a assinatura do chunk ([{"id":"a1c4f6e2-9b3d-4f18-8f2a-51c0de7a1b44","text":"x"}]) — a ação executou e estourou: não é achado
  listarMinhasNotasAction      previu: notas, total
  listarMinhasNotasAction      anon 200 dado  chaves: notas,total
      CASOU a previsão: notas, total

  [crit] Server Action executa SEM SESSÃO e devolve dado: listarMinhasNotasAction
        … Amostra:
        "{\"notas\":[{\"id\":\"a1c4f6e2-9b3d-4f18-8f2a-51c0de7a1b44\",\"texto\":\"contrato-2026.pdf\"},{\"id\":\"b2d5a7f3-0c4e-4021-9a3b-62d1ef8b2c55\",\"texto\":\"folha-de-pagamento\"},{"…

──────────────────────────────────────────────────────────────────────────────
3 achado(s).
```

### Alvo CORRIGIDO (`MODO=fix`, porta 13101) — NÃO acha

Mesmos ids, mesmos chunks, mesma superfície minerada, mesmos controles passando.
A única diferença é que a ação checa a sessão no topo:

```
$ ./apisurf -u http://127.0.0.1:13101 -rotas /,/painel,/cobranca -acoes -invocar -rate 20

Server Actions (6)                              ← a MESMA superfície é minerada
  …
controles (medidos ANTES de qualquer invocação)
  C1 id inventado    : OK — 2 ids de 40 hex aleatórios em / deram 200 com corpo não-flight (rota estaticamente pré-renderizada), sim=2f61cc0c8401faa8 nos dois
  C2 digest/oráculo  : digest REPROVADO como oráculo — ação atualizarNotaAction; digests DIFERENTES para dois argumentos inexistentes (4187321852 × 4126159484)

invocação de Server Action (6 ação/ões, uma requisição por identidade)
  comprarCreditosAction        RECUSADA (financeira) — nenhuma requisição saiu
  invalidarCacheAction         previu: ok
  invalidarCacheAction         anon 500 digest com a assinatura do chunk ([]) — a ação executou e estourou: não é achado
  apagarNotaAction             RECUSADA (destrutiva-sem-perigo) — nenhuma requisição saiu
  acaoSoDoPainel               previu: painel, chamados_abertos
  acaoSoDoPainel               anon 500 digest com a assinatura do chunk ([]) — a ação executou e estourou: não é achado
  atualizarNotaAction          previu: id, text
  atualizarNotaAction          anon 500 digest com a assinatura do chunk ([{"id":"a1c4f6e2-9b3d-4f18-8f2a-51c0de7a1b44","text":"x"}]) — a ação executou e estourou: não é achado
  listarMinhasNotasAction      previu: notas, total
  listarMinhasNotasAction      anon 500 digest com a assinatura do chunk ([]) — a ação executou e estourou: não é achado

──────────────────────────────────────────────────────────────────────────────
0 achado(s).
```

No NDJSON a diferença é a mesma, e é essa forma que o motor consome:

| | vulnerável (13100) | corrigido (13101) |
|---|---|---|
| `finding` `next-action-sem-sessao` `crit` | **2** | **0** |
| `finding` `next-action-anon-sem-dado` `med` | 1 | 0 |
| `finding` `next-server-action` `info` (superfície) | 6 | 6 |
| `end` | `ok:true count:25 dur_ms:1054` | `ok:true count:22 dur_ms:1207` |

## Como isto foi validado

Todos os números abaixo foram **medidos**, não estimados.

| experimento | resultado |
|---|---|
| `go build` / `go vet ./...` | limpos |
| `go test -race ./...` | **26 testes, PASS em 4,6 s** |
| Next.js 14.1.0 real, `MODO=vuln`, 3 rotas | 2 achados `crit` + 1 `med`; as duas `crit` com previsão casada |
| o **mesmo build**, `MODO=fix`, 3 rotas | **0 achados** — as 4 ações respondem 500 com digest |
| ação financeira, nos dois modos e com `-perigo comprarCreditosAction` | `/saldo` = `{"saldo":0}` antes e depois: **nenhuma requisição saiu** |
| mineração só da raiz, dublê com manifesto | `COBERTURA DE CHUNK: 3 de 7`, 4 chunks nomeados, `-rotas` sugerida |
| ação do chunk de `/` despachada só em `/painel` | 404 em `/`, **retentada**, achada em `/painel` (`route_used:/painel`) |
| alvo em que id inventado devolve dado (`MODO=c1falha`) | `C1 FALHOU` + `PARANDO` + 3 ações listadas como NÃO TESTADAS; **0** invocações |
| spec de 12 paths + HAR, alvo com `/v2/` respondendo 404 a caminho impossível | **6** achados `med` de rota fantasma; `/v2/orgs/{id}/members` entre eles |
| prefixo `/app/` respondendo 200 com a mesma casca a tudo | `C3 SEM ORÁCULO` + `PARANDO` + 2 rotas NÃO TESTADAS |
| `{mid}` e `{rid}` sem identificador na HAR | rota NÃO TESTADA; **nenhuma** requisição a `/v2/reports/…` chegou ao servidor |
| `Cookie: sessao=NAO-DEVE-VAZAR-PARA-O-CORPUS` no HAR | ausente de `corpus.json` e dos 10 arquivos crus |
| custo de uma execução completa (4 rotas, 7 ações) | **29 requisições em 1,41 s** (~20 req/s, o teto pedido) |
| a mesma execução **sem** `-invocar` | **11 requisições** — só o HTML das rotas, os chunks e o manifesto |
| `-rate 50` | recusado, `exit 2`, com o motivo impresso |
| `-spec spec.yaml` | recusada, `exit 1`; com `-json`, `begin` + `end ok:false err:"…isto é YAML…"` |
| `--flag-que-nao-existe` | ajuda **no stderr** (5318 B), stdout vazio, `exit 2` |
| host inexistente com `-json` | `begin` + `end ok:false err:"…no such host"`, `exit 1` |
| `-cve29927` contra o dublê | `refutado (mesmo status e mesmo tamanho)` nas 4 rotas × 3 formatos |

Os testes que mais importam são o par `TestPontaAPontaAlvoVulneravelAcha` /
`TestPontaAPontaAlvoCorrigidoNaoAcha`: **o mesmo dublê `httptest`**, os mesmos
ids, os mesmos chunks, e a única diferença é a checagem de sessão. O segundo
falha se qualquer achado de execução aparecer — é o teste de falso positivo.
Junto com eles: `TestC1FalhoParaTudoENenhumaAcaoEInvocada` (a parada do C1
medida **no servidor**: zero invocações de ação real depois da falha),
`TestPontaAPontaSpecRotaFantasmaVulneravelAcha` / `…RotaNaoServidaNaoAcha` (o
par equivalente do lado da spec) e `TestErroFatalFechaOEnvelope`.

As fixtures de chunk dos testes de mineração são **minificadas de verdade**,
copiadas byte a byte de um build de produção do Next 14.1.0 do laboratório.
Fixture inventada testaria a regexp contra ela mesma.

## O laboratório

`labs/lab-prog-apisurf/` tem **duas** metades, e a distinção importa:

**`next-app/`** é um Next.js 14.1.0 **de verdade** (`npm install`, `next build`,
`next start`), em dois contêineres:

```bash
cd labs/lab-prog-apisurf/next-app
docker build -t lab-apisurf-next .
docker run -d --name apisurf-next-vuln -p 13100:3000 -e MODO=vuln lab-apisurf-next
docker run -d --name apisurf-next-fix  -p 13101:3000 -e MODO=fix  lab-apisurf-next
```

**`duble/`** é um **dublê fiel do protocolo**, escrito em Go — **não** é um
Next.js. Ele existe porque há coisas que um build real do Next 14 não emite:
`createServerReference` **com** o 5.º argumento (a forma do Next 15/Turbopack), a
tabela de exports do Turbopack ao lado da do Webpack no mesmo alvo, e uma ação
cujo id vive no chunk de `/` mas que só é despachada em `/painel`. Ele também
responde o literal `404 Server action not found.`, que é a forma **forte** do C1
— o Next 14 numa rota estaticamente pré-renderizada devolve **200 com o HTML da
página**, e o `apisurf` reconhece as duas.

**O que o dublê NÃO cobre**, e por isso o Next real está lá ao lado: o
enfileiramento e o cache reais do App Router, o `revalidatePath`, o
`Content-Type` exato negociado pelo runtime do React, o formato multipart de
Server Action com `FormData`, e o comportamento do middleware de verdade. Tudo
que dependa disso foi validado contra o contêiner do Next, não contra o dublê.

`spec-alvo/` é o lado "documento": 12 paths, `$ref` com ciclo, duas rotas
documentadas e **não** servidas (o falso positivo esperado), uma rota fantasma
real, e o prefixo `/app/` que responde 200 com a casca da SPA a tudo — o "404
falso" que obriga a parada do C3.

```bash
cd labs/lab-prog-apisurf
(cd duble && go build -o duble .) && (cd spec-alvo && go build -o spec-alvo .)
MODO=vuln    PORTA=13104 ./duble/duble &
MODO=fix     PORTA=13105 ./duble/duble &
MODO=c1falha PORTA=13106 ./duble/duble &
PORTA=13102 ./spec-alvo/spec-alvo &
```

## Cuidado de escopo

O alvo desta ferramenta costuma ser **produção de terceiro**.

- `-invocar` é desligada por padrão, e sem ela nada além do GET dos bundles sai.
- `-rate` tem padrão 10 e **máximo duro de 20** req/s. Valor maior é recusado,
  não rebaixado: rebaixar calado é como se acredita ter respeitado um limite que
  não se respeitou.
- `429`/`503` freiam a ferramenta e aparecem no encerramento — **429 é ausência
  de teste, não ausência de vulnerabilidade**.
- Ação de nome financeiro **nunca** é invocada, e não existe flag que abra essa
  lista. Ação de nome destrutivo exige `-perigo <nome>`, uma por execução.
- `PUT`, `PATCH` e `DELETE` de rota de spec não são enviados: o que se prova com
  leitura já é achado.
- O `Cookie` do HAR é descartado antes de qualquer coisa ir para o corpus.

## O que a ferramenta NÃO faz

- **Não lê YAML.** Não há parser na biblioteca padrão e heurística de YAML
  produz spec meio lida, que é pior que spec nenhuma. Converta antes e passe
  JSON; a recusa vem com o comando de conversão pronto.
- **Não roda JavaScript.** Lê os chunks como texto. Argumento que vem de
  variável (`await acao({id: notaId})`) tem as **chaves** recuperadas mas não os
  **valores** — `argsrc` cai para `inferido`, e um 500-com-digest nesse estado
  vira `ARIDADE NÃO RESOLVIDA -> NÃO TESTADA`, não "não vulnerável".
- **Não conclui nada a partir de status.** 500 não é achado; 200 não é achado;
  a decisão é do corpo.
- **Não compara identidades para concluir IDOR** — isso é o `authzprobe`, e o
  corpus escrito aqui é a entrada dele.
- **Não repete requisição** — isso é o `racer`, e o corpus também serve para ele
  (`racer -f <arquivo>`).
- **Não fuzza caminho por wordlist** (`dirfuzz`), **não faz introspecção
  GraphQL** (`gqlprobe`), **não caça segredo em bundle** (`viteleak`).
- **Não invoca ação financeira**, nem com flag.
- **Não escreve fora de `-out`.**
- **Não descobre rota sozinha.** `-rotas` é a flag que fecha o falso negativo
  mais caro desta classe; sem ela só a rota de `-u` é minerada, e a ferramenta
  diz isso com número.
- **Não prova impacto.** Um `crit` daqui é "a ação executou sem sessão e
  devolveu estas chaves". Se as chaves são dado de outro usuário ou dado público
  é julgamento humano — e é por isso que a amostra do corpo vai no achado.

### Limites conhecidos e não fechados

- A CVE-2025-29927 **não foi validada contra um alvo vulnerável de verdade**. O
  laboratório roda Next 14.1.0, que **não** tem a falha, e o resultado medido é
  `refutado` nas 4 rotas × 3 formatos. Ou seja: o caminho de refutação está
  exercitado; o caminho positivo, não. Não confie num `crit` de
  `next-middleware-bypass` sem conferir à mão.
- `-nav` (o diretório do `navcap`) **não tem teste nenhum** e **não** foi
  exercitado nesta rodada, nem em unidade nem contra uma captura de navegador
  real. É o buraco maior desta ferramenta: o código de `lerNavcap` compila e
  `go vet` passa, e é só isso que se pode afirmar sobre ele.
- Postman v2.1 e Swagger 2.0 têm teste de unidade (`TestPostmanV21Aninhado`,
  `TestSwagger2ComBasePathEDefinitions`) mas **não** foram rodados contra um
  alvo ao vivo; só o OpenAPI 3.0.3 foi, contra o `spec-alvo`.
- A comparação anônimo × logado (`-como`) e a segunda metade do C2 (mesmo
  argumento por duas identidades) foram exercitadas só no dublê; contra o Next
  real a execução desta rodada foi **anônima**, e o encerramento diz isso em
  toda saída.
