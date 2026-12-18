# authzprobe — controle de acesso quebrado: IDOR/BOLA e acesso sem autenticação

Esta era a lacuna mais cara do catálogo. Controle de acesso quebrado é **A01 do
OWASP Top 10**, é a família `WSTG-ATHZ` inteira, e nos dados do HackerOne é a
categoria que mais cresce enquanto XSS cai — justamente porque **ela não se acha
com payload**.

Não há caractere mágico. `GET /api/nota/1043` é uma requisição perfeitamente bem
formada; o que decide se ela é uma falha é **quem a mandou**.

```bash
# A) um recurso, várias identidades
authzprobe -u https://api.alvo.lab/nota/1043 \
           -dono "Authorization: Bearer TOKEN_DE_QUEM_E_DONO" \
           -como "Authorization: Bearer TOKEN_DE_OUTRO_USUARIO"

# B) enumerar identificadores com a credencial de outro usuário
authzprobe -u "https://api.alvo.lab/nota/FUZZ" -ids 1000-1100 \
           -como "Authorization: Bearer TOKEN_B" -seu 1007
```

## O método, e por que ele tem três partes

```
mesma requisição  +  identidade diferente  +  comparação com um controle
```

As três são necessárias. Sem a identidade diferente não há teste. Sem o
**controle**, "veio 200" não significa nada — a aplicação devolve 200 com página
de erro o tempo todo, e é assim que uma varredura de IDOR produz cem
"confirmados" que são a mesma tela de "carregando…".

## Modo A — um recurso, várias identidades

Três requisições ao mesmo recurso: com a credencial do **dono**, com a de
**outro usuário** e **sem credencial**.

```
dono     : 200 (612 bytes)
anônimo  : 401 (28 bytes)
outro    : 200 (612 bytes)

IDOR: outra identidade leu o recurso de um terceiro
```

Antes de qualquer conclusão, o oráculo: se **dono e anônimo respondem igual**, o
recurso é público e a varredura para —

```
PARANDO: o recurso responde IGUAL para o dono e para quem não manda credencial.
Ele é público — não há controle de acesso aqui para estar quebrado.
```

Sem esse freio, a ferramenta reportaria IDOR em toda página de documentação.

O relatório distingue **quão forte** é a prova: corpo byte a byte idêntico ao do
dono é a **mesma página**; só o tamanho casando ainda pode ser duas telas de erro
do mesmo template, e as duas coisas não podem sair com a mesma redação.

## Modo B — enumerar identificadores

`FUZZ` na URL ou no corpo (a mesma convenção do [`dirfuzz`](../dirfuzz/) e do
[`vhostfuzz`](../vhostfuzz/)), com `-ids 1000-1100` ou `-w lista.txt`.

Duas medições antes de começar:

| medição | o que ela responde |
|---|---|
| **base** — um identificador que com certeza não existe | como é um "não". É o "404 falso" do dirfuzz: sem ela, uma aplicação que devolve 200 com *"não encontrado"* no corpo faria a lista inteira parecer acessível |
| **controle** — `-seu <id da própria conta de `-como`>` | como é um **"sim"**. É o que separa IDOR de enumeração |

E o controle também tem seu freio: se o `-seu` responder igual a um inexistente,
a varredura para — ou o `-seu` está errado, ou `-como` não tem acesso nem ao
próprio recurso, e de um jeito ou de outro não há como reconhecer um "sim".

### Três resultados, três significados

| saída | quando | sev |
|---|---|---|
| `idor-confirmada` | a resposta casa com o **controle positivo** e o corpo é diferente dele | `high` |
| `idor-candidata` | 2xx diferente da base, mas sem `-seu` para comparar — **ou** corpo byte a byte idêntico ao do próprio recurso (template genérico, não dado de terceiro) | `med` |
| `id-enumeravel` | difere da base sem devolver 2xx — tipicamente **403 contra 404** | `low` |

A última **não é IDOR**, e chamá-la de IDOR seria inflar. Mas é metade do
caminho: o alvo confirma *quais* objetos existem antes de negar o acesso, e com
essa lista o próximo teste tem alvo.

## Só lê

`-m` aceita `GET`, `HEAD`, `OPTIONS` e `POST`. `PUT`, `PATCH` e `DELETE` são
recusados com motivo: provar controle de acesso quebrado com `DELETE` contra um
alvo de terceiro **apaga dado real**, e o que se prova com leitura já é achado.
Quem precisa do `PUT` roda à mão, sabendo o que faz.

Pela mesma lógica, uma faixa `-ids` maior que 100 mil é recusada em vez de
executada: alguém digitou um zero a mais, e a ferramenta não vai descobrir isso
no meio de dez milhões de requisições.

## Ritmo (`-rate`)

Teto de requisições por segundo, com `429`/`503` freando sozinhos e respeitando
`Retry-After`. Aqui ele importa mais que nas outras: uma enumeração de mil
identificadores contra uma API de produção é exatamente o que dispara o alerta do
outro lado. E resposta freada não conta como recusa — o `end` do NDJSON leva
`rate_limited`, e a saída de texto avisa.

## O que ela não faz

- **Não descobre identificadores.** Quem sabe que a nota do usuário B é a 1043 é
  quem operou a aplicação. Para achar endpoints, [`dirfuzz`](../dirfuzz/).
- **Não escreve.** Ver acima.
- **Não conclui nada quando o oráculo é inconclusivo** — ela para e diz por quê,
  em vez de produzir achado a partir de uma medição que não distingue nada.
- **Não generaliza de um endpoint para a aplicação.** Controle de acesso se
  quebra por endpoint: um `/api/nota/1043` protegido convive com um
  `/api/nota/1043/pdf` aberto, e a ferramenta diz isso ao terminar sem achado.

## Eventos (`-json`)

Segue o [`../EVENTOS.md`](../EVENTOS.md): `begin`, `finding`
(`idor-confirmada` high, `idor-candidata` med, `acesso-sem-autenticacao` crit,
`id-enumeravel` low), `log` (oráculo inconclusivo) e `end` — com `rate_limited`
quando o alvo freou.

## Verificação

`go test` cobre, sem rede: a régua de comparação (margem para CSRF/timestamp,
diferença grande não passa, status diferente nunca passa, margem mínima para
resposta pequena); a leitura da lista de ids, com recusa de faixa inválida,
invertida e absurda; a troca do marcador.

Contra `httptest`, com dois alvos que só diferem numa linha (protegido ×
vazado): o modo A acha o IDOR **e** confirma que os corpos são o mesmo recurso;
o modo A **não** acusa quando o 403 chega; o modo A recusa rodar sem `-dono`;
recurso público faz a varredura parar em vez de reportar; o modo B distingue
403-de-existente de 404-de-inexistente (senão a enumeração passaria batida) e,
no alvo vazado, casa a nota de terceiro com o controle **e** verifica que o corpo
é diferente do próprio recurso — que é o que separa dado de terceiro de template
genérico.
