# sstiprobe — injeção de template no servidor (SSTI), provada por uma conta

SSTI é o caminho mais curto de "campo de texto" até RCE em aplicação moderna
(`WSTG-INPV-18`), e o catálogo não tinha nada: o [`rceprobe`](../rceprobe/)
procura separador de shell, e `{{7*7}}` não tem separador nenhum. Um alvo que
renderiza template devolve `49` com o parâmetro perfeitamente "sanitizado"
contra `;`, `|` e crase.

```bash
sstiprobe -u "http://alvo.lab/perfil?nome=joao" -inj query:nome

sstiprobe -u http://alvo.lab/api/render -d '{"tpl":"oi"}' \
          -H "Content-Type: application/json" -inj body:tpl

# segunda ordem: grava aqui, renderiza lá
sstiprobe -u http://alvo.lab/perfil -d "nome=joao" -inj body:nome \
          -verificar http://alvo.lab/perfil/joao
```

## A prova é uma conta com fatores sorteados

`{{7*7}}` virando `49` é o exemplo de todo tutorial e é um oráculo ruim: `49`
aparece sozinho em preço, contador e id de qualquer página. Aqui os dois fatores
são sorteados a cada execução e o resultado é lido **entre marcadores**:

```
enviado : zk3f9ab{{1234*5678}}qm2p8xy
voltou  : zk3f9ab7006652qm2p8xy
```

O produto tem sete ou oito dígitos, não estava no que foi enviado, e está entre
dois tokens que só existem nesta execução. Não há coincidência possível.

**Eco não é avaliação.** Um alvo que devolve `zk3f9ab{{1234*5678}}qm2p8xy`
intacto está refletindo, e refletir não é SSTI — mas também não é nada: a
ferramenta conta os ecos e, ao concluir "nada confirmado", diz *"o alvo refletiu
o payload N vezes sem avaliá-lo — pode ser XSS, veja o [`xssprobe`](../xssprobe/)"*.
Sem essa contagem, "não renderiza template" e "não testei" sairiam iguais.

## As sintaxes, e por que o nome do motor é honesto

| sintaxe | motores |
|---|---|
| `{{…}}` | Jinja2, Twig, Nunjucks, Liquid |
| `${…}` | Freemarker, JSP EL, Thymeleaf, Angular |
| `#{…}` | Thymeleaf, Spring EL |
| `*{…}` | Thymeleaf (seletor) |
| `<%= … %>` | ERB (Ruby) |
| `{…}` | Smarty, Handlebars antigo |
| `@(…)` | Razor / ASP.NET |
| `${{…}}` | Jinja2 dentro de string |
| `@{…}` | Pebble, Mako |
| `#set($x=…)$x` | Velocity |
| `[[${…}]]` | Thymeleaf (inline) |

> **Fora do modelo aritmético:** Go `text/template` e Handlebars não avaliam
> `{{7*7}}` (não têm aritmética infixa), então a prova por conta não os pega.
> Detectá-los exige oráculo próprio (`{{.}}`/erro de helper) e fica como candidato.

Uma sintaxe casa com **vários** motores, e escolher um deles no relatório
mandaria o operador atrás do payload errado — por isso o nome do achado lista
todos os candidatos daquela sintaxe.

Quando dá para desempatar, a ferramenta desempata — **depois** da confirmação,
com uma requisição a mais:

```
{{7*'7'}}  →  7777777   Jinja2 (Python multiplica string por inteiro)
{{7*'7'}}  →  49        Twig / Nunjucks (coerção numérica)
```

## O achado é do PONTO, não da sintaxe

Um ponto que avalia `{{…}}` avalia `${{…}}` também — o `$` fica literal e o
`{{…}}` é renderizado. Reportar as duas duplicaria o mesmo fato, então o
resultado é deduplicado por ponto.

## Não escala, imprime a escalada

Confirmada a avaliação, a ferramenta **imprime** o caminho de exploração daquele
motor e para:

```
SSTI CONFIRMADO em query:nome
  motor   : Jinja2 / Twig / Nunjucks / Liquid ({{…}})
  qual    : Jinja2 (Python): multiplicou a string (7*'7' devolveu "7777777")
  payload : {{1234*5678}}
  prova   : a expressão virou "7006652" (1234*5678) — a conta não estava no que foi enviado
  escalada: Jinja2: {{cycler.__init__.__globals__.os.popen('id').read()}} · …
            (impressa, NÃO disparada: avaliar expressão ≠ executar comando)
```

Quem dispara `popen('id')` num alvo de terceiro é quem opera. A distância entre
"o template avalia expressão" e "eu executei comando" é a distância entre um
relatório aceito e um incidente.

Pela mesma razão a severidade é **`high`, não `crit`**: o que está provado é a
avaliação. A escalada até RCE depende do motor, da sandbox e da versão, e chamar
de crítico o que ainda não se executou é o tipo de inflação que faz um relatório
inteiro perder peso.

## Segunda ordem (`-verificar`)

O caso real mais comum não é o parâmetro que volta na mesma resposta: é o **nome
do perfil** que aparece no template do e-mail, o **assunto** que entra na fatura,
o **campo de endereço** que o PDF renderiza. `-verificar <url>` faz a segunda
leitura no lugar onde o valor é renderizado.

## Ritmo (`-rate`)

`-t` limita quantas requisições estão voando; `-rate` limita quantas saem por
segundo — é o que honra o "max N req/s" do escopo de um programa de bug bounty.
`429`/`503` freiam sozinhos, respeitando `Retry-After`, e o `end` do NDJSON leva
`rate_limited`: **429 não é "não vulnerável", é "não testei"**.

## O que ela não faz

- **Não escala** — ver acima.
- **Não afirma o motor quando a sintaxe é ambígua.**
- **Não confunde eco com avaliação.**
- **Não decide onde testar** — o ponto é declarado em `-inj`, como no
  [`lfiprobe`](../lfiprobe/), no [`rceprobe`](../rceprobe/) e no
  [`xssprobe`](../xssprobe/).
- **Não conclui que a aplicação é segura**: quando nada avalia, ela diz que
  *estes pontos não renderizam template*.

## Eventos (`-json`)

Segue o [`../EVENTOS.md`](../EVENTOS.md): `begin`, `ponto` (no `-listar`),
`finding` (`ssti-confirmada`, sev `high`, com o motor, a prova e a escalada em
`detail`) e `end` — com `rate_limited` quando o alvo freou.

## Verificação

`go test` cobre, sem rede: que a leitura só acontece **entre os marcadores** (o
mesmo número solto na página não conta); que eco de payload não é avaliação e que
o resultado da conta não é eco; que os fatores sorteados têm quatro dígitos e o
produto tem sete ou mais; e que **toda** sintaxe do catálogo monta um payload
válido, com a conta, os dois marcadores e um caminho de escalada preenchido — um
molde escrito errado sairia mandando `%!s(MISSING)` contra o alvo.

Ponta a ponta contra `httptest`: um alvo com um Jinja de mentira (tem de achar,
pela sintaxe `{{…}}`), um alvo que **reflete sem avaliar** (não pode virar
achado, e o eco tem de ser contado) e um alvo inerte (nem achado nem eco).
