# xssprobe — XSS provado pelo CONTEXTO da reflexão

Existe porque a lacuna era gritante: o catálogo tinha SQLi, LFI, RCE, SSRF,
upload e NoSQL, e **nada de XSS** — a classe mais reportada em programa de bug
bounty (HackerOne) e metade da `WSTG-INPV`.

O que se fazia à mão era colar `<script>alert(1)</script>` num parâmetro,
procurar `alert` na resposta e não saber o que concluir quando ele voltava como
`&lt;script&gt;`.

```bash
# onde dá para injetar
xssprobe -u "http://alvo.lab/busca?q=teste" -listar

# refletido
xssprobe -u "http://alvo.lab/busca?q=teste" -inj query:q

# armazenado: injeta no comentário, procura na página que o exibe
xssprobe -u http://alvo.lab/comentar -d "texto=oi&post=3" -inj body:texto \
         -verificar http://alvo.lab/post/3

# cego: planta o callback e vá olhar o oobcatch
xssprobe -u http://alvo.lab/contato -d "msg=oi" -inj body:msg -oob 10.8.0.5:8000

# DOM: sem tocar em parâmetro nenhum, lê o JS e aponta onde olhar
xssprobe -u http://alvo.lab/app -dom
```

## Refletir não é vulnerabilidade

```html
<p>você buscou por: zk3f9&#39;&#34;&lt;&gt;</p>   ← refletiu, e está escapado. Nada.
<input value="zk3f9'"><">                        ← a aspas voltou viva. É XSS.
<p>zk3f9'"<></p>                                 ← < e > vivos. É XSS.
```

A pergunta certa é composta:

1. **em que contexto** o valor caiu — corpo do HTML, atributo com aspas,
   atributo sem aspas, string de JavaScript, `href` de uma âncora, comentário;
2. **quais metacaracteres daquele contexto** voltaram literais.

Um `'` sobrevivente dentro de `value="…"` não serve para nada. O mesmo `'`
dentro de uma string de JavaScript encerra a string. Uma ferramenta que só
procura o payload na resposta não distingue os dois — e é assim que se produz um
relatório de XSS que o programa fecha como *informative*.

### A sonda é uma régua, não um payload

```
zk3f9ab'"<>/ qm2p8xy
└ marcador ┘└ régua ┘└ marcador ┘
```

Ela **não executa nada em lugar nenhum**. O que ela faz é voltar (ou não) com
cada metacaractere, e o par de marcadores delimita exatamente a região a ler.

Sem o marcador de fim, a única saída seria olhar N bytes depois do início — e
essa janela invade a página: em `<p>zk3f9&lt;&gt;</p>`, o próprio `</p>` doaria
`<`, `/` e `>`, e a ferramenta gritaria XSS num alvo que escapou tudo
corretamente. Quando o alvo **trunca** o valor, o marcador de fim some e a
resposta é *"a régua voltou truncada — confira à mão"*, não uma lista de
sobreviventes tirada do HTML da página.

### As regras de explorabilidade

| contexto | o que basta | PoC gerado |
|---|---|---|
| corpo do HTML / comentário | `<` **e** `>` | `<svg onload=alert(…)>` |
| atributo com aspas `"` ou `'` | **a aspas que o delimita** (não precisa de `<`) | `" onmouseover=alert(…) x="` |
| atributo sem aspas | um **espaço** ou `>` | ` onmouseover=alert(…)` |
| início de `href`/`src`/`action` | **nada** — `javascript:` é o vetor | `javascript:alert(…)` |
| string de JavaScript | a aspas da string, **ou** `</script>` inteiro | `"-alert(…)-"` |
| dentro de `<script>`, fora de string | nada — o valor já é código | `alert(…)` |

Duas dessas linhas são as que separam esta ferramenta de um grep:

- **`href` no começo do valor executa sem metacaractere nenhum.** Uma checagem
  por `<` perde esse XSS inteiro. E `href="/busca?q=<valor>"` — o valor no
  **meio** — não é URI: ali `javascript:` não vira esquema, e tratá-lo como URI
  inventaria um achado em toda página com link de paginação.
- **`</script>` encerra o bloco de dentro de uma string.** Com a aspas escapada e
  `<`, `/`, `>` vivos, ainda é XSS.

O PoC é **impresso, não disparado**: a ferramenta nunca manda `alert(1)`. Quem
dispara é quem opera, sabendo o que vai acontecer.

### Todas as reflexões, não a primeira

O mesmo parâmetro costuma aparecer três vezes na página — no `<title>` (inerte),
no `value` de um `<input>` (explorável) e num `data-`. Parar na primeira é o
jeito mais comum de concluir "escapado" sobre uma página que tem o valor vivo
trinta linhas abaixo. Reflexões com o mesmo contexto e os mesmos sobreviventes
são deduplicadas: dez linhas iguais de uma tabela são **um** achado.

## Armazenado (`-verificar`)

O eco de um XSS armazenado não está na resposta do POST: está na página que
exibe o que foi gravado. `-verificar <url>` faz a segunda leitura — sem ela,
todo XSS armazenado sairia como "não refletiu".

Ele sai como `xss-armazenada` com severidade **high**, contra `med` do
refletido: armazenado atinge quem só visitou a página, e persiste.

## Cego (`-oob`)

XSS cego não se confirma da máquina de quem testa. O payload vai parar num
painel administrativo e executa dias depois, no navegador de um funcionário.

`-oob 10.8.0.5:8000` planta três formas (tag nova, quebra de atributo, URI) com
um marcador único por ponto, e **não emite achado**: sai um `log` com o marcador,
para que a entrada do [`oobcatch`](../oobcatch/) do outro lado possa ser ligada a
este ponto. Emitir `finding` aqui seria afirmar uma execução que ninguém
observou.

## DOM (`-dom`)

DOM XSS acontece **depois** da resposta, no navegador: o servidor manda a mesma
página para todo mundo, e é o `location.hash` que vira `innerHTML` na máquina da
vítima. Nenhum oráculo de resposta HTTP alcança isso.

O que esta ferramenta faz é ler o JavaScript (inline e os `<script src>`) e
apontar o par **fonte → sink** — `location.*`, `document.URL`, `document.referrer`,
`window.name`, `postMessage`, `localStorage` de um lado; `innerHTML`,
`document.write`, `eval`, `setTimeout(string)`, `Function`, `.html()` do outro.
O resultado é `xss-dom-candidata` (sev `med`), **nunca confirmada**: quem
confirma é o [`navcap`](../navcap/), que dirige um navegador de verdade.

Duas decisões:

- **Fonte e sink na mesma linha.** "Este arquivo tem `location` e `innerHTML`" é
  uma frase verdadeira sobre quase todo JavaScript de produção — ou seja, não é
  informação. O preço é perder o fluxo que passa por uma variável em outra
  linha; é o preço certo, porque um falso positivo por arquivo destrói a
  confiança na lista inteira.
- **Bundle minificado é pulado e CONTADO.** Numa linha de 400 kB, "mesma linha"
  não significa mais "mesma expressão". Pular em silêncio faria "nada encontrado"
  descrever uma cobertura que não houve, então a ferramenta diz quantas linhas
  ficaram de fora e manda usar o fonte não minificado ou o navcap.

## Ritmo (`-rate`)

`-t` limita quantas requisições estão **voando**; `-rate` limita quantas **saem
por segundo**. Em bug bounty é o que honra o "max N req/s" do escopo. `429`/`503`
freiam a varredura sozinhos, respeitando `Retry-After`, e o `end` do NDJSON leva
`rate_limited` — porque **429 não é "não vulnerável", é "não testei"**.

## O que ela não faz

- **Não manda `alert(1)`.** O PoC é impresso.
- **Não confirma DOM XSS nem XSS cego.** Ver acima.
- **Não decide onde testar** — o ponto é declarado em `-inj`, como no
  [`lfiprobe`](../lfiprobe/) e no [`rceprobe`](../rceprobe/).
- **Não conclui que a aplicação é segura.** Quando a régua volta escapada, ela
  diz exatamente isto: *estes pontos escapam o que foi medido*.

## Eventos (`-json`)

Segue o [`../EVENTOS.md`](../EVENTOS.md): `begin`, `ponto` (no `-listar`),
`finding` (`xss-refletida` med, `xss-armazenada` high, `xss-dom-candidata` med),
`log` (payload cego plantado, linhas minificadas puladas) e `end` — com
`rate_limited` quando o alvo freou.

## Verificação

`go test` cobre, sem rede: os oito contextos de reflexão (corpo, atributo com
aspas duplas/simples/sem aspas, string de JS, código em JS, comentário, URI); que
`href` no **meio** não é URI; que `</script>` fechado não contamina o resto do
documento; que a leitura da régua **não rouba caracteres da página** (o caso que
produziria o falso positivo mais caro); que reflexão truncada é recusada em vez
de medida; e as regras de explorabilidade uma a uma — `'` inerte dentro de
`value="…"`, aspas inertes no corpo do HTML, URI executando sem metacaractere,
`</script>` de dentro da string.

Do DOM: fonte e sink na mesma linha viram achado, em linhas separadas não; bundle
minificado é pulado **e contado**; extração de scripts inline e `src`.

Ponta a ponta contra `httptest`: um alvo que escapa (não pode sair achado), um
alvo que reflete cru num atributo (tem de achar, com o contexto e o PoC certos) e
uma página com três reflexões em que só a **terceira** é explorável.
