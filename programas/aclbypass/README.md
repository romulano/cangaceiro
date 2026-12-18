# aclbypass — o 401/403 que só existe na borda

A ACL mora no `location` do nginx, na regra do gateway, no `antMatchers` do
Spring. A aplicação atrás dela nunca repete a checagem. Aí basta um byte a mais
no caminho — `/admin/painel/.`, `/admin%2fpainel`, `//admin/painel` — para a
requisição sair da regra que nega e cair no mesmo handler que serve o recurso.

Eixo complementar ao do `authzprobe`. Ele testa *mesma requisição, identidade
diferente*; aqui a identidade fica **congelada (ou ausente)** e o que se deforma
é a requisição: método, cabeçalho de confiança e o caminho escrito na
**request-line crua**.

```bash
# com o controle positivo (é o que transforma "candidata" em prova)
aclbypass -u https://app.alvo.com/admin/painel \
          -cred 'Cookie: session=eyJ1IjoxfQ.aB3x' -o evid/admin-painel

# sem credencial, mas com um trecho que só o painel emite
aclbypass -u http://10.10.11.42/api/user -marca '"role":"admin"' \
          -eixo verbo,confianca,path -rate 10 -json

# fase 2: combina os eixos que se moveram
aclbypass -u https://app.alvo.com/admin -cred 'Authorization: Bearer eyJ...' \
          -combo 2 -inj 'user=admin,ip=127.0.0.1'

# "minha mutação está mesmo indo?" — autoteste no loopback, não toca no alvo
aclbypass -u https://app.alvo.com/admin/painel -fio
```

## A prova não é "virou 200"

`200` é o que a página de erro customizada devolve. É o que o fallback da SPA
devolve para **qualquer** caminho. É o que um corpo vazio devolve. Nenhum dos
três entrega o recurso protegido, e os três já produziram relatório fechado como
*informative*.

A prova aqui é uma destas duas, nunca o status:

| prova | régua |
|---|---|
| `acl-bypass-corpo` (crit) | sha256 do corpo **idêntico** ao do controle autenticado |
| `acl-bypass-discriminante` (high) | o corpo traz o **discriminante**: um token que o alvo já provou três vezes que não emite para quem não está autorizado |

O discriminante é escolhido sozinho: o maior token de 8+ caracteres presente nas
**duas** leituras do controle com `-cred` e ausente dos **três** controles
negativos. As duas leituras não são zelo — são o filtro do token volátil. Um CSRF
de 32 hex satisfaz "está no autenticado e não está na negação" perfeitamente, e
reconhecer o bypass por ele seria reconhecer um número aleatório.

Sem `-cred` e sem `-marca` não existe corpo autoritativo, e **toda** linha 2xx sai
como `acl-bypass-candidata` (`med`), com o rodapé dizendo por quê.

## Os quatro controles

Todos são medidos **antes** de qualquer mutação, e cada um existe porque a falta
dele já produziu falso positivo:

| controle | o que é | o que ele mata |
|---|---|---|
| `nega-base` | a requisição intocada | se não for 401/403, não há ACL a contornar: a corrida **para** |
| `raiz` | `GET /` | a SPA que devolve o `index.html` para tudo |
| `negativo-nonce` | as **mesmas** mutações contra um irmão que não existe (`/admin/painel-9f3c1a2b`) | `try_files … /index.html`, catch-all de framework, 404 que responde 200 |
| `positivo-auth` | `-cred`, lido **duas** vezes | é dele que sai o discriminante |

O de nonce é o mais caro (dobra as requisições) e o que mais paga. Se mais de 60%
das mutações também devolverem 2xx no caminho inexistente, a ferramenta **para**:

```
PARANDO: 95 de 96 mutações também devolvem 2xx no caminho inexistente
/admin/painel-0a31a290 — este alvo responde 2xx para qualquer coisa. Qualquer
"bypass" daqui seria a página de fallback. Nada foi testado.
```

E quando o número é pequeno, as envenenadas saem em bloco, sem virar linha:

```
aclbypass: 3 mutação(ões) devolvem 2xx no caminho de nonce e foram DESCARTADAS
em bloco: hdr:X-Original-URL(raiz), hdr:X-Override-URL(raiz), hdr:X-Rewrite-URL(raiz)
```

Uma exceção, e ela é deliberada: o `TRACE` ecoa a requisição em **qualquer**
caminho, inclusive no irmão de nonce. Descartá-lo por isso apagaria o XST
justamente nos alvos em que o `TRACE` está ligado — que são todos os alvos em que
ele existe. A prova do XST não é conteúdo protegido, é o nonce de 16 hexadecimais
que **eu** sorteei voltando dentro de um `message/http`, e ela é avaliada antes do
descarte.

## A mutação pode nunca chegar ao fio

Este é o falso **negativo** desta classe, e ele é silencioso: você acha que mediu
`/admin/./painel` e o que saiu pelo socket foi `/admin/painel` — um "não é
vulnerável" que é a resposta ao caminho limpo, que já se sabia que dava 403.

Três lugares onde isso acontece: o próprio cliente (`net/url` +
`URL.RequestURI()`, `ResolveReference` num redirect, `curl` sem `--path-as-is`),
um proxy no meio reescrevendo a request-line, e **HTTP/2**, onde não existe
request-line nenhuma — o `:path` é um campo do HPACK e a camada h2 rejeita boa
parte das mutações antes de o servidor ver qualquer coisa.

Por isso o pacote `rawreq/` escreve `METODO ALVO VERSAO\r\n` no socket e ponto
final, o TLS força `http/1.1` no ALPN, e **antes de tocar o alvo** a ferramenta
manda as 96 mutações para um listener em `127.0.0.1:0` e lê os bytes literais que
chegaram:

```
fio    : 96/96 mutações chegaram byte a byte ao socket (autoteste em 127.0.0.1)
```

Se alguma se perder, ela é impressa com nome e byte e **excluída da corrida**, em
vez de rodar mentindo. `-fio` roda só esse autoteste e sai.

## As 100 mutações

| eixo (`-eixo`) | n | exemplos |
|---|---|---|
| `verbo` | 7 | `HEAD`, `OPTIONS`, `TRACE`, `POST`, `PROPFIND`, `get` minúsculo, `HCPROBE` (verbo inventado) |
| `override` | 6 | carrier `POST` + `X-HTTP-Method-Override: GET`, `_method` na query e no corpo |
| `confianca` | 40 | `X-Forwarded-For` (v4, `::1`, nome, lista, lista invertida), `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Custom-IP-Authorization`, `Forwarded` (RFC 7239), `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, `Remote-User`, `X-Auth-Request-User`, `X-WEBAUTH-USER`, **`x-middleware-subrequest`** (Next.js CVE-2025-29927, 4 variantes de versão) |
| `path` | 42 | `/./`, `//`, `/.`, `;`, `;jsessionid=`, `/..;/`, `%2e`, `%2f`, `%5c`, dupla codificação, `%00`, `%20`, ponto final, caixa alta, `.json`, `.html`, `#`, `?` |
| `linha` | 5 | forma absoluta, forma absoluta com autoridade divergente, `Host:` divergente, HTTP/1.0 com e sem `Host` |

As de `confianca` que viram `X-Original-URL(raiz)` são a forma que importa:
request-line `/` (que a borda libera) e o caminho negado **só no cabeçalho**.

`-combo 2` combina até dois eixos **entre os que se moveram** — combinar tudo
daria ~6.000 requisições contra um caminho só.

## Parar assim que provar

A corrida roda **família por família** e encerra no primeiro bypass provado
(`high`/`crit`). Noventa bypasses provados são o mesmo relatório com noventa
vezes mais ruído no log do alvo. `xst-trace` e a prova por `Content-Length` num
`HEAD` são `med` e **não** interrompem: ecoar cabeçalho e anunciar um tamanho não
entregam o recurso.

O que ficou por rodar aparece no rodapé, sempre:

```
NÃO TESTADO: 2 mutações também devolvem 2xx no caminho de nonce · 1 descartadas
pelos controles negativos · eixos não rodados por parada antecipada:
confianca-user, path-cru, linha.
   Ausência de achado aqui cobre 38 das 42 mutações desta corrida — e só ESTE caminho:
   ACL de borda se escreve `location` por `location`, e um /admin/painel blindado convive com um
   /admin/painel/exportar esquecido no mesmo server{}.
```

## Freio

- `-rate` nasce **ligado em 20 req/s** (o teto do modo bounty). A corrida completa
  são ~200 requisições contra um único caminho. `-rate 0` desliga, e é preciso
  digitar.
- `429`/`503` do alvo freiam automaticamente (dobra o intervalo, ou obedece o
  `Retry-After`, até 10 s) e a resposta obtida sob 429 **não** conta como
  "bloqueada": conta como não testada, e o rodapé diz isso.
- `PUT`/`DELETE` só com `-escrever`, só num **irmão de nonce** que ninguém está
  usando, com `GET` de confirmação e `DELETE` de limpeza. Provar bypass com um PUT
  no recurso do alvo é escrever no alvo.
- Mutação que resolve **acima da raiz web** é recusada na montagem: `%2e%2e` aqui
  existe para confundir o roteador, não para ler arquivo.
- `-seguir` é **off** por padrão. Um 3xx cujo `Location` é o caminho já limpo
  significa que quem normalizou foi a borda e a aplicação nunca viu a mutação —
  isso é um teste que NÃO ACONTECEU, e sai como `normalizada-na-borda`, não como
  "bloqueada". Seguir o redirect é exatamente o gesto que apaga essa evidência.

## Como isto foi validado

Contra `labs/lab-prog-aclbypass/` (quatro contêineres, mesmo binário, quatro
posturas do mesmo painel), com `go1.22.2`, medindo o **conteúdo**, não o status:

| experimento | resultado medido |
|---|---|
| autoteste de fio, alvo `https://app.exemplo.test/admin/painel` | **96/96** request-lines chegaram byte a byte ao socket |
| `vuln` (gateway casa o alvo literal), `-eixo path`, 42 mutações | **27 provas** `acl-bypass-discriminante` high, 12 movimento, 3 bloqueadas |
| `vuln`, corrida completa | parou na 4ª família: **2 provas** `acl-header-path-honrado` high + **1** `xst-trace` med; 37 bloqueadas, 1 descartada, 1 movimento |
| `fixo` (gateway normaliza antes de decidir), 96 mutações | **0 achados**; 80 bloqueadas, 13 movimento, 3 descartadas pelos controles |
| `spa` (200 com o index para qualquer caminho) | **corrida parou**: 95 de 96 mutações também dão 2xx no caminho inexistente |
| `rota-cabecalho` (roteia por `X-Original-URL`, mas decide sobre a rota resolvida) | **0 provas de conteúdo** e **2 achados** `med` da sonda reversa: o mecanismo, sem exploração |
| `go test -race ./...` | **16 testes** (20 casos com os subtestes), 1,4 s |
| host inexistente, `-json` | `begin`, `end` com `ok:false` + `err`, exit **1** |
| `-h` / flag inválida | ajuda no stderr; exit **0** / exit **2** |

Os quatro testes que mais importam são os que exigem **silêncio**: corpo de 0
byte, `index.html` no caminho protegido, 200 com o mesmo corpo do 403, e
`message/http` que não ecoa a minha requisição. Nos quatro o alvo devolve 2xx no
recurso negado e a ferramenta tem de não achar nada — e ainda provar que rodou
(≥90 mutações medidas), porque um catálogo vazio também fica calado.

`testdata/fio.golden` congela as 96 request-lines literais. Regrave com
`ACLBYPASS_GOLDEN=1 go test -run TestFioGolden`.

## O que a ferramenta NÃO faz

- **Não descobre o recurso protegido.** Ela parte de uma URL que já responde
  401/403; quem acha o `/admin/painel` é o `dirfuzz`. `-u` na raiz do site é
  recusado.
- **Não troca de identidade nem adivinha credencial.** Isso é `authzprobe` e
  `formbrute`. Nenhuma mutação leva credencial: o `-cred` só entra na requisição
  de controle.
- **Não lê arquivo do sistema.** `%2e%2e` existe para confundir o roteador;
  travessia de verdade é o `lfiprobe`, com a prova dele.
- **Não envenena cache nem faz smuggling.** Ela mede a divergência de
  normalização e a reporta como `acl-normalizacao-divergente` (superfície) — a
  exploração fica para quem tem o freio certo.
- **Não testa HTTP/2.** Sem request-line não há o que deformar. Contra alvo que
  só fala h2, o handshake força `http/1.1` e falha alto; os eixos `path` e
  `linha` saem como não testados, com o motivo escrito.
- **Não cobre o site, cobre UM caminho.** ACL de borda se escreve `location` por
  `location`. `/admin/painel` blindado convive com `/admin/painel/exportar`
  esquecido no mesmo `server{}`.
- **Não conclui "é seguro".** O encerramento é sempre a contagem do que não foi
  testado.

### Limites desta entrega, medidos

- `-escrever` (a sonda de `PUT`/`GET`/`DELETE` no irmão de nonce) **nunca rodou
  contra um alvo que aceita escrita**: o laboratório não implementa `PUT`. O
  código está escrito e compila; a prova de que ele funciona não existe.
- `-combo 2` roda no código, mas o laboratório prova no primeiro eixo e a fase 2
  só existe quando **não** houve prova: a composição de dois eixos não tem
  demonstração medida.
- Não há alvo **HTTPS** no laboratório: o caminho de TLS, o `ALPNOferecido` e a
  recusa `ErrALPN` foram exercitados só na leitura, não numa corrida.
- O `-seguir` e o freio automático de `429`/`503` não têm alvo que os provoque
  aqui; ambos aparecem só no código e no rodapé.
- O `-rate` foi medido só no teto padrão (20 req/s): a corrida completa de 197
  requisições levou **10,0 s**, que é o esperado, mas isso não é um teste de
  cadência sob carga.
