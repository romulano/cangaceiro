# navcap — captura páginas com o SEU navegador

O resto de `programas/` fala HTTP puro: vê o HTML que o servidor entrega, e só. Uma
aplicação moderna entrega uma casca — `<div id="root"></div>` — e monta o resto no
cliente. Rota, formulário, resposta de XHR e tela pós-login **só existem depois do
JavaScript rodar**, e é ali que costuma estar o que interessa.

O `navcap` fecha esse buraco sem embutir um navegador: ele usa o Chrome que já está
aberto na sua máquina, pela extensão LLM Browser Bridge.

```bash
navcap -u http://alvo.lab                       # captura a raiz
navcap -u http://alvo.lab/painel -rolar         # rola até o fim (lazy-load)
navcap -u http://alvo.lab -out ctf-01/loot/browser -json
```

## O que ele grava

```
<out>/<alvo>/dom.html      DOM renderizado — o que o usuário vê, não o que o servidor mandou
<out>/<alvo>/texto.txt     o texto visível da página
<out>/<alvo>/rede.json     toda requisição que a página fez (URL, método, status, tipo)
<out>/<alvo>/corpos/*      corpo das respostas: bundles, chunks e o JSON da API interna
<out>/<alvo>/console.txt   o que a aplicação logou no console
<out>/<alvo>/cookies.json  só com -cookies
```

Esse diretório é exatamente o que o motor lê:

```bash
ctfmotor -U http://alvo.lab -ctf 01 -loot-in ctf-01/loot/browser
```

…ou, sem passo manual nenhum, `ctfmotor -U http://alvo.lab -nav`: a regra `nav-captura`
chama esta ferramenta e a `loot-arquivos` ingere o resultado na mesma corrida.

## Como fala com o navegador

```
navcap ──WebSocket──► hub.js ──WebSocket──► extensão Chrome ──► SEU navegador
```

O `hub.js` é o daemon único do bridge — o mesmo que os clientes MCP usam. O navcap
entra como mais um cliente, no papel `mcp`, e manda os comandos que a extensão executa
(`new_page`, `navigate_page`, `get_content`, `list_network_requests`,
`get_api_response`). O cliente WebSocket é os ~150 linhas de `ws.go`: o binário
continua estático e sem dependência, como o resto de `programas/`.

Se ninguém tiver subido o hub, o navcap tenta subi-lo (precisa de `node` e do caminho
em `-hub` ou `$BRIDGE_HUB`). O token sai de `$BRIDGE_TOKEN` ou de
`~/.llm-browser-bridge/token`, a mesma precedência de `bridge/auth.js`.

**Pré-requisito:** Chrome aberto, extensão carregada, badge em **on**.

## O trilho: escopo conferido duas vezes

Quem visita a página é o **seu** navegador, com as suas sessões abertas. Duas
consequências, e as duas viraram trava:

- O caminho `navcap → hub → extensão` não passa pelo `bridge/server.js`, então as
  travas dele (`BRIDGE_READONLY`, `BRIDGE_ALLOWED_DOMAINS`) não valem aqui. O escopo
  do navcap é a cerca equivalente.
- Um alvo de CTF que responda `302` para um site real faria o navegador seguir o
  redirect **já autenticado como você**. Por isso o escopo é conferido antes de
  navegar **e sobre a URL final**: redirect para fora é recusado, não seguido.

O padrão é `172.16.0.0/12` (a faixa da VPN), ampliável com `-escopo <cidr>` e
`-allow-localhost`. O motor repassa o que o operador já tinha aberto na linha dele.

## Opções

| Flag | Padrão | O que faz |
|---|---|---|
| `-u, --url <url>` | — | URL a capturar (repetível; aceita posicional) |
| `-out <dir>` | `loot/browser` | onde gravar |
| `-json` | — | NDJSON do [contrato](../EVENTOS.md) |
| `-porta <n>` | `8777` | porta do hub (`$BRIDGE_PORT`) |
| `-token <t>` | auto | token do bridge (`$BRIDGE_TOKEN` ou o arquivo) |
| `-hub <caminho>` | `$BRIDGE_HUB` | `hub.js` a subir se ninguém tiver subido |
| `-espera <dur>` | `1.2s` | pausa fixa após o load (JS agendado em timer) |
| `-ocioso <dur>` | `800ms` | rede parada por este tempo = página pronta |
| `-teto-idle <dur>` | `15s` | teto da espera por rede ociosa |
| `-timeout <dur>` | `60s` | teto por comando na extensão |
| `-corpos <n>` | `40` | máx. de corpos de resposta salvos por página |
| `-externos` | não | salvar também recursos de outros hosts (CDN) |
| `-rolar` | não | rolar até o fim antes de ler (lazy-load) |
| `-cookies` | não | salvar os cookies do alvo |
| `-no-console` | — | não salvar o console |
| `-aba <tabId>` | — | usar uma aba já aberta (sessão que você já logou) |
| `-manter` | não | não fechar a aba ao terminar |
| `-escopo <cidr>` | `172.16.0.0/12` | amplia o escopo (repetível) |
| `-allow-localhost` | não | permite alvo em 127.0.0.0/8 |

## Saída NDJSON

Um `http` por página, um `loot` por arquivo gravado e um **`finding`
ftype=`nav-captura`** com o diretório da captura em `alvo` — é ele que acorda a regra
`loot-arquivos` do motor. Um achado por página, e não um para o diretório-raiz: a
deduplicação do escalonador analisaria só a primeira captura e engoliria as demais.

## Por que não faz parte do motor

O `ctfmotor` é um binário estático que se leva ao alvo com um `scp`. Embutir um
navegador — ou um cliente MCP, que só existe dentro do agente — quebraria isso. A
divisão é a de sempre: **quem renderiza é quem tem navegador; quem correlaciona com a
base de fatos é o motor.** O navcap é a ponte, e é opcional dos dois lados.
