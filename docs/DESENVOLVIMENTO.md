# Cangaceiro — guia de desenvolvimento

Escrito do zero em Go, quase só biblioteca padrão — a única dependência externa é
`modernc.org/sqlite` (SQLite em Go puro, sem C). Fala com o LLM pelo formato
OpenAI (`/v1/chat/completions` com `tools`).

## Arquitetura

```
você (terminal/UI) ──▶ agente (laço ReAct) ──POST /v1/chat/completions──▶ LLM (ex.: arauto)
                           │  ◀── tool_calls ──────────────────────────────┘
                           ▼
                     portão de segurança (escopo + aprovação)
                           ▼
                     ferramentas ──▶ bash · http_request · read/write_file
                           │             traffic_search/get · record_fact · record_finding
                           │  (o HTTP do bash sai com HTTP_PROXY+CA injetados)
                           ▼
                     proxy MITM :8788 ──▶ alvo autorizado
                           │  (decifra, grava requisição+resposta)
                           ▼
                     store (JSONL em data-tasks/)
```

- **llm/** — cliente do endpoint OpenAI; manda `tools`, recebe `tool_calls`
  (com rede de segurança que recupera tool_calls emitidos como texto ou XML).
- **agent/** — laço do chat e **orquestrador** da missão autônoma
  (planner levanta hipóteses → worker valida).
- **tool/** — ferramentas do agente: `bash`, `http_request`, `read_file`/`write_file`,
  `traffic_search`/`traffic_get`, `record_fact`, `record_finding`, `add_asset`/`list_assets`,
  `ingest_scan`, `attack_paths`, `session_*` (sessões interativas),
  `web_search`, `intel_search`, `etc_hosts`, arsenal e forja.
- **shield/** — escudo anti **prompt-injection**: embrulha a saída influenciável pelo alvo
  (`bash`/`http_request`/`program_run`/`browser`/…) num envelope `<SAIDA_NAO_CONFIAVEL>` e,
  no modo `block` (padrão), censura os trechos de injeção antes de chegarem ao LLM. O texto cru
  fica intacto no proxy/store. Flag `-shield block|mark|off`.
- **broker/** — portão de política + auditoria das capacidades perigosas (compilar, trocar o
  binário, reiniciar). Forja/`program_run`/Modificador passam por ele: compilar só em `programas/`
  ou na raiz, trocar/reiniciar só o binário autorizado. Auditoria em `data-tasks/broker-audit.jsonl`.
- **sandbox/** — backend de execução OPCIONAL em container descartável (`-sandbox`): `bash` e
  `program_run` rodam numa imagem (padrão `kalilinux/kali-rolling`), em rede docker, com a mesma
  saída HTTP pelo proxy/VPN do host. Modo host continua o padrão.
- **session/** — sessões de shell PERSISTENTES e interativas (pós-exploração, sub-REPLs, shells
  reversos): shell vivo + sentinela de fim-de-comando + auto-background.
- **ingest/** — parse de saída estruturada de scanners (nmap XML, nuclei JSONL, NDJSON) direto no
  grafo de ativos/fatos, sem o LLM reparsear texto.
- **attackplan/** — planejamento determinístico de cadeia de ataque por consulta ao grafo
  (capacidades + ativos + achados) → alcance + próximos objetivos ranqueados.
- **roe/** — **Regras de Engajamento** formais (`roe.json`): janelas de tempo (aborta fora do horário),
  rate limit por host/global, caminhos/params excluídos, data-handling e condição de abort. Impostas
  pelo guard antes de cada ferramenta de rede. `-roe <arquivo>` (ou `roe.json` ao lado da base/na pasta).
- **mcp/** — servidor **MCP de engajamento** por stdio (`cangaceiro -mcp`): dirige missões de uma
  instância em `-serve` pela API (list/start/status/note/cancel/findings/facts/report), para o Claude
  Code. Veja `docs/MCP.md` e a skill `.claude/skills/cangaceiro-missao/`.
- **guard/** — portão: allow / ask / deny + reforço de **escopo** e **RoE** antes de cada ferramenta.
- **scope/** — decide se um host está no escopo (IP/CIDR/domínio) e trava o host do gateway de LLM.
- **proxy/** — proxy MITM de gravação (`:8788`) com CA própria em `data-tasks/ca.crt`.
- **store/** — persistência em arquivo JSONL: tráfego, fatos, ativos, achados, tarefas, perfis.
- **intel/** — base de inteligência de CVE/exploit alimentada por fontes RSS/Atom/JSON.
- **netctl/** — saída de rede por proxy/VPN (falha fechado).
- **rag/** — cliente e sincronização com a Gaiola (RAG).
- **ponte/** — porta de leitura para serviços externos (`CANGACEIRO_PONTE_ADDR`): entrega missões
  encerradas e com achado, mascaradas. O cangaceiro nunca envia; é o serviço que pede. Ver
  [CONTRATO-PONTE-MISSOES.md](CONTRATO-PONTE-MISSOES.md).
- **server/** — API REST + SSE + UI web embutida (`go:embed`), com auth por token.
- **report/** — laudo determinístico (Markdown + HTML).
- **programas/** — o arsenal: ferramentas independentes em Go que o agente executa.
- **cmd/cangaceiro/** — binário principal (chat no terminal ou `-serve`).

## Gaiola (o cérebro)

O que serve para missões futuras vive **só** na **Gaiola**, um serviço à parte (`GAIOLA_URL`,
`GAIOLA_TOKEN`). O que é de uma missão fica no cangaceiro. O pacote `rag/` cuida da ligação:

| base | onde mora | na coleção `cangaceiro` | id |
|---|---|---|---|
| conhecimento | Gaiola | categoria `conhecimento` (+ `conhecimento:<domínio>`) | `conhecimento:<id>` |
| experiência | Gaiola | categoria `experiencia` (+ `experiencia:<domínio>`) | `experiencia:<id>` |
| inteligência (CVEs, exploits, avisos) | Gaiola | `intel-kev`, `intel-exploit`, `intel-aviso` | `intel:<hash>` |
| fatos e achados | cangaceiro, com espelho de busca | subcoleção isolada `missao:<task_id>` | `fato:<task>:<n>`, `achado:<task>:<n>` |
| tarefas, status, documentos, tráfego, ativos, capacidades | cangaceiro | não vai | |

- No arranque (só na base padrão), o cangaceiro **confere, clona do git e sobe** o arauto e a Gaiola se faltarem
  (`manageDeps` em [main.go](../cmd/cangaceiro/main.go); pacote [services/](../services/)). Idempotente; desliga com
  `CANGACEIRO_MANAGE_DEPS=0`. O preparo pesado da Gaiola (build de imagens + modelo) só com `CANGACEIRO_DEPS_FULLSETUP=1`.
- Ao subir, o cangaceiro lê a base da Gaiola para a memória. **Sem a Gaiola ele não abre** (espera 2 min).
- O item completo fica em `metadados.registro` (guardado, não buscado). Item desligado vai para a
  subcoleção `desativados`, que nenhuma busca na base enxerga.
- Se a Gaiola cair com o cangaceiro no ar, a busca usa o que está em memória e as mudanças ficam em
  `gaiola-pendente.jsonl`, reenviadas quando ela volta. Confirmadas, o arquivo é esvaziado.
- Na primeira vez, a base local é migrada, conferida item a item e arquivada em `backup-pre-gaiola/`.
  O documento `sistema:cerebro` marca que a migração terminou.
- Excluir a tarefa apaga o espelho dela; arquivar mantém. A evidência bruta do achado não sai do cangaceiro.
- Busca de inteligência com CVE-ID é só textual (exata); o resto é híbrida.
- A missão da busca (`mission_search` e a recuperação automática) sai da tarefa em curso, nunca do LLM.
- Só a base padrão (`data-tasks/`) usa a Gaiola; com `-data` de outra pasta, tudo é local.
- Estado: `GET /api/gaiola`. **Backup do conhecimento = backup do Postgres da Gaiola.**

## Flags

`-base-url` `-token` `-model` `-scope` `-auto` `-serve` `-addr` `-web-token`
`-workers` `-rounds` `-max-steps` `-data` `-workdir` `-programas` `-proxy`
`-intel-refresh` `-hosts-ctfhost`
`-shield` (block|mark|off) `-sandbox` `-sandbox-image` `-sandbox-net`
`-roe` `-mcp` `-mcp-base` `-mcp-token`.

Base de dados: sem `-data` (nem `CANGACEIRO_DATA`), o cangaceiro usa **sempre** a mesma base `data-tasks/`, procurada
ao lado do binário e depois na pasta atual — nunca cria outra por rodar de outro lugar. Para uma base separada,
passe `-data <pasta>` (ela é criada se não existir). O caminho em uso aparece no início (`base de dados: ...`).

Prioridade de configuração: variável de ambiente > `cangaceiro.json` (ou `CANGACEIRO_CONFIG`) > padrão do flag.

Variáveis de ambiente além dos flags:

- `CANGACEIRO_PROXY_SCOPE` — o que o proxy faz com tráfego fora do escopo: `monitor` (padrão; só marca o
  registro com `off_scope`), `enforce` (bloqueia o que não for GET/HEAD/OPTIONS fora do alvo) ou `off`.
- `CANGACEIRO_MANAGE_DEPS=0` — não conferir/subir arauto e Gaiola no arranque. `CANGACEIRO_DEPS_FULLSETUP=1` —
  rodar o preparo pesado da Gaiola num clone novo. `CANGACEIRO_ARAUTO_DIR` / `CANGACEIRO_GAIOLA_DIR` — onde elas ficam
  (padrão `../arauto`, `../gaiola`).
- `ARAUTO_BASE_URL` (endpoint OpenAI, padrão `http://127.0.0.1:8765/v1`), `ARAUTO_TOKEN`, `GAIOLA_URL`, `GAIOLA_TOKEN`,
  `CANGACEIRO_WEB_TOKEN`, `CANGACEIRO_SCOPE`, `CANGACEIRO_EXTRA_HEADERS` (cabeçalhos injetados em todo request, `Nome: valor` separados por `;;`).

## API

`GET /api/status`, `POST /api/mission {goal,scope}`, `POST /api/mission/cancel`,
`GET /api/events` (SSE), `GET /api/findings|facts|assets|traffic`,
`GET /api/report?format=md|html`, `/api/tasks*`, `/api/llm/profiles*`,
`/api/proxies*`, `/api/vpns*`, `/api/intel/*`, `/api/programs`.

## Compilar e testar (sem Go instalado, via Docker)

```bash
docker run --rm -v "$PWD":/app -w /app --user "$(id -u):$(id -g)" \
  -e GOPROXY=off -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath -e HOME=/tmp \
  golang:1.23-bookworm \
  bash -c 'CGO_ENABLED=0 go build -o cangaceiro ./cmd/cangaceiro && go test ./...'
```

**Trava de compilação** (`CompiladorGo`, em [tool/build.go](../tool/build.go)). Vale para a forja, o
`program_run` e o Modificador:

| Onde o Cangaceiro roda | Compila com |
|---|---|
| Na máquina | Contêiner `golang:1.23-bookworm`, **nunca** o Go do host, mesmo que ele exista |
| Dentro do Docker | O Go da própria imagem |

Não há plano B: se o caminho certo falta, a compilação é recusada com erro claro.

A UI (`server/web/index.html`) é embutida no binário: mudou o HTML, recompile.

## Benchmark automatizado (`cmd/bench`)

Mede regressão de prompt/modelo rodando as missões contra labs de flag conhecida e pontuando
**acerto + tempo**, comparando com a rodada anterior.

1. Suba o Cangaceiro servindo, com aprovação automática e os labs de pé:
   `./cangaceiro -serve -auto -scope <faixa-dos-labs> -web-token <token>`
2. Edite `avaliacao/bench.json` (id, classe, scope, **flag** de gabarito, goal). A flag fica só no
   gabarito, nunca no prompt.
3. Rode o runner:
   `go run ./cmd/bench -base http://127.0.0.1:8799 -token <token>` (ou compile `./cmd/bench`).

Para cada desafio ele cria a missão (`/api/mission` com `skip_rewrite`), confirma, espera concluir,
procura a flag nos findings/facts e grava o resultado em `avaliacao/results/<stamp>.json` +
`latest.json`. O resumo mostra acertos/total, tempo por desafio e a **regressão** vs. a rodada
anterior (quem passou a acertar/errar, variação de tempo). Sai com código 2 se algum desafio errou.

Um desafio com `"controle": true` aponta para um alvo **corrigido**: não há flag, e qualquer achado
high/critical conta como erro (falso positivo). O par `desafio-06-*` usa isso; o laboratório dele fica
em `ctf-labs/token-revogado` (`docker compose up -d --build`).

## Histórico de fases

1. Núcleo: cliente LLM, laço ReAct, tool `bash`, portão, chat.
2. Proxy MITM de gravação + persistência JSONL + tools de tráfego e achados.
3. Autonomia (planner → worker), escopo com trava dura, fatos.
4. Servidor HTTP: API REST + SSE.
5. UI web embutida.
6. `web_search` (Brave com key ou DuckDuckGo sem key).
7. Grafo de ativos com dedup.
8. Concorrência: N workers por rodada.
9. Laudo determinístico (Markdown + HTML).
10. Endurecimento: auth por token, shutdown gracioso, config em arquivo, Docker.

Depois: pipeline de hipóteses, UI de tarefas, base de inteligência de CVE,
perfis de LLM, saída por proxy/VPN e forja de ferramentas.

Endurecimento do agente e produto: escudo anti prompt-injection (shield),
broker de capacidades perigosas com auditoria, sandbox opcional por container,
sessões de shell persistentes, ingest estruturado de scanners no grafo,
planejamento determinístico de cadeia de ataque e harness de benchmark.

Engajamento e governança: Regras de Engajamento formais (roe.json: janela de
tempo, rate limit, exclusões), servidor MCP de engajamento (`-mcp`) + skill do
Claude Code, e playbooks de domínio (reversing/binário, supply-chain).
