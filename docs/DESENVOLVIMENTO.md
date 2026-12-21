# Cangaceiro — guia de desenvolvimento

Escrito do zero em Go puro (só biblioteca padrão). Fala com o LLM pelo formato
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
- **store/** — persistência em arquivo JSONL: tráfego, fatos, ativos, achados, tarefas, perfis, plugins (arsenal externo).
- **intel/** — base de inteligência de CVE/exploit alimentada por fontes RSS/Atom/JSON.
- **netctl/** — saída de rede por proxy/VPN (falha fechado).
- **server/** — API REST + SSE + UI web embutida (`go:embed`), com auth por token.
- **report/** — laudo determinístico (Markdown + HTML).
- **programas/** — o arsenal: ferramentas independentes em Go que o agente executa.
- **cmd/cangaceiro/** — binário principal (chat no terminal ou `-serve`).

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

## API

`GET /api/status`, `POST /api/mission {goal,scope}`, `POST /api/mission/cancel`,
`GET /api/events` (SSE), `GET /api/findings|facts|assets|traffic`,
`GET /api/report?format=md|html`, `/api/tasks*`, `/api/llm/profiles*`,
`/api/proxies*`, `/api/vpns*`, `/api/intel/*`, `/api/programs`, `/api/plugins*`.

## Compilar e testar (sem Go instalado, via Docker)

```bash
docker run --rm -v "$PWD":/app -w /app --user "$(id -u):$(id -g)" \
  -e GOPROXY=off -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath -e HOME=/tmp \
  golang:1.23-bookworm \
  bash -c 'CGO_ENABLED=0 go build -o cangaceiro ./cmd/cangaceiro && go test ./...'
```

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
