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
  `web_search`, `intel_search`, `etc_hosts`, arsenal e forja.
- **guard/** — portão: allow / ask / deny + reforço de **escopo** antes de cada ferramenta.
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
`-intel-refresh` `-hosts-ctfhost`.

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
