# Plugins — arsenal externo acoplável

A aba **Plugins** (menu do painel) é o catálogo de ferramentas **externas** — projetos
de terceiros que o agente roda no host via `bash`, **sempre dentro do escopo e pelo
proxy** do cangaceiro — e de **fontes** de conhecimento/inteligência para ingerir.

Diferente do **Arsenal** (programas em Go reimplementados em `programas/`), um plugin
aponta para um projeto de fora: por isso cada card guarda a **página do GitHub**, como
**instalar** no host e como o **agente usa** (exemplo de comando).

## O que dá para fazer

- **Habilitar / desabilitar** cada ferramenta. Habilitado, o plugin entra na seção
  `ARSENAL EXTERNO` do prompt da tarefa, no **escopo** escolhido:
  - `worker` — o agente que executa recebe também o exemplo de invocação;
  - `planner` — o planejador vê nome e propósito (ex.: fontes de payload/metodologia);
  - `both` — ambos.
- **Acoplar ferramenta nova** (`+ Acoplar ferramenta`): nome, repositório, categoria,
  escopo, linguagem, licença, risco, como instalar e como o agente a usa.
- **Abrir o GitHub** de cada uma pelo link do card, para acompanhar o projeto.

As ferramentas do **catálogo embutido** não podem ser excluídas (voltariam na próxima
inicialização) — **desabilite-as**. As que você **acoplou** podem ser editadas e
excluídas à vontade.

## Padrão de fábrica (enabled)

Vem **ligado** o núcleo enxuto, seguro e de alto valor (Go: recon/superfície, segredos,
SCA, situational awareness de nuvem, e as referências PayloadsAllTheThings / HackTricks /
InternalAllTheThings / nuclei-templates).

Vem **desligado** o que é ofensivo/pós-exploração (Sliver, Metasploit, ligolo-ng,
marshalsec), exige credenciais/ambiente (Certipy, Prowler, ScoutSuite), exige GPU
(hashcat) ou foge do foco web/rede (MobSF, apkleaks, jadx) e as fontes de intel que
você cadastra à parte (Exploit-DB, GitHub Advisory Database). Ligue conforme a
necessidade — **ofensiva/pós-exploração, só em laboratório selado ou com autorização
explícita por escrito**.

## Instalação no host

O plugin **não instala** a ferramenta: o campo *instalar* traz o comando (`go install`,
`git clone`, `pipx`, `apt`, release). Como o cangaceiro **roda no host** pelo binário
nativo, instale a ferramenta no mesmo host; quando ela não está instalada, o comando do
agente falha e ele segue por outra abordagem. Um plugin habilitado é uma **pista forte**:
o achado só vira finding depois do teste decisivo no alvo.

## Onde fica

- Catálogo embutido e seed idempotente: [`store/plugin_catalog.go`](../store/plugin_catalog.go).
- Store (JSONL em `plugins.jsonl`): [`store/plugin.go`](../store/plugin.go).
- API REST: `GET/POST /api/plugins`, `/api/plugins/update|toggle|delete`
  ([`server/plugin.go`](../server/plugin.go)).
- Injeção no prompt da tarefa: `PluginStore.Guidance(role)`, chamada em
  [`agent/orchestrator.go`](../agent/orchestrator.go).
- UI: aba **Plugins** em [`server/web/index.html`](../server/web/index.html).
