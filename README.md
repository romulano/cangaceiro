<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/logo.svg">
    <source media="(prefers-color-scheme: light)" srcset="img/logo-light.svg">
    <img alt="Cangaceiro" src="img/logo-light.svg" width="480">
  </picture>
</p>

<p align="center">
  <b>Seu analista de pentest com IA — autônomo, auditável e preso ao escopo que você autorizou.</b>
</p>

---

O **Cangaceiro** é uma plataforma de **teste de penetração autorizado** guiada por IA.
Você descreve o objetivo e define o escopo; ele levanta hipóteses de ataque, executa
os testes, grava cada requisição feita e só registra uma vulnerabilidade quando
consegue **prová-la**. No fim, entrega o laudo pronto.

É um binário nativo em Go — chat no terminal, painel web no navegador ou servidor MCP
para o Claude Code. Ele **não trabalha sozinho**: depende de duas integrações
obrigatórias — o **arauto** (acesso aos modelos) e a **Gaiola** (memória pesquisável) —
que o próprio Cangaceiro confere, baixa do GitHub e sobe no arranque se faltarem.

> ⚠️ **Uso exclusivamente autorizado.** Rode o Cangaceiro apenas contra sistemas que
> são seus ou para os quais você tem autorização explícita e por escrito.

## O que ele faz

- **Missões autônomas por hipóteses** — um *planner* levanta hipóteses de ataque
  ranqueadas, cada uma com o teste decisivo mais barato; *workers* vão direto ao
  teste e confirmam ou descartam. Nada de varredura às cegas.
- **Achado só com prova** — CVE e exploit público são tratados como pista. Uma
  vulnerabilidade só entra no relatório depois de disparada de verdade, com
  evidência reproduzível.
- **Escopo com trava dura** — IPs, faixas CIDR e domínios autorizados. Nenhuma
  ferramenta de rede toca um host fora do escopo, nem no modo automático.
- **Portão de aprovação** — no chat do terminal, cada ação pode exigir o seu "sim"
  antes de rodar (ou rodar sozinha em laboratório fechado).
- **Tudo gravado** — um proxy de interceptação registra cada requisição e resposta
  HTTP/HTTPS das ferramentas, pesquisável a qualquer momento.
- **Arsenal com mais de 100 ferramentas** — de varredura de portas e fuzzing a SQLi,
  LFI, SSRF, JWT, Kerberos, SMB, nuvem e escalonamento de privilégio. Quando falta
  uma, a **forja** cria e compila uma nova em Go — e, por regra, é obrigada a usá-la
  antes de seguir.
- **Inteligência de CVE sempre atualizada** — cadastre fontes (Exploit-DB, CISA KEV,
  avisos da CISA ou as suas) e o Cangaceiro se atualiza sozinho sobre CVEs e
  exploits novos, consultando essa base durante os testes.
- **Mapa do alvo** — ativos (hosts, serviços, endpoints) e fatos descobertos viram
  um grafo que a IA usa para replanejar.
- **Saída de rede controlada** — use proxy ou VPN por tarefa; se a saída exigida
  não subir, a tarefa **não roda** (nunca vaza o seu IP real por engano).
- **Escudo anti prompt-injection** — a saída influenciável pelo alvo é higienizada
  antes de virar contexto da IA.
- **Laudo automático** — relatório em Markdown e HTML, ordenado por severidade.

## Integrações obrigatórias

O Cangaceiro espera dois serviços à parte. No arranque (só na base padrão
`data-tasks/`), ele confere a saúde de cada um e, se faltarem, **clona do GitHub e
sobe sozinho** — primeiro o arauto, depois a Gaiola. Com os dois no ar, é no-op.

### arauto — acesso aos modelos
Gateway local compatível com a **API da OpenAI**, com chamada de ferramentas, que
deixa você escolher o modelo (Claude, GPT, modelos locais via Ollama, OpenRouter e
outros) sem mudar nada no Cangaceiro. **Sem o arauto não há missão.**

- Config: `ARAUTO_BASE_URL` (ex.: `http://127.0.0.1:8765/v1`), `ARAUTO_TOKEN`, `CANGACEIRO_MODEL`.
- Saúde conferida em `…:8765/healthz`. Sobe com `./iniciar.sh fundo`.
- GitHub: **https://github.com/romulano/arauto**

### Gaiola — memória pesquisável (RAG)
Onde vivem **conhecimento, experiência e inteligência** e o espelho de busca das
missões. É a memória de longo prazo que a IA consulta ao planejar e testar.

- Config: `GAIOLA_URL` (ex.: `http://127.0.0.1:8081`), `GAIOLA_TOKEN` (token do
  chamador `cangaceiro`). Sobe com `make subir`.
- GitHub: **https://github.com/romulano/gaiola**

### Gestão automática das dependências
No arranque, com `CANGACEIRO_MANAGE_DEPS=1` (padrão):

| Variável | Para quê |
|---|---|
| `CANGACEIRO_MANAGE_DEPS=0` | Desliga a gestão automática (você sobe arauto/Gaiola à mão) |
| `CANGACEIRO_ARAUTO_DIR` | Pasta do arauto (padrão `../arauto`) |
| `CANGACEIRO_GAIOLA_DIR` | Pasta da Gaiola (padrão `../gaiola`) |
| `CANGACEIRO_DEPS_FULLSETUP=1` | Faz o preparo pesado da Gaiola (build de imagens + modelo) num clone novo |

Se um serviço não subir, o arranque **não é abortado**: o Cangaceiro registra o aviso
e orienta como subir à mão.

## Ecossistema e integrações opcionais

- **Ponte de Missões** — serviços externos **leem** as missões encerradas e com
  achado (modelo *pull*: **o Cangaceiro nunca envia nada**; é sempre o serviço que
  pede). Ligue com `CANGACEIRO_PONTE_ADDR` e autorize cada serviço no painel, em
  **Integração** (o token aparece uma única vez e pode ser revogado). O primeiro
  consumidor é o **Almanaque / Relatório de Ensino**, que transforma uma missão num
  passo a passo didático. Contrato: [docs/CONTRATO-PONTE-MISSOES.md](docs/CONTRATO-PONTE-MISSOES.md).
  GitHub do Almanaque: **https://github.com/romulano/almanaque**
- **Aba Integração (inteligência de código ao vivo)** — conecte sistemas que sabem
  quais vulnerabilidades de **código** afetam um framework/versão (ex.: a auditoria
  do cve-php). Nada é copiado: as vulnerabilidades são pedidas ao vivo quando a
  missão precisa. Detalhes: [docs/INTEGRACAO.md](docs/INTEGRACAO.md).
- **Serviço de e-mail** — ligue `CANGACEIRO_EMAIL_URL`/`CANGACEIRO_EMAIL_TOKEN` para
  o agente se cadastrar em bounties e pegar links/códigos de verificação.
- **Modo MCP (Claude Code)** — `./cangaceiro -mcp` dirige missões de uma instância em
  `-serve` a partir do Claude Code. Veja [docs/MCP.md](docs/MCP.md).
- **Navegador** — ferramenta de navegação headless (Playwright) para o que exige um
  browser de verdade; ligada quando a imagem está disponível.

## Painel web

Um painel no navegador para acompanhar tudo ao vivo: fila de **tarefas** isoladas,
transcrição da IA, hipóteses em andamento, cadeia de ataque, achados, ativos,
tráfego gravado, fatos, inteligência de CVE, perfis de LLM, proxies/VPNs, serviços
que leem missões (Integração) e laudo.

## Começando

**1. Configure o `.env`:**

```bash
cp .env.example .env    # defina ARAUTO_TOKEN, CANGACEIRO_SCOPE e CANGACEIRO_WEB_TOKEN
```

**2a. Binário (nativo):**

```bash
set -a && . ./.env && set +a
./cangaceiro                                     # chat no terminal
./cangaceiro -serve -auto -scope 10.0.0.0/24    # painel web (mostra a URL com o token)
```

**2b. Docker:**

```bash
docker compose up --build -d
# painel em http://127.0.0.1:8799
```

No chat, `/missao <objetivo>` inicia uma missão autônoma, `/escopo` mostra ou define
o escopo, `/achados` lista as vulnerabilidades e `/relatorio` gera o laudo.

## Repositórios

| Projeto | Papel | GitHub |
|---|---|---|
| **cangaceiro** | Plataforma de pentest com IA (este repo) | https://github.com/romulano/cangaceiro |
| **arauto** | Gateway de modelos (obrigatório) | https://github.com/romulano/arauto |
| **gaiola** | Memória pesquisável / RAG (obrigatório) | https://github.com/romulano/gaiola |
| **almanaque** | Relatório de Ensino (lê missões pela Ponte) | https://github.com/romulano/almanaque |

## Desenvolvimento

Arquitetura, flags, API e como compilar estão em
[docs/DESENVOLVIMENTO.md](docs/DESENVOLVIMENTO.md). Outros documentos:
[integração de inteligência](docs/INTEGRACAO.md), [contrato da Ponte de
Missões](docs/CONTRATO-PONTE-MISSOES.md) e [modo MCP](docs/MCP.md).
