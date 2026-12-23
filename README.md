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

O Cangaceiro é um binário nativo em Go — chat no terminal ou painel web no navegador.
A memória pesquisável fica na **[Gaiola](https://github.com/romulano/gaiola)** (RAG) e o
acesso aos modelos no **[arauto](https://github.com/romulano/arauto)**: dois serviços à
parte que, no arranque, ele **confere, baixa do git e sobe sozinho** se faltarem
(desligue com `CANGACEIRO_MANAGE_DEPS=0`).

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
- **Portão de aprovação** — no chat do terminal, cada ação pode exigir o seu "sim" antes de rodar
  (ou rodar sozinha em laboratório fechado).
- **Tudo gravado** — um proxy de interceptação registra cada requisição e resposta
  HTTP/HTTPS das ferramentas, pesquisável a qualquer momento.
- **Arsenal com mais de 100 ferramentas** — de varredura de portas e fuzzing a SQLi,
  LFI, SSRF, JWT, Kerberos, SMB, nuvem e escalonamento de privilégio. Quando falta
  uma, a **forja** cria, compila e usa uma nova.
- **Inteligência de CVE sempre atualizada** — cadastre fontes (Exploit-DB, CISA KEV,
  avisos da CISA ou as suas) e o Cangaceiro se atualiza sozinho sobre CVEs e
  exploits novos, consultando essa base durante os testes.
- **Mapa do alvo** — ativos (hosts, serviços, endpoints) e fatos descobertos viram
  um grafo que a IA usa para replanejar.
- **Saída de rede controlada** — use proxy ou VPN por tarefa; se a saída exigida
  não subir, a tarefa **não roda** (nunca vaza o seu IP real por engano).
- **Laudo automático** — relatório em Markdown e HTML, ordenado por severidade.

## Painel web

Um painel no navegador para acompanhar tudo ao vivo: fila de **tarefas** isoladas,
transcrição da IA, hipóteses em andamento, cadeia de ataque, achados, ativos,
tráfego gravado, fatos, inteligência de CVE, perfis de LLM, proxies/VPNs e laudo.

## LLM recomendado: arauto

O Cangaceiro fala com qualquer LLM pelo formato da API da OpenAI, e você pode
cadastrar vários perfis e alternar entre eles pelo painel. A recomendação é usar o
**[arauto](https://github.com/romulano/arauto)**: um gateway local compatível com a
OpenAI, com chamada de ferramentas, que permite escolher o modelo (Claude, GPT,
modelos locais via Ollama, OpenRouter e outros) sem mudar nada no Cangaceiro.

```bash
# com o arauto rodando em http://127.0.0.1:8765/v1
ARAUTO_TOKEN=<seu-token> ./cangaceiro -serve -auto -scope 10.0.0.0/24
```

No arranque (só na base padrão `data-tasks/`), o Cangaceiro confere a saúde do arauto
(`…:8765/healthz`) e da Gaiola (`GAIOLA_URL`) e, se faltarem, **clona do git e sobe**
cada um — arauto primeiro (`./iniciar.sh fundo`), depois a Gaiola (`make subir`). Com
os dois no ar, é no-op. Pule as pastas com `CANGACEIRO_ARAUTO_DIR`/`CANGACEIRO_GAIOLA_DIR`,
faça o preparo pesado da Gaiola com `CANGACEIRO_DEPS_FULLSETUP=1`, ou desligue tudo com
`CANGACEIRO_MANAGE_DEPS=0`.

## Começando

**Com Docker:**

```bash
cp .env.example .env    # defina ARAUTO_TOKEN, CANGACEIRO_SCOPE e CANGACEIRO_WEB_TOKEN
docker compose up --build -d
# painel em http://127.0.0.1:8799
```

**Binário:**

```bash
cp .env.example .env && set -a && . ./.env && set +a
./cangaceiro                              # chat no terminal
./cangaceiro -serve -auto -scope 10.0.0.0/24   # painel web (mostra a URL com o token)
```

No chat, `/missao <objetivo>` inicia uma missão autônoma, `/escopo` mostra ou define
o escopo, `/achados` lista as vulnerabilidades e `/relatorio` gera o laudo.

## Desenvolvimento

Arquitetura, flags, API e como compilar estão em
[docs/DESENVOLVIMENTO.md](docs/DESENVOLVIMENTO.md).
