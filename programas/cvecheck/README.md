# cvecheck — CVE de exploração confirmada a partir do banner de serviço

Casa banners de `-sV` contra o catálogo **CISA KEV** (Known Exploited
Vulnerabilities) — a lista oficial de CVE com exploração **confirmada no mundo
real** — e, opcionalmente, contra o **NVD** online. Emite `finding` no contrato
de [`../EVENTOS.md`](../EVENTOS.md), então o `ctfmotor` o consome como fato.

## O que ele NÃO faz — e por quê

**Não baixa nem executa prova de conceito.** Rodar código de terceiro da
internet na sua máquina é o vetor, não a ferramenta: PoC falso que na verdade é
dropper é problema documentado e recorrente. O cvecheck aponta a CVE e imprime o
**link de busca** de exploit (ExploitDB, GitHub); avaliar e rodar é decisão sua.

**Não afirma que o alvo é vulnerável.** O KEV não carrega faixa de versão, então
um acerto quer dizer *"este produto tem CVE explorada — confirme se a SUA versão
está na faixa"*, nunca *"o alvo é vulnerável"*. O achado diz isso com todas as
letras.

## Por que KEV, não "sete fontes"

Corroboração por contagem é ilusão aqui. NVD, OSV, GitHub Advisory, Vulners e a
maioria dos agregadores derivam do **mesmo** registro CVE — sete fontes
concordando não são sete evidências, são uma repetida sete vezes. O que
corrobora de verdade são fontes de **tipos independentes**:

| tipo | responde | fonte |
|---|---|---|
| exploração real | é explorada no mundo? | **CISA KEV** (embutido, offline) |
| existência/faixa | existe e afeta qual versão? | **NVD** (com `-online`) |

O KEV, por ser "só o que é explorado", é também o filtro de sinal: 1654 CVE em
vez das centenas de milhares do registro completo — e todas com exploração
comprovada, que é o que se quer priorizar num alvo.

## Uso

```bash
cvecheck -banner "Apache Tomcat 9.0.30"          # um banner
cvecheck -banner "Confluence 7.13" -banner "..." # vários
portscan -sV -json <alvo> | cvecheck -json       # lê os banners do -sV no stdin
cvecheck -banner "Apache httpd 2.4.49" -online   # + consulta o NVD
```

Com o `ctfmotor`, é automático: a regra `cve-scan` casa cada banner versionado
do `-sV` contra o KEV. Só com `-cve-online` o motor também consulta o NVD.

## Precisão do casamento

O casamento é por **token significativo** (≥ 4 letras, fora de stopwords como
`server`/`http`), com duas forças:

- **forte** — um token do *produto* bateu (banner "Tomcat" → CVE de Tomcat);
- **fraca** — só o *fabricante* bateu (banner "Apache httpd", cujo produto "HTTP
  Server" é todo stopword, só casa por "Apache").

**Quando há qualquer casamento forte, os fracos são descartados** — senão um
banner Apache arrastaria todo produto Apache do KEV (ActiveMQ, OFBiz, Flink…).
Casamento fraco que sobra é rebaixado a `med` e marcado *"por fabricante,
confirme o produto"*. É a disciplina que separa achado de ruído.

## O dataset

`kev.json` (~600 KB) é o CISA KEV reduzido aos campos usados, embutido via
`go:embed` para funcionar offline. Regenerar:

```bash
cd programas/cvecheck && go run ./gerar           # baixa do CISA
cd programas/cvecheck && go run ./gerar -in x.json # de um arquivo local
```

O gerador confere que o feed tem ao menos 1000 entradas antes de gravar — feed
truncado não substitui o dataset bom.
