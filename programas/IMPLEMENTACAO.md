# IMPLEMENTAÇÃO — classificação, roteamento de modelos e autonomia da esteira

Plano de trabalho para o `ctfmotor`, o `analista` e o `visual-web`. Nasceu da
corrida de teste contra `93.152.209.6` em 2026-11-11 (26 minutos, 180 decisões
de IA) e da leitura do código nessa data.

## Andamento

| item | estado | onde |
|---|---|---|
| Fase 1 inteira (tarefas 1 a 5) | **feito** em 2026-11-11 | `ctfmotor/webloot.go`, `ctfmotor/webloot_formato_test.go`, `visual-web/motor.go`, `visual-web/main.go`, `visual-web/estado.go`, `visual-web/web/app.js`, `visual-web/web/app.css`, `visual-web/veredito_test.go`, `ctfmotor/README.md` |
| 10.2 — testes que não dependem da máquina | **feito** em 2026-11-11 | `ctfmotor/forja.go` (`dockerDisponivel`), `ctfmotor/forja_test.go`, `privesc/escalar_test.go` |
| 10.1 — `build.sh` descobre em vez de listar (modos `atualizar`, `lista`, `check`) | **feito** em 2026-11-11 | `build.sh` |
| 9.2 — forja habilitada no painel, opção **(a)** escolhida pelo operador | **feito** em 2026-11-11 | `visual-web/Dockerfile`, `visual-web/docker-compose.yml`, `visual-web/vw-iniciar.sh`, `ctfmotor/forja.go` (`ajustarDonoComo`) |
| Volume de `programas/` no painel: criar, usar e melhorar ferramentas | **feito** em 2026-11-11 | `visual-web/arsenal.go`, `visual-web/arsenal_test.go`, `visual-web/catalogo.go`, `visual-web/main.go` (`VW_ESCUTA`, rotas `/api/arsenal`), `visual-web/web/app.js` |
| Fase 2 — vários modelos (pesado, classificador, escalada, queda, ping por modelo) | **feito** em 2026-11-11 | `analista/config.go`, `analista/roteamento.go`, `analista/roteamento_test.go`, `analista/backend.go`, `analista/auditar.go`, `analista/tarefas.go`, `analista/jsonout.go`, `analista/main.go`, `analista/README.md`, `ctfmotor/auditor.go`, `ctfmotor/eventos.go` |
| Fase 3 — tela de modelos, teste por modelo antes de salvar, aviso de variável ausente, uso da IA por modelo | **feito** em 2026-11-11 | `visual-web/ia.go`, `visual-web/motor.go` (`usoDaIA`), `visual-web/ia_modelos_test.go`, `visual-web/web/index.html`, `visual-web/web/esteira.js`, `visual-web/web/app.js` (`secaoUsoIA`), `visual-web/web/app.css` |
| Fase 4 — barra final como alias, memória de veto por família, verbo `medir` | **feito** em 2026-11-11 | `ctfmotor/facts.go`, `ctfmotor/gates.go`, `ctfmotor/engine.go`, `ctfmotor/quarentena.go`, `ctfmotor/fase4_test.go`, `ctfmotor/trainer322_test.go`, `analista/auditar.go`, `analista/prompt.go` |
| Fase 5 — parar sem órfãos, limpar resultados, remover com arquivos, perfis CTF/bounty, METODOLOGIA | **feito** em 2026-11-11 | `visual-web/execucao.go`, `visual-web/estado.go`, `visual-web/main.go`, `visual-web/ciclo_test.go`, `visual-web/web/app.js`, `visual-web/docker-compose.yml` (`init: true`), `ctfmotor/filhos_linux.go`, `ctfmotor/filhos_outros.go`, `ctfmotor/ia.go`, `ctfmotor/auditor.go`, `ctfmotor/exec.go`, `METODOLOGIA.md` |
| Fase 11 — a IA não vê o IP do alvo (pedido do operador) | **feito** em 2026-11-11 | `analista/mascara.go`, `analista/mascara_test.go`, `analista/roteamento.go`, `analista/backend.go`, `analista/config.go`, `analista/README.md` |
| Fase 6 — ferramentas órfãs: `cors-probe`, `jwt-probe`, `graphql-probe`, `oauth-metadata` | **parcial** em 2026-11-11 (as de leitura sem sessão; o resto depende das Fases 7 e 8) | `ctfmotor/rules_arsenal.go`, `ctfmotor/fase6_test.go`, `ctfmotor/rules.go`, `ctfmotor/engine.go` (`checkWorlds`), `ctfmotor/json/{corsprobe,jwtprobe,gqlprobe,oauthprobe}.json` |
| Fase 7 — identidades de teste, `authz-idor`, CORS com sessão, redação de segredo no argv | **parcial** em 2026-11-11 (faltam parâmetro como fato, cadeias e rejulgamento) | `ctfmotor/identidades.go`, `ctfmotor/fase7_test.go`, `ctfmotor/rules.go` (`ArgsRedigidos`), `ctfmotor/exec.go`, `ctfmotor/eventos.go`, `ctfmotor/jsonout.go`, `ctfmotor/trail.go`, `ctfmotor/main.go` (`-identidades`), `ctfmotor/json/authzprobe.json`, `visual-web/credenciais.go`, `visual-web/execucao.go`, `visual-web/identidades_test.go`, `visual-web/web/app.js` |
| Fase 10 — 10.3 (imagem falha alto) e 10.4 (`build.sh contrato` + `arsenal-excecoes.txt`) | **feito** em 2026-11-11; NDJSON nas 8 ferramentas sem `-json`, 10.5 a 10.7 pendentes | `visual-web/Dockerfile`, `build.sh`, `arsenal-excecoes.txt` |
| Fase 9 — casamento de CVE, CVE sem prova → forja, laço de reparo, relatório da forja | **parcial** em 2026-11-11 (9.1, 9.2, 9.5, 9.10 e o degrau 3 de 9.3; faltam 9.3 degrau 2, 9.4, 9.6, 9.7, 9.8) | `cvecheck/kev.go`, `cvecheck/cvecheck_test.go`, `cveexploit/main.go`, `ctfmotor/forja.go`, `ctfmotor/forja_relatorio.go`, `ctfmotor/rules_arsenal.go` (`cve-forja`), `ctfmotor/fase9_test.go`, `ctfmotor/json/motor-cve-forja.json`, `analista/forjar.go`, `analista/prompt.go` |
| Fase 8 — aprovação de ação intrusiva (`-aprovar`) | **parcial** em 2026-11-11 (faltam grafo de ativos, grafo de exploração, tráfego gravado e regras de detecção) | `ctfmotor/aprovacao.go`, `ctfmotor/fase8_test.go`, `ctfmotor/engine.go`, `ctfmotor/main.go`, `visual-web/aprovacao.go`, `visual-web/aprovacao_test.go`, `visual-web/catalogo.go`, `visual-web/web/app.js` |
| Fase 7.3 — parâmetro como fato; regras `injecao-xss`, `injecao-ssti`, `injecao-rce`, `upload-probe` | **feito** em 2026-11-11 | `ctfmotor/parametros.go`, `ctfmotor/probe.go` (campo de arquivo), `ctfmotor/fase7_param_test.go`, `ctfmotor/json/{xssprobe,sstiprobe,rceprobe,uploadprobe}.json` |
| Fase 3 (adendo, pedido do operador) — campo "modelo" como lista; modelos do backend + catálogo Anthropic; verificação de acesso | **feito** em 2026-11-11 | `analista/modelos.go`, `analista/modelos_test.go`, `visual-web/ia_modelos.go`, `visual-web/web/esteira.js`, `visual-web/web/index.html` |
| Fase 6 (resto) — `race-condition`, `desync`, `cache-poison` (com risco), `smb-spray`, `otp-brute`, `wp-hash-crack`, `aws-whoami`; seed sem número repetido | **feito** em 2026-11-11 | `ctfmotor/rules_estado.go`, `ctfmotor/fase6_estado_test.go`, `ctfmotor/esteira_seed.go` (`etapasEmUso`), `ctfmotor/json/*.json` |
| Fase 10 — NDJSON em `awscall`, `awsreq`, `awssigcrack`, `ec2ic`, `flasksigcrack`, `s3cli`, `viteleak`, `wpcrack` | **feito** em 2026-11-11 (`build.sh contrato`: 76/76) | `<ferramenta>/jsonout.go` e `<ferramenta>/main.go` das oito |
| Fase 9 (resto) — prova declarativa (degrau 2), controle negativo com imagem corrigida (9.6), reaproveitar forjas (9.7), relatório no painel/entrega (9.10) | **feito** em 2026-11-11/12 | `cveexploit/prova.go`, `cveexploit/prova_test.go`, `cveexploit/main.go`, `analista/provar.go`, `ctfmotor/cve_prova.go`, `ctfmotor/forja_manifesto.go`, `ctfmotor/forja.go`, `ctfmotor/fase9_reuso_test.go`, `visual-web/aprovacao.go` (`verForja`), `visual-web/ia.go`, `visual-web/web/app.js` |
| Fase 8 — grafo de ativos persistente (SQLite, escolha do operador) e `-conhecidos` no motor | **feito** em 2026-11-12 (a tela entrou na Fase 12: aba Ativos e cartão no cockpit) | `visual-web/ativos.go`, `visual-web/ativos_test.go`, `visual-web/execucao.go`, `visual-web/main.go`, `visual-web/go.mod` (`modernc.org/sqlite v1.33.1`), `ctfmotor/conhecidos.go`, `ctfmotor/main.go`, `ctfmotor/engine.go` |
| Fase 12 — front refeito no modelo B (cockpit + barra de comando), escolhido pelo operador entre 4 propostas; inclui a tela de Ativos | **iniciado** e **feito** em 2026-11-12 | `visual-web/web/app.js` (cockpit, `kpis`, `empacotar`, `secaoCorrida`, `carregarExtras`, `decidirAprovacao`, tela cheia), `visual-web/web/paleta.js` (novo), `visual-web/web/ativos.js` (novo), `visual-web/web/index.html`, `visual-web/web/app.css` |
| Fase 13 — a forja consegue criar ferramenta para serviço sem imagem oficial (caso real: rpcbind/111 recusado duas vezes) + pedido do operador na fila que a IA não corta | **iniciado** e **feito** em 2026-11-12 (validado ao vivo: `rpcmap` forjado em 2m15s e rodado contra a 111) | `ctfmotor/forja.go`, `ctfmotor/forja_manifesto.go`, `ctfmotor/gates.go`, `ctfmotor/fila.go`, `ctfmotor/rules.go`, `ctfmotor/trail.go`, `ctfmotor/fase13_preparo_test.go`, `ctfmotor/fase13_operador_test.go`, `ctfmotor/forja_e2e_test.go`, `analista/forjar.go`, `analista/prompt.go`, `analista/jsonout.go`, `analista/forjar_test.go` |
| Fase 14 — a IA troca a wordlist em uso e cria a sua quando precisa | **iniciado** e **feito** em 2026-11-12 | `ctfmotor/wordlist_ia.go`, `ctfmotor/fila.go`, `ctfmotor/ia.go`, `ctfmotor/gates.go`, `ctfmotor/rules.go`, `ctfmotor/rules_estado.go`, `ctfmotor/engine.go`, `ctfmotor/trail.go`, `ctfmotor/fase14_wordlist_test.go`, `analista/wordlist.go`, `analista/tarefas.go`, `analista/fila.go`, `analista/observar.go`, `analista/jsonout.go`, `analista/prompt.go`, `analista/seguranca.go`, `analista/wordlist_test.go` |
| Fase 15 — o SSH é lido (banner, algoritmos, métodos de auth, CVE por versão/KEXINIT) sem login nem adivinhação | **iniciado** e **feito** em 2026-11-12 (validado contra OpenSSH real e nas duas máquinas em teste) | `sshprobe/` (novo), `ctfmotor/rules_ssh.go`, `ctfmotor/rules.go`, `ctfmotor/safety.go`, `ctfmotor/facts.go`, `ctfmotor/esteira_seed.go`, `ctfmotor/json/sshprobe.json`, `ctfmotor/fase15_ssh_test.go`, `analista/prompt.go` |
| demais itens pendentes | a fazer | — |

**Volume e forja no painel (2026-11-11).** O container monta o `programas/`
inteiro em `/opt/programas` (RW), tem Go 1.22 e o cliente `docker`, e fala com
o Docker do host pelo `docker.sock`. Ao subir, o `vw-iniciar` roda
`build.sh atualizar` e compila só o que tem fonte mais novo que o binário,
devolvendo o binário ao dono do diretório. O painel lista também as
ferramentas que estão no disco e não no catálogo (grupo "Arsenal (sem
formulário)", com argumentos livres), e o botão "atualizar arsenal" recompila
sem reiniciar. Validado de ponta a ponta num container temporário: ferramenta
nova criada no disco, compilada pelo painel, executada pela API, editada,
recompilada e executada de novo com a versão nova; os binários saíram com dono
`ubuntu`. **Segurança:** quem controla o `docker.sock` é root no host, e o
`PUT /api/ia` já executava `argv` livre no container. Por isso o compose fixa
`VW_ESCUTA=127.0.0.1`; o acesso de outro aparelho passa a ser por
`ssh -L 8787:127.0.0.1:8787`.

Verificação: `gofmt`, `go vet` e `go test` limpos em `ctfmotor`, `privesc` e
`visual-web` num container `golang:1.23-bookworm` como usuário não-root;
`node --check` no `app.js`; imagem `visual-web:local` reconstruída com as 76
ferramentas compilando. A imagem foi só construída: o container estava parado e
continua parado.

As fases estão em ordem de execução. Cada uma é entregável sozinha, com teste
próprio, e nenhuma depende de uma fase posterior.

| fase | o que entrega | onde mexe | tamanho |
|---|---|---|---|
| 1 | Fim do falso positivo de chave privada e filtro de contexto — **feito** | `ctfmotor`, `visual-web` | pequeno |
| 2 | Vários modelos: pesado, classificador, escalada, queda — **feito** | `analista`, `ctfmotor` | médio |
| 3 | Tela de modelos no painel — **feito** | `visual-web` | médio |
| 4 | Menos chamadas desperdiçadas (dedup, memória de veto, medição) — **feito** | `ctfmotor`, `analista` | médio |
| 5 | Ciclo de vida da corrida (parar, limpar, excluir, perfis) — **feito** | `visual-web`, `ctfmotor` | pequeno |
| 6 | Ferramentas órfãs ligadas ao motor | `ctfmotor` | grande, incremental |
| 7 | Autonomia: sessão autenticada, identidades, parâmetros, cadeias | `ctfmotor`, `visual-web` | grande |
| 8 | Ideias do artex-global: grafo de ativos, tráfego gravado, aprovação | os três | grande |
| 9 | Forja: por CVE e por julgamento da IA, com laço de reparo e relatório do que foi criado | `cvecheck`, `cveexploit`, `ctfmotor`, `analista`, `visual-web` | grande |
| 10 | Saúde do arsenal: garantir que toda ferramenta, existente ou forjada, funciona | todos os programas, `build.sh`, `visual-web` | médio |

A fase 9 não depende das fases 6 a 8 e pode ser puxada para logo depois da
fase 5 se a prioridade for automatizar CTF. Os itens 9.1 e 9.2 (casamento de
CVE e forja habilitada no painel) são pequenos e valem sozinhos.

A fase 10 é pré-requisito prático das fases 6 e 9: não adianta ligar ou forjar
ferramenta sem um jeito automático de saber que ela funciona. Os itens 10.1 a
10.3 são pequenos e podem entrar junto com a fase 1.

Princípios que valem para todas as fases e que o código já segue:

- O JSON só fecha, nunca abre: config e esteira podem apertar, nunca afrouxar o
  que o `Guard` e os trilhos do analista impõem.
- Falha de IA nunca para a corrida: gate sem resposta segue em fail-open, marcado.
- Texto vindo do alvo não decide severidade: só campo estrutural é lido.
- Toda mudança de comportamento entra com teste de regressão.

---

## Fase 1 — Falso positivo de chave privada

### Diagnóstico

- `ctfmotor/webloot.go:87` — `lootPEMRe` casa só o cabeçalho
  `-----BEGIN … PRIVATE KEY-----`.
- `ctfmotor/webloot.go:100` — ele entra em `lootProvedores`, a lista comentada
  como "sem ambiguidade e sem falso positivo".
- `ctfmotor/webloot.go:1153` (`lootEmitir`) — todo segredo sem usuário sai como
  `segredo-no-front`, `high`.
- No bundle `index-BbqYBSm6.js` o trecho era código que **reconhece** formatos:
  `e.startsWith("-----BEGIN PRIVATE KEY-----")||…?"GCP Service Account"`.
- O gate `g3-fato` rebaixou para `low` com o motivo certo (27 bytes, sem corpo
  base64, sem `END`), mas o evento `achado` original ficou com título e
  severidade `high`, e é ele que o painel mostra.

### Tarefas

1. **Exigir a chave inteira.** Novo regex que só casa cabeçalho + corpo base64
   (mínimo de ~200 caracteres, aceitando `\n` literal e `\\n` escapado, que é
   como a chave aparece dentro de string JS/JSON) + `-----END … PRIVATE KEY-----`.
   O valor emitido passa a ser a chave completa.

   **Como ficou:** o piso é 120 caracteres base64, não 200 — a menor chave
   real (EC P-256 em SEC1) tem ~164. Em troca, `lootPEMValida` exige que o
   corpo decodifique e comece pela estrutura certa (SEQUENCE do DER,
   `openssh-key-v1`, pacote OpenPGP) e use ao menos 20 caracteres distintos,
   o que recusa `AAAA…` e `MIIE…` de documentação. Também foi fechado o
   caminho pelo detector genérico (`privateKey: "-----BEGIN PRIVATE KEY-----"`
   saía como "chave/token" `high`).
2. **Cabeçalho solto vira `info`.** Novo ftype `formato-de-chave-no-front`
   ("o front reconhece ou valida formato de chave"), fora de `segredo-no-front`,
   para não acordar regras de credencial nem a validação da IA.
3. **Filtro de contexto para todo detector.** Nova função
   `lootContextoDeExemplo(conteudo, ini, fim) bool`, chamada em `lootAnalisar`
   antes de cada `append`. Descarta quando, na janela de ~40 bytes antes do
   valor, ele é:
   - argumento de `startsWith(`, `endsWith(`, `includes(`, `indexOf(`,
     `test(`, `match(`, `RegExp(`;
   - valor de `placeholder`, `label`, `example`, `exemplo`, `pattern`,
     `hint`, `description`, `helperText`, `title`;
   - parte de um literal de regex (`/^AKIA…/`).
   Para isso os laços de `lootProvedores`, JWT e segredo genérico passam a usar
   `FindAllStringIndex` em vez de `FindAllString` (precisam da posição).
4. **Literais de documentação na origem.** Mover `literaisDeDocumentacao`
   (hoje em `analista/tarefas.go` e `ghdork/padroes.go`) para um ponto que o
   webloot também consulte. Como os programas são módulos Go separados, a opção
   simples é copiar a lista para `ctfmotor/webloot.go` com um teste que compara
   as três cópias e falha se divergirem.
5. **Veredito visível no painel.** Quando `g3-fato` (`ctfmotor/quarentena.go`,
   `gateFato`) rebaixa, eleva ou descarta:
   - o motor grava no próprio fato `sev_original`, `sev` final, `veredito`
     (`rebaixado`/`elevado`/`descartado`) e `veredito_porque`;
   - `visual-web/motor.go` e `web/app.js` mostram a severidade final, a original
     riscada e o motivo; descartados ficam numa seção recolhida, não somem.

   **Como ficou (desvio do plano):** o motor não precisou mudar. A causa real
   era que, com a corrida em andamento, o painel monta os achados dos eventos
   crus de cada ação (`logs/json/NN-*.json`), gravados antes da quarentena. O
   canal `eventos.ndjson` já tinha as duas metades — o `achado` com a
   severidade emitida e o `ia.decisao` do `g3-fato` com o veredito —, então o
   painel as cruza em `aplicarVereditos` (`visual-web/motor.go`), pela mesma
   chave do motor (`achado:<ftype>:<url>`). Serve igual à corrida viva e à
   terminada, e reconstrói o descartado, que o `final.json` não traz. Os
   descartados pela IA vão para o bloco "descartados pela IA", fora da lista e
   do placar, sem botão de restaurar (o "restaurar" desfaz marca do operador,
   não veredito). O veredito `promover` aparece como "confirmado pela IA".

### Testes

- `ctfmotor/webloot_test.go`:
  - trecho real do incidente (fixture abaixo) → nenhum `segredo-no-front`;
  - chave PEM completa em string JS com `\n` escapado → `segredo-no-front` `high`
    com o valor inteiro;
  - `placeholder:"sk_live_xxxxxxxxxxxxxxxxxxxx"` → descartado;
  - `const k="sk_live_<24 chars reais>"` → continua emitindo;
  - `AKIAIOSFODNN7EXAMPLE` → descartado.
- Teste de painel: achado rebaixado aparece com as duas severidades.

Fixture do incidente (o arquivo original foi apagado junto com os dados do
alvo; este é o trecho que disparou):

```js
e.startsWith("AKIA")?"AWS":/^AKID[A-Za-z0-9]{32}$/.test(e)?"腾讯云":e.startsWith("-----BEGIN PRIVATE KEY-----")||e.includes("@")&&e.includes(".gserviceaccount.com")?"GCP Service Account":e.startsWith("dop_v1_")?"DigitalOcean":e.startsWith("ghp_")||e.startsWith("github_pat_")?"GitHub":"?"
```

### Pronto quando

A corrida contra o mesmo alvo não emite chave privada, e um achado rebaixado
pela IA aparece no painel com a severidade final e o motivo.

Coberto por teste: a fixture do incidente não gera `segredo-no-front`
(`TestIncidenteCabecalhoPEMNaoViraSegredo`) e o rebaixamento aparece com a
severidade original e o motivo (`TestVereditoRebaixaComSeveridadeOriginalEMotivo`).
Uma corrida real contra o alvo não foi refeita.

---

## Fase 2 — Vários modelos: pesado, classificador, escalada, queda

### Diagnóstico

- `analista/config.go` — `Config.Backend` é um só. `Tarefa.Modelo` troca apenas
  `corpo.model` dentro desse backend (`aplicarTarefa`, `analista/backend.go:368`).
- `analista/backend.go:83` — `Cliente.uma` usa sempre `c.cfg.Ativo()`.
- `analista/auditar.go:110` — todos os gates usam a mesma tarefa `auditar`.
- Na corrida de teste as 180 decisões (132 em `g1-despacho`, 45 em `g3-fato`)
  foram para o `claude-mythos-5-1`.
- O `hermes` já aceita `model` por requisição; nada muda nele.

### Formato do config

Campos novos em `analista.json`. `CarregarConfig` usa `DisallowUnknownFields`,
então os campos têm de existir na struct antes de aparecerem em qualquer arquivo.

```json
"modelos": {
  "pesado": {"backend": "hermes", "modelo": "claude-mythos-5-1"},
  "rapido": {"backend": "hermes", "modelo": "claude-haiku-5-5"},
  "local":  {"backend": "ollama", "modelo": "qwen2.5-coder:14b"}
},
"roteamento": {
  "classificador": "rapido",
  "pesado": "pesado",
  "fixo": {
    "forjar": "pesado", "relatorio": "pesado", "propor": "pesado",
    "g0-plano": "pesado", "g4-aprender": "pesado"
  },
  "escalar_se": {"confianca_abaixo": 0.7, "sev_minima": "high"},
  "queda": ["rapido", "pesado", "local"]
}
```

Regras de compatibilidade:

- Sem `modelos` e sem `roteamento`, o comportamento é exatamente o de hoje
  (`backend` ativo + `tarefas[x].modelo`).
- `modelos.<nome>` pode trazer `corpo` (sobreposição, como `Tarefa.Corpo`) para
  coisas como esforço de raciocínio.

### Tarefas

1. **Structs e validação** (`analista/config.go`): `Modelo`, `Roteamento`,
   `EscalarSe`; `mesclar` copia os blocos; `Valida` recusa modelo que aponta
   para backend inexistente, `classificador`/`pesado`/`fixo`/`queda` que citam
   modelo não cadastrado, e valida **todos** os backends referenciados, não só
   o ativo.
2. **Chave de rota.** Cada chamada passa a ter uma rota: o nome da tarefa
   (`validar`, `escolher`, `propor`, `forjar`, `relatorio`) ou, na auditoria, o
   nome do gate (`g0-plano` … `g4-aprender`). `analista/auditar.go` passa o gate
   adiante em vez de `auditar` fixo; a config de `tarefas.auditar` continua
   valendo como padrão dos gates.
3. **Escolha do modelo** (`analista/backend.go`): `Cliente.uma` recebe a rota e
   resolve nesta ordem: `fixo[rota]` → `classificador` → backend ativo.
   `Resposta` ganha `ModeloNome`, `Escalado`, `Queda`.
4. **Escalada.** Para rotas não fixas:
   - o prompt de sistema ganha um bloco curto pedindo, no JSON de saída,
     `confianca` (0–1) e `escalar` (bool, "este caso pede um modelo mais forte");
   - a resposta do classificador é aceita se `escalar=false`, a confiança está
     acima do limite e nenhum fato envolvido tem severidade ≥ `sev_minima`
     (severidade lida do **payload estruturado**, nunca de prosa);
   - caso contrário a mesma pergunta vai ao `pesado`, e é a resposta dele que vale;
   - resposta do classificador que não é JSON válido conta como "escalar".
5. **Queda.** Erro de transporte, HTTP ≥ 500, timeout ou resposta vazia no
   modelo escolhido → tenta o próximo de `queda`, respeitando o `ctx`. Só quando
   a lista acaba o gate devolve "não auditado".
6. **Trilha** (`ctfmotor/eventos.go`, `ctfmotor/trail.go`): `ia.decisao`,
   `ia.nota` e `veredito` ganham `modelo`, `escalado`, `queda` e `dur_ms`. O
   protocolo do socket do auditor (`respostaGate` em `ctfmotor/auditor.go` e o
   lado do analista) carrega esses campos.
7. **Cota por modelo.** `cotaPadrao` continua por gate; a chamada escalada conta
   na cota do gate como uma só, mas a trilha registra as duas.
8. **`analista ping -modelo <nome>`** e **`analista ping -todos`**: testa um
   modelo cadastrado ou todos, devolvendo NDJSON com ok/erro/ms por modelo. A
   fase 3 depende disso.

### Testes

- Config: sem os blocos novos nada muda; referência a modelo inexistente falha
  com mensagem que diz qual campo.
- Roteamento com servidor HTTP falso: rota fixa vai ao pesado sem passar pelo
  classificador; confiança baixa escala; `sev` alta escala; classificador fora
  do ar cai para o próximo; lista esgotada devolve erro.
- Auditoria ponta a ponta: `g3-fato` com dois modelos falsos grava `modelo` e
  `escalado` no evento.

### Pronto quando

Uma corrida com `rapido` + `pesado` configurados mostra na trilha qual modelo
respondeu cada decisão, e `forjar`/`relatorio` nunca passam pelo classificador.

**Como ficou:** tudo da lista acima, com três ajustes. A escalada por
severidade não gasta a chamada do classificador: com fato ≥ `sev_minima` a
pergunta vai direto ao pesado. Classificador que não informa `confianca`
escala (quando há limite). E com o pesado fora do ar vale a resposta do
classificador, marcada "quis escalar, mas o pesado falhou", em vez de "não
auditado". O item 7 (cota por modelo) ficou como estava: a cota continua por
gate e a chamada escalada conta como uma. O placar por modelo é da Fase 3.

---

## Fase 3 — Tela de modelos no visual-web

### Diagnóstico

A configuração de IA é um `<textarea id="ia-json">` com o `analista.json` cru
(`visual-web/web/index.html:168-176`, lógica em `web/esteira.js`). O "testar"
(`POST /api/ia/ping`, `visual-web/ia.go`) só testa o backend ativo.

### Tarefas

1. **API** (`visual-web/ia.go`, rotas em `main.go`):
   - `GET /api/ia` passa a devolver também `modelos`, `roteamento` e a lista de
     rotas conhecidas (tarefas + gates) para a tela montar a tabela;
   - `POST /api/ia/ping` aceita `{"modelo":"nome"}` e `{"todos":true}`;
   - `PUT /api/ia` continua a transação de hoje (grava, valida com
     `analista config`, desfaz se recusar).
2. **Tela** (`web/index.html`, `web/esteira.js`, `web/app.css`):
   - lista de modelos: nome, backend, modelo, botões editar / remover / testar,
     com o resultado do teste (ok, ms, erro) na linha;
   - formulário de adicionar/editar modelo; o backend é escolhido entre os
     existentes, com atalho "novo backend OpenAI-compatível" (URL, variável de
     ambiente da chave, nome do modelo) que monta `corpo` e `resposta` padrão;
   - dois seletores: **serviço pesado** e **classificador**;
   - tabela rota → modelo, com a opção "automático (classificador decide)";
   - limites de escalada: confiança mínima e severidade mínima;
   - ordem de queda, reordenável;
   - aba "avançado" com o JSON cru de hoje.
3. **Segredo.** A chave de API nunca é digitada na tela nem gravada no JSON: o
   campo aceita só o nome da variável de ambiente (`{{env:VAR}}`), e a tela
   avisa se a variável não existe no container.
4. **Placar por modelo** (aba do alvo): chamadas, tempo somado, escaladas e
   quedas por modelo e por gate, lidos de `eventos.ndjson`. Custo em dinheiro
   entra se o backend devolver uso de tokens; o `hermes` já expõe custo
   acumulado em `/healthz`.

### Testes

- `visual-web`: salvar config inválida não altera o arquivo; ping por modelo
  devolve o erro certo para backend fora do ar; `GET /api/ia` nunca devolve
  valor de variável de ambiente.

### Pronto quando

Dá para cadastrar N modelos, escolher pesado e classificador e testar cada um
sem editar JSON.

**Adendo (2026-11-11, pedido do operador): o campo "modelo" virou lista.**
`analista modelos -backend X` pergunta ao backend o que ele serve
(`/v1/models` em servidor OpenAI, `/api/tags` no Ollama). O hermes devolve
uma lista fixa de apelidos (claude-code, opus, sonnet, haiku) — ele é ponte
para o CLI, que não lista modelos —, então para ele entra o catálogo da
Anthropic: claude-mythos-5-2, claude-mythos-5-1, claude-fable-5-2,
claude-fable-5-1, claude-opus-5-5, claude-sonnet-5-5, claude-haiku-5-5. Os
sete foram conferidos pelo CLI nesta conta (cada um respondeu como ele mesmo
em `modelUsage`; um nome inventado foi recusado) e pelo caminho de produção
(analista → hermes): Mythos 5.2, Fable 5.2 e Opus 5.5 responderam em ~4,5 s.
O botão "verificar acesso aos modelos" faz um ping por modelo e guarda o
resultado em `<dados>/ia-modelos.json`; a lista mostra ✓/✗ e põe os
confirmados em cima. "outro… (digitar)" continua possível. Observação: o
Mythos 5.2 e o Fable 5.2 geram o aviso `unrecognized_model` no CLI instalado
(versão anterior a eles), mas a API os aceita.

**Como ficou:** o formulário edita `modelos` e `roteamento` direto no JSON da
aba avançada (que continua sendo a fonte da verdade e o que o "salvar"
grava), e tira sozinho referência a modelo removido. O "testar" de cada linha
usa a configuração da tela, ainda não salva (`POST /api/ia/ping` com
`{"modelo","config"}` → `analista ping -config <tmp> -modelo X`). O atalho de
backend usa `window.prompt` para nome, URL e nome da variável de ambiente — a
chave nunca é digitada. O placar ficou em número de decisões e escaladas por
modelo e gate (seção "Decisões da IA por modelo" do alvo); custo em dinheiro e
tempo por modelo ficam para quando o `ia.decisao` trouxer `dur_ms`, que hoje
não traz.

---

## Fase 4 — Menos chamadas desperdiçadas

### Diagnóstico

Das 132 decisões de `g1-despacho`, 73 foram vetos, e boa parte repete o mesmo
motivo: "rota com barra final, mesma resposta 401 len 24 já registrada". Cada
uma custou uma chamada ao modelo pesado.

### Tarefas

1. **Normalizar antes de enfileirar.** `/api/x` e `/api/x/` são a mesma ação
   quando a resposta conhecida das duas tem a mesma família. Aplicar a
   normalização que `pathOfURL` (`ctfmotor/facts.go:1201`) já faz na chave de
   deduplicação da fila (`ctfmotor/fila.go`).
2. **Família de resposta.** Assinatura `status + faixa de tamanho + hash do
   corpo normalizado` por host. Rota nova que cai numa família já classificada
   como "resposta padrão do middleware" não gera ação nem pergunta.
3. **Memória de veto por família.** Quando a IA veta em `g1-despacho`, o motor
   guarda `(regra, host, família)`; a próxima ação com a mesma tripla é vetada
   localmente, com evento `acao.vetada` marcado `origem: memoria` e referência à
   decisão original. A memória vale só para a corrida e é invalidada se a
   família mudar (por exemplo, depois de obter sessão autenticada).
4. **Medição automática de segredo.** Quando o veredito traz comando de medição
   e a corrida tem `-ia-executar`:
   - o analista devolve o comando em campo estruturado (`medir: {ferramenta, args}`),
     não em prosa;
   - o comando passa pelos mesmos trilhos e pelo `Guard` de qualquer proposta;
   - o resultado volta como fato e o achado é rejulgado uma vez.
5. **Agrupar perguntas.** Em `g1-despacho`, ações da mesma regra contra o mesmo
   host vão numa pergunta só (lote), como o `g2-lote` já faz com resultados.

### Testes

- Fila: `/x` e `/x/` com mesma família → uma ação.
- Memória: segundo item da mesma tripla não chama o auditor (contador do
  servidor falso fica em 1).
- Medição: comando fora da lista branca é recusado; dentro, roda e rejulga.

### Pronto quando

A mesma corrida de teste faz menos da metade das chamadas em `g1-despacho`, sem
perder nenhum achado.

**Como ficou:**

1. A normalização entrou no mecanismo que já existia para maiúsculas
   (`caseAliasLocked`): `/x` e `/x/` com a mesma resposta medida viram uma base
   e um alias. Com respostas diferentes (o 301 de `/admin` para `/admin/`)
   seguem distintas. `TestBarrasRepetidasNaoViramBasesDistintas` passou a
   esperar 1 base + 1 alias.
2. A família de resposta é status + tamanho da URL na base; não usei hash do
   corpo, que o World não guarda.
3. A memória de veto vale para a corrida; não há invalidação por sessão ainda
   (a sessão como fato é da Fase 7).
4. `medir` é verbo novo do `g3-fato`: ferramenta do arsenal + argv, conferidos
   pelos trilhos do analista (curl e shell caem) e postos na fila da IA com
   origem `medicao`. Sem `-ia-executar`, vira só linha na trilha. O fato
   medido é rejulgado pelo caminho normal (os fatos novos passam pelo g3); o
   achado original não é reperguntado.
5. Agrupar perguntas no `g1-despacho` já era o comportamento: uma pergunta por
   onda.

Não foi refeita uma corrida real para medir a queda de chamadas.

---

## Fase 5 — Ciclo de vida da corrida

### Diagnóstico

Visto ao parar e limpar a corrida de teste:

- `POST /api/execucoes/{id}/parar` matou o `ctfmotor`, mas `analista observar`
  e `analista servir` ficaram órfãos dentro do container.
- `DELETE /api/alvos/{id}` (`Store.RemoverAlvo`, `visual-web/estado.go:297`)
  tira o alvo do estado e deixa a pasta `dados/alvos/<alvo>` no disco.
- Não existe "limpar resultados": para zerar os achados é preciso excluir e
  recadastrar o alvo.

### Tarefas

1. **Parar o grupo inteiro.** O painel inicia o motor em grupo de processos
   próprio (`Setpgid`) e o parar sinaliza o grupo (`SIGTERM`, depois `SIGKILL`
   após prazo). No motor, os filhos (`subirObservador`, auditor) recebem
   `Pdeathsig` e são encerrados no tratamento de sinal.
2. **`POST /api/alvos/{id}/limpar`.** Para a corrida, apaga execuções, achados,
   descartes e a pasta de dados, e mantém o cadastro (alvo, domínio, rótulo,
   credenciais). Botão na tela com confirmação.
3. **Excluir com dados.** `DELETE /api/alvos/{id}?dados=1` apaga também a pasta;
   a tela pergunta. A cerca de caminho existente garante que só se apaga dentro
   de `dados/alvos/`.
4. **Perfis de corrida.** Presets no painel que preenchem as flags:
   - **CTF** — brute ligado, MCP intrusivo, `-ia-executar`, forja;
   - **Bounty** — taxa baixa, sem brute, classes fora de escopo aplicadas,
     ações intrusivas exigindo aprovação (fase 8).
5. **Atualizar `METODOLOGIA.md`.** A tabela marca CORS, GraphQL, race condition,
   request smuggling e prompt injection como em aberto, mas `corsprobe`,
   `gqlprobe`, `racer`, `desync` e `promptprobe` já existem.

### Pronto quando

Parar não deixa processo vivo, e limpar deixa o alvo cadastrado com zero achados
e sem pasta em disco.

**Como ficou:** a causa dos órfãos era o painel parar com `SIGKILL` só no
motor, que morria sem rodar o próprio encerramento. Agora o painel manda
`SIGTERM` ao grupo de processos (o motor encerra o observador e o auditor) e,
se o grupo não sair em 25 s, `SIGKILL` no grupo inteiro — inclusive quando um
filho segura o pipe de saída, que travava os leitores antes do `Wait`. No
motor, observador, auditor e ferramentas ganharam `Pdeathsig` (só Linux), e o
compose ganhou `init: true` para o container recolher órfãos.
`TestPararMataOGrupoInteiro` sobe uma ferramenta com filho e confere que ele
morre. Os perfis CTF e bounty são botões no formulário do motor que preenchem
campos existentes; o motor não tem freio de taxa próprio, então o bounty usa
`-c 2` e a aprovação de ação intrusiva fica para a Fase 8.

---

## Fase 11 — A IA não vê o IP do alvo

Pedido do operador em 2026-11-11: por proteção, o que vai para o modelo traz
`<ip>:3053` no lugar do endereço — a porta continua, o IP não.

1. O `analista` troca, em TODO texto enviado a qualquer modelo (prompt e
   prompt de sistema), cada IPv4 por um apelido estável dentro da corrida:
   `<ip>` quando há um só alvo, `<ip1>`, `<ip2>`… quando há vários.
2. Na volta, o analista desfaz a troca nos campos que o motor executa ou
   registra (argv, alvo, chave, comando), para a proposta continuar apontando
   para o alvo certo. Apelido que não existe na tabela é recusado, não
   adivinhado.
3. Ligado por padrão; `privacidade.mascarar_ip: false` no `analista.json`
   desliga.
4. Fora do escopo: nomes de host (`alvo.lab`) continuam visíveis. Mascará-los
   quebraria o raciocínio sobre vhost, que depende do nome.

**Como ficou:** a troca e o desfazer moram em `Cliente.PerguntarRota`, o único
ponto por onde passa toda pergunta (tarefas, gates, classificador, pesado,
escalada). O primeiro IP é `<ip>` e os seguintes `<ip2>`, `<ip3>`, sem
renomear o primeiro quando chega o segundo — assim o apelido não muda no meio
da corrida do auditor. O `ping` de modelo não passa pela máscara (não leva IP).
`TestOModeloNaoRecebeOIPEAPropostaVoltaComEle` confere o corpo HTTP que chega
ao modelo e a decisão que volta ao motor.

## Fase 6 — Ligar as ferramentas órfãs ao motor

### Diagnóstico

Cerca de 40 programas de `programas/` não têm regra em `ctfmotor/rules.go` nem
arquivo em `ctfmotor/json/`. Hoje só rodam se a IA propuser ou à mão.

### Ordem sugerida

Cada item é uma regra em `rules.go` + um `ctfmotor/json/<ferramenta>.json` +
teste. Entram um por vez.

| prioridade | ferramenta | gatilho (fato que acorda a regra) |
|---|---|---|
| 1 | `corsprobe` | base web viva |
| 1 | `jwtprobe` | JWT visto em loot, cookie ou resposta |
| 1 | `authzprobe` | endpoint com id + pelo menos uma sessão |
| 1 | `gqlprobe`, `gqlsuggest` | rota `/graphql` ou resposta com `errors[].message` de GraphQL |
| 2 | `xssprobe` | parâmetro refletido na resposta |
| 2 | `sstiprobe` | parâmetro refletido + motor de template no fingerprint |
| 2 | `nosqlienum` | login JSON + Mongo/Node no fingerprint |
| 2 | `uploadprobe` | formulário ou endpoint de upload |
| 2 | `oauthprobe` | rotas `/oauth`, `/authorize`, `/.well-known/openid-configuration` |
| 3 | `rceprobe` | parâmetro com nome de comando/host/arquivo (perfil CTF) |
| 3 | `racer` | endpoint de estado único (cupom, saque, voto) — só com aprovação |
| 3 | `desync`, `cachepoison` | proxy/CDN na frente — só com aprovação |
| 3 | `promptprobe` | endpoint de chat/LLM detectado |
| 3 | `wafprobe`, `urlbend`, `aclbypass` | 403 em rota que existe |
| 4 | `formbrute`, `smbbrute`, `otpbrute`, `wpcrack` | serviço correspondente + `-brute` |
| 4 | `s3cli`, `awscall`, `awsreq`, `ec2ic` | credencial ou bucket de nuvem em loot |

Fora da lista de propósito: `visual-web`, `h1pick`, `cockpitcli`,
`pspy` (não são sondas de alvo remoto).

### Pronto quando

`ctfmotor -esteira-dump` mostra a regra, `ctfmotor -esteira-check` passa, a
esteira consegue desligá-la, e o perfil bounty respeita a taxa em todas.

**Fechamento (2026-11-11):** ligadas ao motor, com etapa na esteira e teste:
`corsprobe`, `jwtprobe`, `gqlprobe`, `oauthprobe`, `authzprobe`, `xssprobe`,
`sstiprobe`, `rceprobe`, `uploadprobe`, `racer` (destrutiva; requisição crua
gerada do formulário de cupom/resgate/saque), `desync` (destrutiva),
`cachepoison` (intrusiva), `smbbrute` (só fora de DC, com `-brute`),
`otpbrute` (campo de código, com `-brute`), `wpcrack` (hash `$wp$`) e
`s3cli whoami` (medição de chave AWS, intrusiva). Ficam sem regra, por
decisão: `formbrute` (o `httpbrute` já cobre o formulário de login),
`nosqlienum` (extrator que exige um oráculo de login já identificado — é passo
de operador, depois de um achado de NoSQLi), `awscall`, `awsreq` e `ec2ic`
(exigem estar dentro da AWS, via IMDS ou instância). O seed da esteira
numerava como se a pasta estivesse vazia e repetiu número três vezes; agora
lê os números em uso (`etapasEmUso`).

**Andamento (2026-11-11):** entraram as quatro de leitura que não dependem de
nada novo — `cors-probe` (corsprobe, `-rate 5`, até 6 endpoints de API por
host, a raiz na falta deles), `jwt-probe` (jwtprobe offline com
`Passwords/scraped-JWT-secrets.txt`; sem `-u`, forjar contra o servidor fica
para outra decisão), `graphql-probe` (gqlprobe na rota conhecida ou na raiz) e
`oauth-metadata` (oauthprobe `-metadata` quando um redirect traz client_id e
redirect_uri). Cada uma tem etapa na esteira (gerada por `-esteira-seed`) e
teste em `fase6_test.go`; o mundo sintético do `-check` ganhou os fatos que as
acordam. Ficam pendentes, por dependência: `xssprobe`, `sstiprobe`,
`rceprobe` e `nosqlienum` precisam do fato `parametro` (Fase 7);
`authzprobe` precisa de identidades (Fase 7); `uploadprobe` precisa de
formulário de upload como fato; `racer`, `desync` e `cachepoison` só com
aprovação (Fase 8); os de credencial e nuvem (`formbrute`, `smbbrute`,
`s3cli`…) ainda não foram mapeados.

---

## Fase 7 — Mais autonomia e mais superfície testada

1. **Sessão autenticada como fato.** Credencial aceita (`login-fraco`, cadastro
   no painel, token em loot) gera o fato `sessao` com cookie/cabeçalho. As regras
   `dirfuzz`, `web-loot`, `rest-id`, `openapi-authz` e as da fase 6 rodam de novo
   com a sessão, com chave de deduplicação separada da corrida anônima.
2. **Duas identidades por alvo.** O painel já guarda credenciais por alvo
   (`visual-web/credenciais.go`); acrescentar papel (`usuario`, `admin`) e
   rótulo. Com A e B, o motor despacha `authzprobe` em todo endpoint com id e
   compara A×B e A×anônimo.
3. **Parâmetros como fato.** Extrair de formulários HTML, do bundle (webloot),
   do OpenAPI e do histórico de tráfego. Fato `parametro {url, nome, onde,
   refletido}`; as sondas de injeção são despachadas por parâmetro, com teto por
   host.
4. **Cadeia com pré-requisitos.** Estrutura `cadeia {passos[], depende_de}` na
   fila: o passo só entra quando o fato do anterior existe. A IA (`propor`)
   pode devolver uma cadeia em vez de uma ação solta; cada passo passa pelos
   trilhos como qualquer ação.
5. **Rejulgamento por evidência.** Achado `duvidoso` com `faltam[]` preenchido
   vira pendência; quando chega fato que responde a um item, o achado volta
   sozinho à validação.

**Andamento (2026-11-11):**

- Item 2 feito: `-identidades <arq>` no motor (JSON com nome, papel e
  headers); a regra `authz-idor` roda o `authzprobe` em todo endpoint com
  identificador no caminho (número, UUID, ObjectId), até 10 por host — com
  duas identidades, A dona contra B; com uma, A contra sem sessão. No painel,
  credencial do tipo "sessão HTTP" com papel; o painel grava
  `<alvo>/identidades.json` (0600) e passa só o caminho.
- Item 1 em parte: a sessão vem do operador (não ainda de login descoberto
  pela corrida) e vai ao `cors-probe`; refazer `dirfuzz`/`web-loot` logados
  ficou para depois.
- Segurança que entrou junto: `Action.Segredos` + `ArgsRedigidos()`. Trilha,
  NDJSON, `logs/json`, cabeçalho do log, painel e prompt da IA veem
  `Cookie: ‹segredo›`; só o processo da ferramenta recebe o valor. O argv da
  ferramenta ainda é visível no `ps` da máquina enquanto ela roda — o
  `corsprobe` e o `authzprobe` só aceitam `-H`.
- Pendentes: itens 3 (parâmetro como fato), 4 (cadeias) e 5 (rejulgamento).

---

## Fase 8 — Ideias do artex-global

Referência: <https://github.com/jiwoochris/artex-global> (lido só o README).

Decisão: **aproveitar ideias, não código.**

- Licença AGPL-3.0: copiar código obriga a mesma licença se a ferramenta for
  distribuída ou oferecida como serviço.
- É fork de um projeto cujo repositório original está fora do ar, e o README
  cita uma notícia ligando o original a uma investigação de vazamento. Não rodar
  `install.sh` nem o binário fora de uma VM isolada.
- Lá o LLM dirige tudo com Bash livre; aqui o motor é determinístico e a IA é
  auditora cercada por lista branca. Esse desenho fica.

| ideia | como entra aqui | depende de |
|---|---|---|
| Grafo de ativos compartilhado entre tarefas | Banco local (SQLite) com domínio → subdomínio → IP → serviço → endpoint, alimentado pelos fatos; uma corrida nova começa do que já se sabe | — |
| Grafo de exploração ancorado nos ativos | Tela "por quê": objetivo → ação → fato → achado, navegável a partir de qualquer ativo | grafo de ativos |
| Lista de tarefas do planner com pré-requisitos | A cadeia da fase 7 | fase 7 |
| Proxy que grava o tráfego | As ferramentas saem por um proxy local do painel; cada requisição fica gravada e reexecutável no HTTP Studio (`visual-web/httpstudio.go`) | — |
| Portão de aprovação de ferramenta — **feito** | Classe de risco por regra (`leitura`, `intrusiva`, `destrutiva`); no perfil bounty as intrusivas ficam pendentes no painel até um clique | fase 5 (perfis) |
| Pool de LLMs | A fase 2 | fase 2 |
| Regras de detecção do que a ferramenta faz | Anexo opcional do relatório: "como detectar o que foi feito" por classe de teste | — |

---

## Fase 9 — Forja: por CVE e por julgamento da IA

Objetivo: o motor cria a ferramenta que falta e a usa na mesma corrida, em dois
casos:

- encontrou uma CVE que dá para explorar e não há prova pronta para ela;
- **a IA julgou que falta uma ferramenta**, com ou sem CVE: um serviço, um
  protocolo, um fluxo da aplicação ou uma cadeia de passos que nada no arsenal
  cobre.

Tudo que for criado sai num relatório que diz o que foi criado e por quê (9.10).
Hoje nenhum dos dois casos funciona de ponta a ponta.

### Diagnóstico

- **Pelo painel a forja é sempre recusada.** O container do `visual-web` não
  tem `docker`, `go` nem `gofmt`, e o `/var/run/docker.sock` não está montado.
  `valeForjar` (`ctfmotor/forja.go:157`) recusa antes de chamar a IA. A corrida
  de teste teve um `forja.recusada`.
- **Não existe caminho de CVE para forja.** Os dois gatilhos são a regra
  `forja-servico` (porta aberta sem ferramenta no arsenal,
  `ctfmotor/rules.go:1669`) e `forjaPorFerramentaAusente` (a IA pediu uma
  ferramenta que não existe). Achado `cve-kev`/`cve-nvd` não aciona nenhum.
- **O caminho de CVE é curto.** A regra `cve-exploit` (`ctfmotor/rules.go:1789`)
  chama o `cveexploit`, cujo registro (`cveexploit/registro.go`) tem quatro
  provas: duas do Apache HTTP Server, Shellshock e Struts. Qualquer outra CVE
  termina sem veredito; as duas execuções do teste terminaram "vazio".
- **O `cvecheck` aponta CVE errada.** No teste marcou como `high`
  CVE-2023-36802 (Microsoft Streaming Service) e CVE-2014-4077 (Microsoft IME)
  num alvo `nginx/1.24.0 (Ubuntu)`. O casamento é por termo no banner
  (`cvecheck/kev.go`, `casaTermo`), sem produto nem faixa de versão.
- **Uma tentativa só.** Em `materializar`, falha de `gofmt`, `go vet` ou
  `go build` apaga o diretório e encerra; reprovação no alvo falso também
  encerra. A porta é marcada `SemFerramenta` e não pede forja de novo na corrida.
- **Estreia fraca.** `estrearEmFalso` aprova qualquer saída com uma linha NDJSON
  que tenha `kind`, inclusive uma linha de erro.
- **Alvo falso escolhido pelo modelo.** `teste_imagem` vem da resposta da IA,
  cujo prompt carrega banner colhido do alvo, e vai direto para `docker run`.
- **Nada persiste nem é reaproveitado.** `/opt/programas` não é volume no
  `docker-compose.yml`, então a ferramenta forjada some ao reconstruir a imagem.
  Mesmo persistida, nenhuma regra a despacha na corrida seguinte.
- **Só sonda.** A ferramenta forjada entra na fila em fase `enum`, com TTL de
  5 minutos, sem `os/exec` e sem brute. Serve para bounty; para CTF falta a
  classe de exploração.

O que fica como está: o motor escreve o arquivo e a IA só devolve texto, o
parse real dos imports, o build sem rede (`GOPROXY=off`), a conta de orçamento
(`margemDeUso`) e a estreia obrigatória fora do alvo real.

### 9.1 — Casamento de CVE confiável (`cvecheck`)

1. Extrair do banner o par produto + versão (`nginx 1.24.0`, `Apache 2.4.49`,
   `OpenSSH 9.6p1`) em vez de comparar termos soltos.
2. Casar contra o produto da CVE (vendor/product do KEV; CPE do NVD) e, quando a
   fonte traz faixa de versão, exigir que a versão esteja dentro dela.
3. Três níveis de saída:
   - `cve-confirmavel` — produto casa e versão está na faixa: candidata a
     exploração;
   - `cve-suspeita` (`low`) — produto casa, faixa desconhecida;
   - nada — produto não casa.
4. Só `cve-confirmavel` acorda `cve-exploit` e a forja.
5. Teste de regressão: os banners da corrida de teste (`nginx/1.24.0 (Ubuntu)`,
   `BaseHTTP/0.6 Python/3.12.3`) não podem gerar CVE de produto Microsoft.

### 9.2 — Forja habilitada no painel — **feito com a opção (a)**

1. Imagem do `visual-web`: incluir a toolchain Go (a mesma versão do estágio de
   build) e o cliente `docker`.
2. Decidir onde a forja compila e sobe o alvo falso. Duas opções:
   - **(a)** montar `/var/run/docker.sock` no container. Simples, mas dá ao
     painel controle do Docker do host — aceitar só no perfil CTF;
   - **(b)** serviço de forja no host, ao lado do `hermes`, recebendo o pedido
     por HTTP local. Mais trabalho, isola o painel. **Recomendado.**
3. O painel mostra, antes de iniciar a corrida, se a forja está disponível e por
   que não (hoje a recusa só aparece no meio da trilha).

### 9.3 — Três degraus de exploração

A regra `cve-exploit` passa a escolher o degrau mais barato que serve:

| degrau | o que é | custo | quando |
|---|---|---|---|
| 1 | Registro fixo do `cveexploit` | zero | a CVE está no registro |
| 2 | **Prova declarativa**: JSON escrito pela IA, interpretado pelo `cveexploit` | uma chamada de IA, sem compilar | CVE web que se prova com uma ou poucas requisições |
| 3 | **Forja completa** em Go | chamada longa + build + alvo falso | protocolo binário, vários passos com estado, desserialização |

Formato da prova declarativa (`cveexploit -prova arquivo.json`):

```json
{
  "cve": "CVE-2021-41773",
  "produto": "Apache HTTP Server 2.4.49",
  "efeito": "GET com travessia codificada lendo /etc/passwd",
  "destrutivo": false,
  "passos": [
    {
      "metodo": "GET",
      "caminho": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",
      "headers": {},
      "corpo": ""
    }
  ],
  "confirma_se": {"status": 200, "corpo_regex": "root:.*:0:0:"},
  "controle_negativo": {
    "caminho": "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/nao-existe-7f3a",
    "espera": {"status_diferente_de": 200}
  },
  "extrai": [{"nome": "passwd", "regex": "(?s).*"}]
}
```

Regras do interpretador:

- só HTTP(S), só contra a URL do alvo já em escopo (o `Guard` confere de novo);
- `destrutivo: true` exige `-force`, como no registro;
- sem `controle_negativo` a prova não confirma, no máximo dá indício;
- número de passos e tamanho de corpo com teto;
- nova tarefa `provar` no `analista`, com a rota `provar` no roteamento da
  fase 2 (modelo pesado por padrão).

### 9.4 — Material de referência para o modelo

Hoje o payload da forja leva só host, porta, serviço, banner e classe. Para CVE
o modelo precisa do que a falha é. Quem busca é o **motor**, nunca a IA (o
backend continua sem ferramenta):

1. Descrição e referências do NVD/KEV (o `cvecheck` já consulta as duas fontes;
   passar o registro adiante no achado).
2. Texto de PoC pública, quando houver, de fontes em lista fixa. Opcional,
   ligado por flag (`-forja-referencias`), com teto de tamanho, porque a busca
   sai para a internet.
3. O payload ganha `cve`, `descricao`, `referencias[]`, `poc_texto`,
   `versao_alvo` e `url_alvo`.
4. O texto de PoC é entrada não confiável: vai delimitado no prompt, e a
   validação do código devolvido não muda.

### 9.5 — Laço de reparo

1. `forjar` vira um laço de até N tentativas (padrão 3) dentro do mesmo teto.
2. A cada falha, o motor devolve ao analista o código anterior e o erro exato:
   saída do `go vet`/`go build`, ou o comando, a saída e o motivo da reprovação
   no alvo falso.
3. O analista ganha o modo `forjar -reparo` (mesma tarefa, prompt de correção).
4. O diretório só é apagado quando as tentativas acabam; cada tentativa fica na
   trilha (`forja.tentativa`, com número e motivo).
5. A porta só é marcada `SemFerramenta` depois da última tentativa. O mesmo
   laço vale para a prova declarativa do degrau 2.

### 9.6 — Estreia com controle positivo e negativo

1. A ferramenta (ou a prova) tem de produzir, contra o alvo falso vulnerável,
   pelo menos um dos tipos declarados em `eventos`. Linha `kind:error` ou
   `kind:end` com `ok:false` não conta.
2. Para CVE: segundo container com a versão corrigida, contra o qual a
   ferramenta **não** pode confirmar. Passar nos dois é o critério.
3. Alvo falso de fonte confiável: `teste_imagem` é aceita só se estiver numa
   lista (`ctfmotor/json/motor-forja.json`): imagens oficiais por nome e os
   ambientes do vulhub por CVE. Fora da lista a forja é recusada com o motivo.
4. Suporte a ambiente de mais de um container (compose), que é o formato do
   vulhub.
5. O container de teste roda sem acesso à rede do alvo (rede Docker própria,
   publicado só em `127.0.0.1`).

### 9.7 — Persistir e reaproveitar

1. Ferramentas forjadas e provas declarativas vão para `programas/forjadas/`,
   montado como volume no `docker-compose.yml`.
2. Cada uma traz um manifesto `forja.json`: CVE, produto, faixa de versão,
   argv, eventos, imagem de teste, data, corrida de origem, hash do código.
3. No início da corrida o motor lê os manifestos e gera as regras: CVE e
   produto casando → despacha a ferramenta já pronta, sem chamar a IA.
4. Painel: aba "forjadas" com listar, ver código, desativar, apagar e
   "promover" (copiar para `programas/<nome>` como ferramenta permanente).
5. Prova declarativa que confirmou em corrida real pode ser promovida ao
   registro fixo do `cveexploit`.

### 9.8 — Perfil CTF: classe de exploração

Ligado só pelo perfil CTF da fase 5 (flag `-forja-explorar`); no bounty a forja
continua produzindo apenas prova não destrutiva.

1. O pedido de forja ganha `classe`: `sonda` (como hoje) ou `exploracao`.
2. `exploracao` pode provar execução de comando (eco de marcador aleatório),
   ler arquivo arbitrário e disparar shell reversa para o `revlistener`.
3. Novos tipos de evento que o motor absorve: `rce` (com o canal para repetir o
   comando), `arquivo-lido`, `shell`. Eles acordam o pós-exploração existente
   (`ctfmotor/postexploit.go`, `privesc`).
4. A ferramenta entra na fila em fase `exploit`, com TTL próprio, e continua
   passando por `Guard`, escopo e auditoria.
5. `os/exec` continua proibido: executar comando **no alvo** não exige executar
   processo na máquina do operador.
6. Com a aprovação por classe de risco da fase 8, `exploracao` fica pendente até
   um clique quando o perfil não for CTF.

### 9.9 — Forja por julgamento da IA (não só CVE)

A forja não fica presa a CVE nem a porta sem ferramenta. Qualquer ponto em que
a IA olha a base de fatos pode pedir uma ferramenta nova.

1. **Verbo explícito.** As tarefas `escolher` e `propor` e os gates `g0-plano`
   e `g3-fato` ganham o verbo `forjar`, com pedido estruturado:

   ```json
   {
     "verbo": "forjar",
     "o_que_falta": "cliente do protocolo X na porta 8648 / automação do fluxo de checkout em 3 passos",
     "porque": "nenhuma ferramenta do arsenal fala este protocolo; o banner indica ...",
     "fatos": ["porta:93.152.209.6:8648", "achado:rest-id:/api/pedidos/{id}"],
     "espera": "listar recursos sem autenticação",
     "classe": "sonda",
     "ganho": "high"
   }
   ```

   Hoje o único jeito de a IA pedir é citar uma ferramenta inexistente e cair em
   `forjaPorFerramentaAusente` — um efeito colateral, não um pedido.
2. **Amarrada a fato, não a porta.** `valeForjar` exige hoje uma porta única
   aberta. Passa a aceitar qualquer fato da base como âncora: porta, endpoint
   web, parâmetro, sessão, achado. O pedido sem nenhum fato existente continua
   recusado — forjar sobre hipótese segue proibido.
3. **Dois tipos de alvo de teste.**
   - serviço de rede: container, como hoje;
   - **aplicação web**: quando não existe imagem do alvo, a estreia usa um
     servidor falso gerado a partir do tráfego já gravado da própria corrida
     (respostas reais reproduzidas em `127.0.0.1`). A ferramenta precisa
     produzir o evento esperado contra a reprodução antes de tocar o alvo real.
4. **Conferir que realmente falta.** Antes de gastar a chamada longa, o motor
   pergunta ao classificador (fase 2) se alguma ferramenta de `ja_existem`,
   pelo `-h`, já cobre o pedido. Se cobre, o pedido vira proposta de uso dessa
   ferramenta, e o relatório registra "não forjada: já existia X".
5. **Orçamento próprio.** `-forja-max` (quantas por corrida) e `-forja-teto`
   continuam valendo; o pedido da IA entra na mesma conta de `margemDeUso`. No
   painel, um seletor: forja desligada / só CVE / CVE e julgamento da IA.
6. **Mesmas cercas.** Lista de imports proibidos, build sem rede, estreia fora
   do alvo real, `Guard` e escopo valem igual. A classe `exploracao` (9.8)
   continua exigindo o perfil CTF, peça quem pedir.

### 9.10 — Relatório do que foi criado e por quê

Toda corrida com forja ligada grava `forja-relatorio.md` e
`forja-relatorio.json` na pasta do alvo. Uma entrada por pedido, **inclusive os
recusados e os que falharam**:

| campo | conteúdo |
|---|---|
| `nome`, `tipo` | nome da ferramenta; `prova-declarativa` ou `ferramenta-go` |
| `origem` | `cve` (qual), `porta-sem-ferramenta`, `ia-pediu` (qual tarefa ou gate) |
| `porque` | a justificativa da IA, literal |
| `fatos` | os fatos da base que ancoraram o pedido |
| `modelo` | qual modelo escreveu, e se houve escalada (fase 2) |
| `tentativas` | cada rodada do laço de reparo, com o erro que a reprovou |
| `teste` | alvo falso usado, comando executado, eventos produzidos, resultado do controle negativo |
| `uso_no_alvo` | comando real, eventos absorvidos, achados gerados |
| `resultado` | `criada-e-usada`, `criada-sem-resultado`, `reprovada-no-teste`, `recusada` (com a conta que recusou), `nao-forjada-ja-existia` |
| `custo` | tempo de inferência, de build e de teste |
| `onde` | caminho do código e do manifesto, hash |

Onde aparece:

1. **Painel:** aba "forja" no alvo, com a lista, o motivo, o código e o botão de
   promover ou apagar (9.7).
2. **Relatório de entrega** (`visual-web/relatorio.go`): seção "ferramentas
   criadas nesta avaliação", só com as usadas, para o cliente saber que um
   achado veio de ferramenta feita sob medida.
3. **Trilha:** os eventos `forja.*` continuam; o relatório é a visão
   consolidada deles, não uma fonte paralela.

### Testes

- Forja por julgamento: pedido `forjar` vindo de `propor` com âncora em
  endpoint web é aceito; sem fato na base é recusado; pedido que duplica
  ferramenta existente vira proposta de uso.
- Relatório: uma corrida com um pedido aceito, um reprovado no teste e um
  recusado gera as três entradas, cada uma com o motivo.
- `cvecheck`: tabela de banners × CVEs com os três níveis de saída.
- `cveexploit`: interpretador contra servidor HTTP falso — confirma, não
  confirma sem controle negativo, recusa destrutivo sem `-force`, recusa URL
  fora do alvo.
- `ctfmotor/forja_test.go`: laço de reparo (primeira resposta não compila, a
  segunda passa); estreia reprova saída só com `kind:error`; imagem fora da
  lista é recusada; manifesto gera regra na corrida seguinte.
- Ponta a ponta com um ambiente do vulhub: CVE detectada → prova declarativa →
  confirmada com evidência → evento absorvido.

### Andamento (2026-11-11)

- **9.1, em parte:** o `cvecheck` passou a exigir o PRIMEIRO termo
  significativo do produto (o que o distingue) em vez de qualquer termo. Era
  isso que punha CVE de Windows num nginx: "Streaming Service Proxy" casava
  pelo `proxy` de `http-proxy`, e "Input Method Editor" pelo `method` de "501
  Unsupported method". Conferido com o KEV real: os banners do incidente
  davam as duas CVEs e agora não dão nenhuma; o Tomcat continua casando as
  dele. Faixa de versão (CPE do NVD) e os três níveis de saída ficam
  pendentes.
- **9.2:** feito antes (volume, Go, docker.sock).
- **9.3, degrau 3:** o `cveexploit` emite `cve-sem-prova` (info) quando não tem
  prova registrada, e a regra `cve-forja` (com `-forjar`) pede à forja a
  checagem, com a CVE e o resumo do KEV como especificação; o prompt manda
  escrever prova pela resposta + controle negativo, nada destrutivo. O
  degrau 2 (prova declarativa em JSON) está pendente.
- **9.5:** a forja tenta até 3 vezes dentro do mesmo teto; a cada falha de
  validação, build ou alvo falso, o código anterior e o erro literal voltam
  ao modelo. Esforço acima do teto não é reparado.
- **9.9:** forja sem CVE já funcionava por dois caminhos (porta sem
  ferramenta e ferramenta que a IA pediu e não existe); o verbo `forjar`
  explícito nos gates fica pendente.
- **9.10:** cada pedido — criado, reprovado ou recusado — vai para
  `<saida>/forja-relatorio.json` e `forja-relatorio.md`, com origem, lacuna,
  justificativa da IA, cada tentativa e onde parou, argv e custo. A aba no
  painel e a seção no relatório de entrega ficam pendentes (o arquivo já é
  legível pela rota de arquivos do alvo).
- **9.3 degrau 2 (prova declarativa):** feito. O `cveexploit -prova <arq.json>`
  interpreta uma prova em JSON (passos HTTP + `confirma_se` + `controle_negativo`);
  sem controle negativo, no máximo indício. A tarefa `provar` do analista a
  escreve, e a regra `cve-prova` do motor tenta esse caminho barato ANTES da
  `cve-forja` (degrau 3): só quando a prova não confirma é que a forja de
  código entra. Testado contra servidor HTTP falso.
- **9.6:** feito. A imagem do alvo falso só é aceita se for oficial, `vulhub/`,
  `bitnami/`, `library/` ou `greenmail/`, ou um prefixo liberado em
  `-forja-imagens`; o resto é recusado. O pedido pode trazer
  `teste_imagem_corrigida`, e a ferramenta roda contra ela também: confirmar a
  CVE na versão corrigida reprova a forja (o controle negativo).
- **9.7:** feito. Ao criar, a forja grava `programas/<nome>/forja.json`
  (manifesto: CVE/serviço, argv, imagem). A regra `forjada-reuso` lê os
  manifestos no início da corrida e despacha a ferramenta de novo quando a
  mesma CVE sem prova ou o mesmo serviço reaparece — sem chamar a IA.
- **9.10 painel:** feito. `GET /api/alvos/{id}/forja` lê o
  `forja-relatorio.json`, a tela do alvo tem a seção "Ferramentas criadas pela
  forja", e o relatório de entrega gerado pela IA recebe o `forja-relatorio.md`
  junto da trilha.
- Pendentes de verdade: 9.4 (buscar referências do NVD/PoC pública e pô-las no
  prompt — sai para a internet, precisa de flag e de cuidado com texto não
  confiável) e 9.8 (classe `exploracao` com shell para o `revlistener` no
  perfil CTF — a mais arriscada da fase).

### Pronto quando

Num laboratório com uma CVE fora do registro fixo, a corrida detecta a CVE,
gera a prova ou a ferramenta, aprova no alvo falso (vulnerável confirma,
corrigido não), confirma no alvo real com evidência, e a corrida seguinte
reutiliza o que foi forjado sem chamar a IA.

Num alvo sem CVE nenhuma, a IA pede uma ferramenta para algo que o arsenal não
cobre, ela é criada, testada e usada, e o `forja-relatorio.md` explica o que
foi criado, por quê, e o que rendeu.

---

## Fase 10 — Saúde do arsenal: toda ferramenta funciona

Objetivo: saber, de forma automática, que cada ferramenta de `programas/` —
as que existem e as que a forja criar — compila, passa nos testes e cumpre o
contrato que o motor espera.

### Validação feita em 2026-11-11

Rodada num container `golang:1.23-bookworm` descartável, com o fonte montado
só para leitura (a máquina não tem Go instalado fora do Docker):

| checagem | resultado |
|---|---|
| `go build` | 76 de 76 compilam |
| `go vet` | 76 de 76 limpos |
| `go test` | 46 suítes existem; 44 passam; 2 falham por causa do ambiente (abaixo) |
| `-h` responde | 73 de 73 testadas |
| binário presente | todos, no host e no container do painel |

Nenhuma ferramenta está quebrada. O que apareceu são lacunas no processo que
deixariam uma quebra passar despercebida:

1. **`build.sh` não compila 25 programas.** A lista `TOOLS` deixa de fora
   `aclbypass`, `apisurf`, `awscall`, `awsreq`, `cachepoison`, `desync`,
   `ec2ic`, `ghdork`, `gopherpwn`, `gqlprobe`, `ldapinject`,
   `nosqlienum`, `oauthprobe`, `otpbrute`, `promptprobe`, `pspy`, `s3cli`,
   `snmpenum`, `sqlidump`, `timeroast`, `urlbend`, `visual-web`, `viteleak` e
   `wpcrack`. Dois deles, `snmpenum` e `timeroast`, são despachados por regras
   do motor.
2. **Seis binários no host estão mais velhos que o fonte:** `aclbypass`,
   `desync`, `gopherpwn`, `gqlprobe`, `oauthprobe`, `urlbend` (todos fora do
   `build.sh`). Rodar à mão usa código antigo.
3. **30 programas não têm nenhum teste:** `awscall`, `awsreq`, `awssigcrack`,
   `blindsqli`, `botpwn`, `cockpitcli`, `ec2ic`, `flasksigcrack`, `gopherpwn`,
   `gqlprobe`, `gqlsuggest`, `hashcrack`, `httpbrute`, `ldapinject`,
   `mongoprobe`, `navcap`, `nosqlienum`, `oobcatch`, `otpbrute`, `portscan`,
   `pspy`, `redisprobe`, `s3cli`, `smbinfo`, `snmpenum`, `suparealtime`,
   `tcprelay`, `timeroast`, `viteleak`, `wpcrack`. Vários são centrais
   (`portscan`, `httpbrute`, `blindsqli`, `hashcrack`).
4. **Dez programas não anunciam `-json` no `-h`:** `awscall`, `awsreq`,
   `awssigcrack`, `ec2ic`, `flasksigcrack`, `pspy`, `s3cli`, `tcprelay`,
   `viteleak`, `wpcrack`. Sem NDJSON o motor não absorve o que eles acham, e
   eles não podem ganhar regra na fase 6.
5. **Dois testes dependem do ambiente:**
   - `ctfmotor` `TestGateEconomicoRecusaComMotivo` (`forja_test.go:307`) falha
     onde não há `docker` no `PATH`, porque `valeForjar` consulta o sistema de
     verdade;
   - `privesc` `TestSudoEscrevivelRestauraOArquivo` (`escalar_test.go:445`)
     cria o arquivo com `0o775` e espera `0o775`, o que só vale com umask 002;
     com umask 022 o arquivo nasce `0o755` e o teste acusa mudança de
     permissão que não houve.
6. **A imagem do painel tolera falha de compilação em silêncio.** O laço do
   `visual-web/Dockerfile` continua quando um programa não compila (por causa
   do `wpcrack` sem rede); uma ferramenta pode sumir da imagem sem ninguém ver.
7. **16 programas sem `README.md`:** `awscall`, `awsreq`, `ctf-host`, `ec2ic`,
   `gqlprobe`, `ldapinject`, `nosqlienum`, `otpbrute`, `pspy`, `s3cli`,
   `snmpenum`, `timeroast`, `viteleak`, `wafw00f`, `wpcrack`. O analista usa o
   `-h` e a documentação para saber o que a ferramenta faz.

### 10.1 — `build.sh` descobre em vez de listar — **feito**

1. Trocar a lista fixa por descoberta: todo diretório com `main.go` é compilado.
   Uma lista curta de exclusão, com o motivo de cada item, substitui a lista de
   inclusão que envelhece.
2. Modo `build.sh check`: compila para um diretório temporário, roda `go vet` e
   `go test`, e sai com erro se qualquer programa falhar. Não sobrescreve
   binário.
3. Modo `build.sh docker`: o mesmo, dentro de um container Go, para a máquina
   sem Go instalado (foi assim que esta validação rodou).
4. `build.sh` avisa quando um binário existente está mais velho que o fonte.

### 10.2 — Testes que não dependem da máquina — **feito**

1. `ctfmotor/forja.go`: a consulta ao Docker vira uma função substituível no
   `Engine` (como `esperaEntreRodadas` já é `var` para o teste); o teste injeta
   "docker presente" e ganha um caso irmão para "docker ausente".
2. `privesc/escalar_test.go`: `os.Chmod(alvo, 0o775)` depois do `WriteFile`,
   para a permissão inicial não depender da umask.
3. Regra geral, com teste que a vigia: nenhuma suíte pode exigir `docker`,
   rede ou root sem se declarar e pular (`t.Skip`) quando o recurso falta.

### 10.3 — A imagem falha alto — **feito**

1. No `visual-web/Dockerfile`, a falha de compilação só é tolerada para os
   programas numa lista explícita (hoje, `wpcrack`). Qualquer outro que falhe
   quebra o build da imagem.
2. Ao final do estágio de build, um passo confere que cada diretório com
   `main.go` tem binário em `/out`, e imprime a lista do que ficou de fora.
3. `GET /api/saude` do painel passa a devolver quantas ferramentas existem,
   quantas têm binário e quais faltam.

### 10.4 — Contrato único de ferramenta, verificado — **parcial**

**Andamento (2026-11-11):** `build.sh contrato` confere em cada binário que o
`-h` responde e anuncia `-json`, com exceções justificadas em
`arsenal-excecoes.txt` (o painel, o revezador, o ctf-host, o tcprelay, o
pspy). Ele aponta hoje 8 ferramentas sem NDJSON — `awscall`, `awsreq`,
`awssigcrack`, `ec2ic`, `flasksigcrack`, `s3cli`, `viteleak`, `wpcrack` —,
que precisam ganhar a saída ou uma justificativa. O `arsenalcheck` com
execução contra porta fechada (item 1) e o teste de `EVENTOS.md` (item 4)
estão pendentes.

O contrato que o motor já pressupõe, escrito e conferido por máquina:

| item | regra |
|---|---|
| `-h` | responde, com código de saída 0 ou 2, e lista todas as flags |
| `-json` | existe; com ele a saída é NDJSON, uma linha por evento, todas com `kind` e `tool` |
| eventos | só tipos descritos em `EVENTOS.md` |
| fim | última linha `kind:end` com `ok` verdadeiro ou falso e, se falso, `err` |
| alvo inalcançável | termina dentro do timeout, com `end ok:false`, sem travar e sem pânico |
| flags | antes do alvo posicional (o `flag.Parse` ignora o que vem depois) |
| código de saída | 0 quando rodou, mesmo sem achado; diferente de 0 só em erro de uso ou de execução |

1. Novo programa `arsenalcheck` (ou `ctfmotor -arsenal-check`): para cada
   ferramenta, confere `-h`, a presença de `-json`, e roda uma vez contra
   `127.0.0.1` numa porta fechada, exigindo NDJSON válido e término no prazo.
2. Exceções declaradas num arquivo (`arsenal.json`): ferramenta que não é sonda
   (`visual-web`, `revezador`, `ctf-host`, `tcprelay`, `revlistener`, `pspy`)
   fica isenta dos itens que não se aplicam, com o motivo escrito.
3. Os dez programas sem `-json` ganham a saída NDJSON ou entram na lista de
   exceções com justificativa.
4. `EVENTOS.md` ganha um teste que varre os `jsonout.go` e acusa tipo de evento
   emitido e não documentado.

### 10.5 — Teste de fumaça por ferramenta

1. Cada ferramenta ganha `smoke.json`: a imagem ou servidor falso contra o qual
   ela roda, o argv e o evento mínimo esperado. É o mesmo formato que a forja
   já usa para estrear (`teste_imagem`, `teste_porta`, `eventos`).
2. `arsenalcheck -smoke` executa todos. Para ferramenta web, o alvo falso é um
   servidor `httptest` embutido com a falha correspondente; para serviço, um
   container da lista aceita (9.6).
3. Prioridade para as 30 sem teste nenhum, começando pelas que o motor
   despacha: `portscan`, `httpbrute`, `blindsqli`, `hashcrack`, `redisprobe`,
   `mongoprobe`, `smbinfo`, `snmpenum`, `timeroast`.
4. Os laboratórios que já existem em `labs/` e `labs-desafios/` servem de alvo
   de regressão: uma corrida curta do motor contra um laboratório conhecido tem
   de reencontrar os achados conhecidos.

### 10.6 — Ferramenta forjada entra pela mesma porta

Garantia para o que ainda vai ser criado:

1. A forja (fase 9) só declara a ferramenta pronta depois de ela passar no
   `arsenalcheck` — o mesmo contrato das existentes, não um critério próprio.
2. O manifesto `forja.json` (9.7) já é o `smoke.json` dela: ferramenta forjada
   nasce com teste de fumaça, por construção.
3. No início de cada corrida o motor roda o `arsenalcheck` rápido (só `-h` e
   contrato, sem fumaça) sobre as ferramentas que as regras ligadas usam, e
   desliga a regra cuja ferramenta falha, com aviso na trilha e no painel — em
   vez de descobrir no meio da corrida.
4. Ferramenta forjada reaproveitada de corrida anterior é reconferida antes do
   uso; se falhar (por exemplo, a versão do Go mudou), volta para o laço de
   reparo em vez de ser despachada.

### 10.7 — Painel

1. Tela "arsenal": uma linha por ferramenta, com compilada, data do binário,
   passou no contrato, passou na fumaça, tem regra no motor, é forjada.
2. Botão "validar tudo", que roda `arsenalcheck` e mostra o que falhou.
3. A tela de iniciar corrida avisa quando uma regra ligada depende de
   ferramenta que não passou.

### Pronto quando

`build.sh check` e `arsenalcheck` passam para todas as ferramentas numa máquina
sem Docker e com umask 022, a imagem do painel falha se alguma ferramenta não
compilar, e uma ferramenta forjada com defeito é barrada antes de ser usada.

---

### Andamento da Fase 8 (2026-11-11)

Entrou o portão de aprovação. Com `-aprovar`, ação de fase exploit, brute
force ou marcada pela regra (`Action.Risco`) não é despachada: vai para
`<saida>/aprovacoes.ndjson` (com o comando já redigido) e a corrida não
declara ponto fixo enquanto houver pedido esperando. O painel mostra a seção
"Aguardando aprovação" com "aprovar e rodar" e "negar", grava a decisão em
`aprovacoes-decisoes.ndjson`, e o motor a relê a cada onda; aprovada, a ação
ainda passa pelo Guard. O perfil bounty liga `-aprovar`; o CTF desliga. Com
isso `racer`, `desync` e `cachepoison` podem ganhar regra marcada
`destrutiva`, o que ainda não foi feito.

**Grafo de ativos (2026-11-12, SQLite por escolha do operador):** o painel
mantém `<dados>/ativos.db` com nós (domínio, subdomínio, IP, serviço,
endpoint), arestas (subdomínio, resolve, serve, endpoint) e em qual alvo cada
nó foi visto. Toda leitura da visão do motor absorve o que a corrida achou, de
forma idempotente. `GET /api/ativos?escopo=&q=` devolve o grafo. Ao iniciar o
motor, o painel exporta o que já se sabe do escopo para
`<alvo>/conhecidos.json` e passa `-conhecidos`; o motor semeia essas portas e
vhosts (nunca a 22) antes de planejar. O driver é `modernc.org/sqlite` v1.33.1
(Go puro, sem cgo; a v1.62 exige Go 1.26, e o arsenal é 1.22): só o painel o
carrega, o motor continua sem dependência. O painel foi de 11 para 16 MB.
Testado de ponta a ponta num container: corrida fictícia → 6 nós e 5 arestas →
segundo alvo do mesmo programa recebe `-conhecidos` → o motor semeia 3 ativos.
Dois travamentos encontrados e corrigidos no caminho: o pool tem uma conexão
só, e consulta aninhada com outro `rows` aberto esperava para sempre.

Pendentes, e cada um pede uma decisão de desenho antes do código:

- **Grafo de ativos persistente:** banco local. SQLite em Go puro traz uma
  dependência de módulo (o arsenal hoje é stdlib); a alternativa é um JSON por
  escopo. Escolher antes de começar.
- **Grafo de exploração (tela "por quê"):** depende do grafo de ativos.
- **Tráfego gravado por proxy local:** o `revezador` já intercepta a saída
  das ferramentas; a gravação pode morar nele ou num proxy novo.
- **Regras de detecção no relatório:** independe do resto.

## Fase 12 — Front no modelo B: cockpit + barra de comando

**Início:** 2026-11-12. **Fim:** 2026-11-12. O operador escolheu a proposta B
entre quatro (linha do tempo, cockpit, kanban, fluxo guiado). Todas as APIs do
servidor ficaram como estavam; a mudança é só em `visual-web/web/`.

O que mudou na tela do alvo:

- **Cabeçalho com números clicáveis:** esperando você, críticos + altos,
  achados, rodando, onda, portas, web, credenciais e ativos do escopo. Cada
  número rola até o cartão que o explica e o faz piscar. "Esperando você"
  acende em laranja: com `-aprovar`, o motor está parado nesse pedido.
  As ações destrutivas (limpar, remover, remover com arquivos) foram para um
  menu "⋯", que continua aberto durante as atualizações ao vivo.
- **Grade de cartões (12 colunas):** cada seção virou um cartão que rola por
  dentro e abre em tela cheia (⤢; Esc volta). `empacotar()` fecha as linhas,
  então a ausência de um cartão (sem forja, sem IA) não deixa buraco. A
  posição de rolagem de cada cartão sobrevive ao redesenho do SSE, e só pisca o
  cartão cujo conteúdo mudou (sem contar os dígitos, para o relógio não piscar
  a grade inteira).
- **Cartão "Corrida":** a faixa de ondas, a fila que o motor já decidiu (o
  antigo "próximo passo", que continua sendo decisão do motor e nunca do
  painel) e as últimas ações. Clicar numa ação abre a etapa na trilha.
- **Aprovação:** "Esperando você" lê um cache (`carregarExtras`) em vez de
  buscar a cada redesenho. Um relógio de 5 s cobre o pedido que o motor escreve
  sem gerar evento no SSE, e um aviso aparece quando chega pedido novo. A tecla
  **A** aprova e a **N** nega o primeiro pedido.
- **Terminal:** com uma shell viva, o cartão ocupa a largura inteira no topo.
  Sem shell, fica pequeno no fim da grade, porque é dele que sai a escuta.
- **Manual:** abre como cartão largo no topo, pelo botão ou pela barra de
  comando.

**Barra de comando (`paleta.js`, Ctrl+K ou `/`).** Uma busca só para aprovar ou
negar, rodar o motor nos perfis CTF e bounty (aperta o botão de perfil do
formulário, que fica à vista para conferir), abrir o Manual, abrir uma escuta,
abrir qualquer ferramenta do catálogo, ir a um achado (abre "Achados" em tela
cheia com o cartão destacado), a um ativo, a um cartão, a uma aba ou a outro
alvo, testar a IA e os proxies, e limpar ou remover o alvo (sempre pedindo
confirmação). A busca exige cada palavra inteira no texto, ou como subsequência
só no título e no nome do binário ("dfz" acha o dirfuzz). A melhor forma de
casar define a ordem.

**Aba Ativos (`ativos.js`).** É a tela do grafo de ativos da Fase 8. O grafo é
desenhado em camadas (domínio → subdomínio → IP → serviço → endpoint), em SVG
sem biblioteca, e a ordem dentro de cada coluna segue a posição média dos pais,
para cruzar menos linhas. O contorno tracejado marca ativo visto só em outra
corrida. A aresta tracejada é endpoint ligado pelo hostname, inferência do
painel e não fato do banco. A tela tem escopo, busca, filtro por tipo e tabela.
Clicar num ativo acende tudo acima e abaixo dele e mostra de onde ele veio,
com estas ações: copiar, abrir no estúdio HTTP (endpoint), abrir como alvo novo
e rodar uma ferramenta. O cockpit tem um cartão pequeno com o grafo do escopo
do alvo, mantido em cache de 15 s.

**Defeitos achados no teste ao vivo e corrigidos:**

- a faixa de ondas misturava a corrida anterior com a atual;
- o número de portas lia só as execuções do painel, e não o que o motor achou;
- a abertura automática do alvo, na carga da página, puxava de volta para Alvos
  a aba que o operador tinha acabado de abrir;
- os alvos sumiam da barra no celular (agora rolam de lado).

**Validação.** O painel foi compilado e rodado contra um Juice Shop local
(container descartado depois), com o motor no perfil bounty, `-mode full` e
`-aprovar`, disparado pela própria barra de comando. Resultado: 42 ondas, 13
achados, 32 URLs e 35 ativos no grafo, tudo atualizado ao vivo e sem erro no
console. Dois pedidos de aprovação simulados foram decididos pela tecla A e pela
barra de comando, e as duas decisões chegaram a `aprovacoes-decisoes.ndjson`.
Em 390 px de largura não há rolagem lateral. `node --check` passou nos scripts
e a suíte Go do visual-web passou (gofmt, vet, test).

**Para usar:** `docker compose up -d` em `visual-web/`. O `build.sh atualizar`
do entrypoint vê que `web/` é mais novo que o binário (os arquivos entram por
`go:embed`) e recompila o painel ao subir.

## Fase 13 — Forja para serviço sem imagem pronta, e o pedido do operador

**Iniciada e feita em 2026-11-12.** Motivo: na corrida contra 93.152.209.6 a
porta 111 (rpcbind) pediu o `rpcmap` e a forja morreu duas vezes. 1ª tentativa:
a IA escolheu `itsthenetwork/nfs-server-alpine` para o alvo falso e a validação
recusou (o prompt da forja comum nem listava as imagens aceitas). 2ª: não existe
imagem aceita que sirva rpcbind (nem oficial, nem vulhub, nem bitnami) e a forja
não tinha como subir o serviço de outro jeito; a IA usou a saída combinada
("esforço acima do teto", 120 > 80 min) e desistiu.

**O que mudou na forja**
- Campo novo `teste_preparo`: o `sh -c` que instala e sobe o serviço numa
  imagem aceita (na prática uma oficial de base: `debian:bookworm-slim`,
  `alpine:3`). Roda como `--entrypoint sh` no container descartável, sem
  privilégio nem volume, com `--memory 1g --pids-limit 512`; até 4000 bytes.
  Com preparo, o motor espera até 5 min o serviço atender (apt baixando).
- O pedido ao analista leva `imagens_aceitas` (padrão + `-forja-imagens`), e o
  prompt diz a lista, explica o preparo com exemplos (rpcbind precisa de
  `netbase` na slim) e avisa que serviço de kernel (nfsd) não sobe sem
  privilégio. O reparo não manda mais desistir por imagem recusada.
- A recusa de imagem ensina a saída (cita `teste_preparo` com exemplo) — é esse
  texto que volta ao modelo no reparo.
- Alvo falso: porta do host livre (antes era sempre a mesma do serviço; 111/80/22
  ocupadas no host reprovavam a forja), sem `--rm` para ler o log, e
  `esperarAlvoFalso` que (a) não confunde o docker-proxy sem destino com serviço
  (a conexão tem de sobreviver 1,5s ou mandar banner) e (b) se o container sai,
  devolve na hora o fim do log em vez de esperar o teto.
- O manifesto `forja.json` guarda o preparo (reaproveitamento da Fase 9.7).
- Bug achado no caminho: a linha `kind:forja` do analista não repassava
  `teste_imagem_corrigida` — o controle negativo da forja por CVE (9.6) nunca
  rodava. Agora repassa (junto com `teste_preparo`).

**Pedido do operador.** A retomada com um pedido escrito à mão na fila
(`{"origem":"operador","ferramenta":"rpcmap",...}`) virou forja e o G0 a
cortou: o payload do G0 não trazia a base, e o modelo leu "a ferramenta não
existe em programas/" como defeito. Correções:
- `OrigemOperador` ("OPERADOR" na trilha e no painel). Gates G0/G1 e vetos da
  IA não cortam pedido do operador; a opinião vai para a trilha
  (`GateRespeitouOperador`). Guard e escopo continuam valendo.
- Pedido do operador com ferramenta ausente vira forja mesmo com a porta já
  marcada por forja anterior (é o "tente de novo"), com chave própria.
- G0 recebe `base` e `portas` (lista `ip:porta/serviço`; o `summarize` só
  contava). O resumo da ação de forja diz que a ferramenta não existir é a
  premissa.

**Validação.** Suítes `analista` e `ctfmotor` verdes (gofmt, vet, test; para
o ctfmotor, monte o seclists em `/seclists`, senão 2 testes antigos falham por
ambiente). Teste de ponta a ponta com docker: `rpcsonda` forjada contra
`debian:bookworm-slim` + preparo do rpcbind, testada e enfileirada; preparo que
falha devolve o log em ~3s. Ao vivo: corrida pausada pelo painel, binários
trocados, retomada com o pedido do operador → `rpcmap` escrito, compilado e
testado (8 eventos) em 2m15s, e rodado contra 93.152.209.6:111. O rpcbind é
real e só tem o portmapper registrado (v2–v4, tcp/udp): sem NFS/mountd, a 111
fica testada e sem caminho (info).

**Pendente/ressalva:** a ferramenta forjada não precisa emitir `begin`/`end`, e
o `rpcmap` não emite (contrato `end_visto: false`); vale exigir isso no prompt.

## Fase 14 — A IA escolhe a wordlist

**Motivo.** A lista de cada etapa vinha do JSON da esteira, escrito antes de a
corrida conhecer o alvo. A IA via o dirfuzz bater uma lista de diretório contra
uma API e não podia trocá-la, nem escrever a lista que o próprio alvo sugere
(rotas do bundle JS, nomes do site para quebrar hash, subdomínios citados).

**O que mudou.**
- **Criar:** `"wordlists": [{"nome","palavras","porque"}]` na resposta do
  `escolher` (e do observador, pela fila) vira `<corrida>/wordlists/ia-<nome>.txt`.
  Tetos: 3 listas por resposta, 5000 palavras, 256 bytes por palavra, nome
  `a-z0-9-_` até 40; repetição e caractere de controle saem. Criar não toca o
  alvo e vale mesmo sem `-ia-executar`.
- **Citar:** em qualquer argv da IA, `ia:<nome>` e `seclists:<caminho relativo>`
  viram caminho real antes do Guard (fila, `escolher`, `reescrever` do G1 e
  `refazer` do G2).
- **Trocar:** `"trocar_wordlist": [{"ferramenta","listas","modo","porque"}]` muda
  as listas que as regras usam dali em diante, para dirfuzz, vhostfuzz, hashcrack
  e wpcrack. `modo` é `substituir` (padrão) ou `acrescentar`, e a troca vence a
  esteira. Exige `-ia-executar`, porque muda o que vai ao alvo. O G1 também pode
  trocar o `-w` de uma ação pronta pelo `reescrever`.
- **Cerca:** a IA só aponta lista do seclists, da pasta da corrida, do
  `-passlist`/`-userlist` ou dos dicionários `abs` da esteira. Sem isso,
  `-w /root/.ssh/id_rsa` num dirfuzz mandaria cada linha da chave ao alvo como
  caminho de URL. O operador continua apontando o que quiser. Valor de `-w` que
  não existe em disco não é tocado (no `jwtforge` o `-w` é o segredo).
- A IA vê no estado as listas que criou e as trocas em vigor (`wordlists`), e a
  trilha registra cada criação e troca (`≡`).

**Validação.** Suítes `analista` e `ctfmotor` verdes (gofmt, vet, test).
`fase14_wordlist_test.go` cobre a criação e os tetos, as referências (`..` e
caminho absoluto recusados), a cerca de caminho, a troca nas regras (substituir,
acrescentar, hashcrack/wpcrack, regra destravada), e a fila em que a lista e a
ação que a cita chegam na mesma resposta. `analista/wordlist_test.go` cobre a
validação, a ordem da saída (lista antes da ação), o prompt e a fila do
observador. Binários instalados; a corrida em andamento segue com o motor
antigo, e a mudança vale na próxima corrida ou retomada.

## Fase 15 — O SSH deixa de ser invisível

**Motivo.** A porta 22 era intocável por inteiro: nem o `-sV` a lia. As duas
corridas em teste (93.152.209.6 e 2tk1o2d6xrebzjo.icu) terminaram com 22/ssh
aberta e nada sabido dela. Até a reescrita do G1 que pôs a 22 no `-sV` ficou sem
resultado.

**O que mudou.**
- **`sshprobe` (novo, só leitura):** lê o banner e o KEXINIT cru (algoritmos), a
  host key e os métodos de autenticação aceitos. Cada método é oferecido numa
  conexão própria, e o callback que daria o segredo anota e aborta antes de
  responder. Checa a versão contra o regreSSHion (CVE-2024-6387), com tabela de
  backport Ubuntu/Debian, e o KEXINIT contra o Terrapin (CVE-2023-48795). Também
  aponta algoritmo fraco e aceite de `none`. Não tem flag de senha, chave nem
  wordlist.
- **Regra `ssh-recon`** (etapa 2007, depois do seed-portscan): roda o sshprobe na
  22 e em qualquer porta que o portscan nomeou ssh.
- **`-sV` inclui a 22:** `PortasSemBanner` passou a usar `OpenPorts`.
- **Guard:** ação `SSHLeitura`, e as ferramentas que só leem (`sshprobe`,
  `portscan`), passam na 22 sem `-ssh`. Login (`sshcred`) continua exigindo
  `SSHOK`. Força bruta e enumeração de usuário continuam fora do repertório.
- **Prompt do analista:** o login na porta 22 continua não sendo decisão da IA,
  mas ler é, com `sshprobe`.

**Validação.**
- Suítes `sshprobe`, `ctfmotor` e `analista` verdes.
- O teste do sshprobe usa um servidor x/crypto que conta as credenciais
  recebidas: o resultado é zero.
- Contra OpenSSH 9.2p1 real (debian:bookworm-slim) o log do sshd só tem
  "Invalid user sshprobe … [preauth]", sem nenhum "Failed password".
- Nas duas máquinas: OpenSSH 9.6p1 Ubuntu-3ubuntu13.20, já corrigido do
  regreSSHion por backport (≥13.3). Têm kex estrito, então não há Terrapin.
  Aceitam `password,publickey`. A 22 é stock e atualizada: o caminho por ela é
  credencial achada em outro serviço, que a `ssh-cred` usa sozinha.

## Riscos e pontos de atenção

- **Fase 1:** o filtro de contexto pode esconder segredo real escrito como
  `label:"<chave de verdade>"`. Mitigação: o descartado por contexto vira `info`
  com o valor, não some.
- **Fase 2:** modelo barato pode aprovar o que o pesado vetaria. Mitigação: a
  escalada por severidade é decidida pelo código, não pelo modelo, e o placar
  por modelo mostra a taxa de escalada.
- **Fase 4:** memória de veto pode esconder rota que muda de comportamento
  depois do login. Mitigação: invalidar ao obter sessão.
- **Fase 6:** `racer`, `desync` e `cachepoison` podem afetar outros usuários do
  alvo; só entram com aprovação e nunca no perfil bounty por padrão.
- **Fase 9:** montar o `docker.sock` no painel equivale a dar root no host a
  quem alcança o painel; por isso a opção recomendada é o serviço de forja
  separado. Texto de PoC pública e banner do alvo são entrada não confiável no
  prompt: a defesa é a validação do código e a estreia em container, que não
  podem ser afrouxadas. A classe `exploracao` nunca entra no perfil bounty.
- **Fase 9, forja por julgamento:** a IA pode pedir ferramenta demais.
  Mitigação: `-forja-max`, a conferência de que realmente falta (9.9, item 4) e
  o relatório, que mostra quantas foram criadas sem render nada.
- **Fase 10:** teste de fumaça contra container aumenta o tempo de validação;
  por isso o modo rápido (só contrato) é o que roda antes da corrida, e a
  fumaça completa fica para o `build.sh check` e para o botão do painel.
- **Docker:** o `visual-web` roda de `/opt/programas` dentro do container;
  mudar código exige `programas/build.sh` e reconstruir a imagem.
