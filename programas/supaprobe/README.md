# supaprobe — auditoria de instância Supabase

Mede o que a chave pública de uma aplicação Supabase alcança: quais tabelas,
quantas linhas, quais colunas, quais buckets e quais funções.

```bash
supaprobe -u alvo-a.lab -all                              # nome; porta 80 implícita
supaprobe -u alvo-a.lab -p 8000 -k eyJhbGciOi... -all     # o Kong não fica na 80
supaprobe -from-js https://alvo.lab/assets/index.js -all   # descobre tudo pelo front-end
supaprobe -u https://<ref>.supabase.co -k eyJ... -tables -dump -json
```

## Autodetect: informe o alvo, ele acha o resto

O caminho de um teste começa no **nome da máquina**, não na instância — e a
instância quase nunca está no mesmo host: `alvo-a.lab` serve a aplicação,
`xyzabc.supabase.co` serve o banco. Sem seguir esse salto, apontar a ferramenta
para o alvo devolveria "não parece Supabase": verdade sobre o host, falso sobre
a aplicação.

```bash
supaprobe -u alvo-a.lab -all      # -all já liga o autodetect
supaprobe -u alvo-a.lab -auto     # só a descoberta, sem tocar no banco
```

O `-auto` baixa a raiz, segue os `<script src>` (até 14 arquivos; a
configuração do cliente mora no bundle principal, não vale varrer o site — isso
é trabalho do `dirfuzz`), extrai a instância e as chaves, **segue para o host do
banco** e audita de lá. Script de CDN de terceiro é ignorado.

Ele também roda **sozinho**, sem a flag, quando o alvo informado não se
identifica como Supabase e não veio chave: nessa situação procurar no front-end
é a única coisa útil a fazer, e é o que o operador espera ao digitar só o nome
da máquina.

Três pistas, nesta ordem: a URL `<ref>.supabase.co`; uma variável que se anuncia
(`SUPABASE_URL`) ou um caminho da plataforma (`/rest/v1`); e, quando a
minificação apagou o nome da variável — o caso comum em bundle de produção com
instância self-hosted —, a **proximidade** da URL com a chave, que são
argumentos da mesma chamada `createClient`. Essa última só vale quando já existe
uma chave de projeto no arquivo; sem ela, qualquer URL do bundle viraria
"instância".

Achou `service_role` no bundle? Ela desbanca a `anon` — é ela que mede o pior
caso, e sai como `crit`.

## O alvo

`-u` aceita o alvo como ele é digitado: `alvo-a.lab`, `alvo-a.lab:8000`,
`172.20.9.10`, `https://<ref>.supabase.co`, `http://alvo:8000/painel`. Exigir URL
completa era atrito sem ganho — quem acabou de descobrir o vhost tem o **nome** na
mão, não uma URL.

| situação | resultado |
|---|---|
| sem esquema | `http` (e `https` quando a porta é 443) |
| sem porta | **80** — o `-p` serve para as outras |
| `-p 8000` | 8000 é o Kong de uma instância self-hosted; 54321 é o supabase local |
| porta junto do alvo (`alvo-a.lab:3000`) | vence o `-p`: é a mais específica, e é a que você acabou de digitar |
| caminho na URL | descartado — as APIs ficam na raiz, então colar a URL de uma página interna continua funcionando |

O nome precisa resolver nesta máquina: registre-o com `ctf-host add <ip> <nome>`.

## Por que uma ferramenta só para isso

Numa aplicação Supabase o navegador fala **direto com o banco**. Não há camada
de aplicação decidindo quem vê o quê: o front-end monta a consulta, manda para o
PostgREST e o Postgres responde. A chave `anon` que autoriza essa conversa é
**pública por desenho** — está no bundle de todo app, e tem de estar.

O que separa um visitante da tabela é uma única coisa: a política de Row Level
Security. Quando ela não existe, a chave pública é a credencial de leitura do
banco inteiro, e o vazamento não precisa de exploit nenhum — precisa de um
`curl`.

Isso não é hipótese. Foi a [CVE-2025-48757](https://vibeappscanner.com/supabase-row-level-security):
170+ aplicações geradas por IA publicadas com RLS desligada, 303 endpoints
entregando e-mail, mensagem e registro privado de usuário para quem tivesse a
chave pública — que estava no JavaScript. Levantamentos posteriores atribuem
[83% das exposições de Supabase](https://vibe-eval.com/safety/supabase/) a erro de
configuração de RLS, não a falha de produto. O motivo é o padrão de fábrica:
tabela criada por SQL ou pelo editor nasce **com RLS desligada**.

Um `dirfuzz` não encontra nada disso. Os caminhos não estão em wordlist nenhuma:
são os nomes das tabelas do banco.

## As quatro superfícies

Uma instância publica quatro APIs no mesmo host, atrás do mesmo gateway (Kong):

| caminho | serviço | o que a ferramenta mede |
|---|---|---|
| `/rest/v1/` | PostgREST | quais relações a chave lê, com contagem de linhas e colunas |
| `/auth/v1/` | GoTrue | se dá para criar conta, e se ela já nasce confirmada |
| `/storage/v1/` | Storage | buckets listáveis e objetos públicos |
| `/functions/v1/` | Edge Functions | quais executam sem JWT |

Quem audita Supabase costuma olhar só a primeira, marcar "RLS ok" e ir embora.
O bucket aberto, a função sem `verify_jwt` e o cadastro autoconfirmado continuam
lá.

## O que cada resposta significa

O teste inteiro mora na diferença entre três respostas do PostgREST:

| resposta | significa |
|---|---|
| `200`/`206` | **a relação é pública** — RLS ausente ou política permissiva |
| `401`/`403` + `42501` | a relação **existe** e a RLS barrou — a resposta certa |
| `404` + `PGRST205` | a relação não existe no schema exposto |

Duas consequências práticas:

**A contagem sai de graça.** Com `Prefer: count=exact` e `Range: 0-0`, o
PostgREST devolve `Content-Range: 0-0/1423`. Dá para medir o tamanho do
vazamento sem baixar o vazamento — que é a diferença entre demonstrar o risco e
causar o dano.

**O schema vaza mesmo com a RLS funcionando.** Como `PGRST205` e `42501` são
respostas diferentes, o nome de cada tabela é confirmável uma a uma. Isso vira
um achado próprio (`supabase-schema-vazado`, severidade baixa): não é dado
exposto, é inventário para o passo seguinte.

## A chave é metade do achado

`supaprobe` classifica a chave antes de usá-la, lendo o payload do JWT (que é
base64 — ler não quebra nada):

- **`anon`** / `sb_publishable_…` — pública por projeto, vale o que a RLS deixar.
- **`service_role`** / `sb_secret_…` — **bypassa a RLS inteira**. Nunca deveria
  sair do servidor. Encontrada num bundle, num repositório ou numa variável de
  ambiente exposta, não é achado de configuração: é acesso administrativo ao
  banco, e a rotação da chave é a primeira ação. Sai como `crit`.

`-from-js` faz essa varredura no front-end antes de tocar na instância: extrai a
URL do projeto (inclusive self-hosted, que não tem subdomínio próprio) e todas
as chaves, e usa a mais poderosa que achar — porque é ela que mede o pior caso.

### A chave sai por extenso

Nenhuma saída encurta a chave. Ela é **pública por desenho** — está no bundle que
todo visitante baixa —, então mascará-la no relatório não protege nada e só
obriga quem lê a garimpar o valor em outro arquivo para montar um `curl`. Por
isso todo achado que depende dela vem com o comando pronto, chave inclusa:

```bash
curl -s -H "apikey: eyJhbGciOi..." -H "Authorization: Bearer eyJhbGciOi..." \
  'http://alvo-a.lab:8000/rest/v1/access_logs?select=*&limit=5'
```

Esse comando viaja no campo `cmds` do evento `finding`, e o `ctfmotor` o publica
numa seção **Comandos prontos** da trilha de decisão — copiar e rodar.

## Guardar e rever o que foi lido (`-out` / `-ver`)

O `-dump` mostra uma amostra na tela; fechado o terminal, o dado ia junto —
e instância de CTF expira. Com `-out`, cada relação legível vira arquivo:

```bash
supaprobe -u alvo-a.lab -all -dump -out ctf-01/loot/supabase
```

Isso grava `<dir>/<relação>.json` (modo 0600) e um `indice.json` com a instância,
a chave inteira, a contagem de linhas e o comando que reproduz cada leitura.

Depois, **sem tocar na rede** — serve com o alvo já fora do ar:

```bash
supaprobe -ver ctf-01/loot/supabase                      # índice do que foi coletado
supaprobe -ver ctf-01/loot/supabase -tabelas access_logs # o conteúdo de uma relação
```

O nome da relação vem do alvo, então ele é sanitizado antes de virar caminho:
uma tabela chamada `../../etc/passwd` não escreve fora do diretório de coleta.

## O engano do "authenticated"

A política de RLS mais comum em aplicação real é alguma variação de:

```sql
create policy "usuários logados podem ver" on profiles
  for select to authenticated using (true);
```

Ela **parece** restritiva. Não é — `authenticated` significa "qualquer pessoa
que tenha uma conta", e se o cadastro está aberto com autoconfirmação, ter uma
conta custa uma requisição.

`-recon` lê `/auth/v1/settings` (endpoint público, uma requisição, sem chave) e
diz se `disable_signup=false` e `mailer_autoconfirm=true`. `-signup` prova:
cria a conta, refaz **como `authenticated`** a leitura de toda relação que tinha
sido negada para `anon` e reporta as que passaram a responder.

## Trilhos

Não há flag para desligar:

- **Nunca há `UPDATE` nem `DELETE`.** Os dois destroem dado do alvo, e nada que
  eles provem justifica isso. A ausência é intencional.
- **O dump é amostra, não cópia.** `-limite` (padrão 5) por relação. Copiar a
  base de um alvo é dano, não evidência.
- **Nada escreve no alvo sem a flag correspondente.** `-signup` deixa uma conta;
  `-write` deixa uma linha marcada com `supaprobe-teste-<id>`, para que o dono —
  ou você, uma semana depois — saiba de onde ela veio. As duas coisas vão para o
  relatório.
- A conta de teste usa domínio `.invalid` (reservado pela RFC 2606): não existe,
  não entrega e-mail, não há como incomodar terceiro.

## Modos

| flag | custo | o que faz |
|---|---|---|
| `-auto` | ~15 req | entra no alvo, lê HTML e bundles, descobre instância e chave e segue para o host do banco |
| `-recon` | ~6 req | identifica a instância, classifica a chave, lê o GoTrue, tenta a spec OpenAPI |
| `-tables` | 1 req/relação | veredito de RLS de cada relação (spec quando dá, wordlist quando não) |
| `-dump` | 1 req/relação pública | amostra das relações legíveis; e-mails viram evento `user` |
| `-storage` | ~35 req | buckets e objetos; sonda nomes quando a listagem é negada |
| `-functions` | ~35 req | Edge Functions e quais dispensam JWT |
| `-all` | — | auto + recon + tables + storage + functions |
| `-signup` | intrusivo | cria conta e remede tudo como `authenticated` |
| `-write` | intrusivo | testa política de `INSERT` em até 3 relações legíveis |

A wordlist embutida tem ~140 nomes, curados por frequência em CTF e em app
gerado por IA — que é onde a RLS costuma estar desligada. `-tabelas a,b,c` troca
a lista. Quando a spec OpenAPI responde (self-hosted, projeto antigo, ou
qualquer `service_role`), ela substitui a wordlist e não sobra o que adivinhar —
e o próprio fato de ela responder vira achado.

## Saída

Sem `-json`, texto para ler. Com `-json`, NDJSON no contrato do
[`../EVENTOS.md`](../EVENTOS.md), que é como o `ctfmotor` consome:

| evento | quando |
|---|---|
| `finding` | todo achado, de `supabase-instancia` (info) a `supabase-service-role` (crit) |
| `cred` | a conta criada pelo `-signup` |
| `user` | cada e-mail encontrado numa relação legível — vira insumo das regras que exigem usuário |
| `loot` | amostra de cada relação e URL pública de cada objeto de storage. Com `-out`, o `path` é o ARQUIVO gravado e a URL vai em `url` |
| `http` | os endpoints confirmados |

Achados estáveis (`ftype`): `supabase-instancia`, `supabase-service-role`,
`supabase-service-role-no-front`, `supabase-exposto`, `supabase-openapi-exposto`,
`supabase-rls-ausente`, `supabase-schema-vazado`, `supabase-signup-aberto`,
`supabase-conta-criada`, `supabase-rls-authenticated`, `supabase-insert-anonimo`,
`supabase-bucket-exposto`, `supabase-storage-listavel`, `supabase-function-sem-jwt`,
`supabase-rpc-exposta`.

## No motor

A regra `supabase-audit` acorda com o achado `supabase-exposto` — que o
`web-loot` produz ao ler o bundle do front-end — e roda `supaprobe -all -dump`
com a URL e a chave que ele encontrou. O `-dump` entra porque a amostra é o que
vira fato para o resto do motor: e-mail em relação pública é a lista de usuários
da aplicação, e é o insumo que o `kerbrute`, o `httpbrute` e as regras de replay
esperam.

Também acorda por porta: `8000` (Kong) e `54321` (supabase local) abertas fazem
o recon rodar sozinho, sem chave.

Fica de fora o que escreve no alvo — `-signup` e `-write` são intrusivos e não
cabem na fase de enumeração; rode-os à mão quando decidir que vale.

Instância na nuvem (`https://<ref>.supabase.co`) é recusada pelos trilhos do
motor, que só alcança sozinho a faixa autorizada (`172.16.0.0/12`). A recusa
aparece na trilha de decisão com o motivo — e o comando fica lá para você rodar
à mão se o escopo do contrato incluir o projeto.

## No painel (visual-web)

**Bancos de dados → Auditoria de Supabase**. O formulário tem um campo
**"Alvo ou instância"** editável — ele abre preenchido com o alvo selecionado no
topo e aceita tanto o nome da máquina (`alvo-a.lab`) quanto a instância direto
(`https://<ref>.supabase.co`). Antes o alvo era injetado sem campo visível, e
não havia onde corrigir pela tela quando o banco estava em outro host.

Ao lado, **Porta** (vazia = 80) e **Autodetect**, ligado por padrão: com ele, o
alvo da máquina basta.

O container monta o `/etc/hosts` do host em modo leitura, então todo vhost
registrado com `ctf-host` resolve lá dentro também.

## Referências

- [Supabase Security: Vulnerabilities, RLS Bypasses & How to Test — Precursor Security](https://www.precursorsecurity.com/blog/row-level-recklessness-testing-supabase-security)
- [Supabase RLS: Common Mistakes & CVE-2025-48757](https://vibeappscanner.com/supabase-row-level-security)
- [Hardening the Data API — Supabase Docs](https://supabase.com/docs/guides/database/hardening-data-api)
- [Pagination and Count — PostgREST](https://docs.postgrest.org/en/stable/references/api/pagination_count.html)
- [Storage self-hosting API reference — Supabase Docs](https://supabase.com/docs/reference/self-hosting-storage/introduction)
- [Supabase Leaks, What We Found — Cognisys Labs](https://labs.cognisys.group/posts/Supabase-Leaks-What-We-Found/)
