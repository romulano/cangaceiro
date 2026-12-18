# ghdork — busca no GitHub por chave, por repositório e por palavra

As ferramentas desta categoria resolvem **dois problemas diferentes**, e só uma
metade tem boa cobertura pública.

`gitleaks`, `trufflehog` (modo filesystem) e `noseyparker` varrem um repositório
que você **já clonou**: o alvo é conhecido e o trabalho é o histórico. O outro
lado — *dado um alvo de bug bounty, o que existe no GitHub inteiro que pertence a
ele?* — fica com `gh-dork` e `GitHound`, e nenhum dos dois verifica se a chave
está viva nem diz o que deixou de olhar.

O `ghdork` é o segundo lado, com as duas coisas que faltam.

```bash
# tudo que a organização do alvo expôs, com as chaves verificadas
ghdork -chave -org acme-corp -o evid/acme.txt

# a palavra "acme" no NOME do repositório e DENTRO dos arquivos
ghdork -palavra acme -v

# um repositório específico, com um padrão interno do alvo
ghdork -repo acme-corp/api -padrao 'ACME_[A-Z]{3}_[0-9a-f]{32}' -chave

# só listar, sem tocar em provedor nenhum
ghdork -chave -org acme-corp -sem-verificar -json > achados.ndjson
```

## Os três modos

| modo | flag | API que ele usa |
|---|---|---|
| **chave** | `-chave`, `-padrao <re>` | `/search/code`, com as dorks do catálogo |
| **repositório** | `-repo owner/nome`, `-projeto <nome>` | `/search/repositories`, depois `repo:` na busca de código |
| **palavra** | `-palavra <termo>` | **as duas**: `in:name` em `/search/repositories` e `in:file` em `/search/code` |

O modo palavra faz questão de usar as duas APIs porque elas são coisas
diferentes, têm orçamento de taxa separado e respondem perguntas diferentes. O
relatório diz qual das duas achou o quê.

## O valor sai por extenso

Esta é a decisão que mais separa o `ghdork` do resto da categoria, e ela é
deliberada.

Máscara numa ferramenta de caça a chave vazada atrapalha o trabalho. Um relatório
que diz *"achei uma chave da AWS, `AKIA…f8`"* não é reproduzível, e o triador
fecha como informativo. O que fecha como crítico é a chave inteira acompanhada de
`arn:aws:iam::5510…:user/deploy`.

Então: **o valor inteiro sai na tela, no `-json` e no arquivo do `-o`.** A
impressão digital (`sha256[:16]`) continua existindo, mas como campo **extra**,
para deduplicar a mesma chave achada em dez arquivos — nunca no lugar do valor. O
arquivo do `-o` nasce `0600`, e isso é higiene de permissão, não ocultamento: o
conteúdo está inteiro lá dentro.

## A verificação, e a linha que ela não cruza

Ligada por padrão (`-sem-verificar` desliga). **Uma** requisição *read-only* de
identidade por chave, e três vereditos — sempre impressos:

| veredito | o que significa |
|---|---|
| **VIVA** | com o que a resposta revelou: conta e ARN na AWS, org na OpenAI, login no GitHub, team no Slack |
| **morta** | com o status e o erro literal que o provedor devolveu |
| **NÃO VERIFICÁVEL** | não há checagem *read-only* conhecida para aquele provedor, **ou** falta o par (um `AKIA` sem o secret no mesmo arquivo não pode ser assinado). Nunca é contado como morta, nunca é omitido |

Verificação é **liveness, não uso**. A pergunta *"esta chave está viva?"* está
respondida na primeira resposta; tudo depois disso é dano sem ganho. Por isso
três endpoints do [keyhacks](https://github.com/streaak/keyhacks) foram
deliberadamente **trocados** aqui:

| provedor | o keyhacks manda | por que não | o que o ghdork faz |
|---|---|---|---|
| Heroku | `POST /apps` | **cria** um app | `GET /account` |
| Stripe | `GET /v1/charges` | lê cobrança de cliente de terceiro | `GET /v1/account` |
| OpenAI | `GET /v1/files` | lista arquivo de terceiro | `GET /v1/models` |

E webhook do Slack **não é verificado de forma alguma**: a única maneira de testar
é postar uma mensagem no canal de alguém.

18 provedores têm verificador: AWS (SigV4 à mão, `sts:GetCallerIdentity`), OpenAI,
Anthropic, Groq, Mistral, DeepSeek, xAI, HuggingFace, Replicate, GitHub, GitLab,
Stripe, SendGrid, Slack, npm, DigitalOcean, Google, Telegram.

## O catálogo, e o que ele **recusa**

28 padrões de alta confiança, ancorados em prefixo. Prefixo é o que torna a classe
tratável — sem ele sobra "string comprida", que casa com hash de commit, id de
build e UUID.

A ordem do catálogo importa: **prefixo mais longo primeiro**, senão `sk-` engole
`sk-ant-api03-`, o achado sai com o provedor errado, e o verificador bate no
endpoint errado e reporta *morta* uma chave viva. Há teste travando isso.

Mas o que decide se a ferramenta presta é a **recusa**. O `AKIAIOSFODNN7EXAMPLE`
da documentação da AWS está em milhares de arquivos públicos, todo `.env.example`
tem `YOUR_API_KEY` e todo tutorial tem `sk-XXXX`. Três filtros, nesta ordem:

1. **literal de documentação** — valores publicados pelo próprio provedor. Não é
   heurística, é fato verificável, e por isso vem antes de tudo.
2. **marcador de placeholder** — `example`, `your_`, `changeme`, `xxxxxx`,
   `${…}`, `<your…`, e a linha em volta também conta.
3. **entropia de Shannon** do corpo, sem o prefixo (`sk-proj-` é constante em toda
   chave da OpenAI e só faz baixar a média).

Cada recusa carrega o **motivo por extenso**: descarte silencioso é
indistinguível de um bug no filtro.

## Os limites do GitHub que mudam o resultado

Não são chute — estão na documentação, e cada um está no código:

| limite | valor | fonte |
|---|---|---|
| busca de **código** | 10 req/min, **e exige autenticação** | [REST search](https://docs.github.com/en/rest/search/search) |
| demais buscas | 30 req/min autenticado; 10 sem token | idem |
| toda busca | teto de **1.000 resultados**, 100 por página | idem |
| índice de código | **só o branch padrão** | [searching-code](https://docs.github.com/en/search-github/searching-on-github/searching-code) |
| índice de código | só arquivos **< 384 KB** | idem |
| índice de código | só repositório com **atividade no último ano** | idem |
| limite secundário | 403 ou 429, com `retry-after` ou `x-ratelimit-reset` | [rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) |

O recuo implementa **literalmente** a política documentada: `retry-after`
primeiro; senão `x-ratelimit-reset` quando `x-ratelimit-remaining` é `0`; senão
pelo menos um minuto; e exponencial em falha repetida, com teto de 15 minutos.

`-max` acima de 1.000 é **recusado com motivo**, não rebaixado em silêncio —
rebaixar calado faria você acreditar numa cobertura que não houve.

## O que a ferramenta **não** faz

- **Não varre histórico de commit.** O índice do GitHub não o cobre. Segredo
  apagado num commit posterior não aparece aqui — isso é trabalho de `gitleaks`
  ou `trufflehog` sobre um clone, e as duas fazem melhor.
- **Não clona repositório.**
- **Não vê branch que não seja o padrão, arquivo ≥ 384 KB, repositório privado,
  gist, nem repositório parado há mais de um ano.** Tudo isso sai listado no
  encerramento, toda execução.
- **Não usa a credencial encontrada além da checagem de liveness.** Nada de
  listar recurso, ler dado, gastar ou escrever.
- **Não escreve no GitHub.**
- **Não aceita regexp na busca do GitHub** — a API não suporta. Um `-padrao`
  próprio só é aplicado a arquivos que já chegaram por alguma consulta; sem
  `-repo`/`-org`/`-projeto`, isso vira pendência declarada em vez de silêncio.

## Como isto foi validado

`go build`, `go vet ./...` e `go test -race ./...` limpos. **Zero dependência
externa** (`go.mod` sem nenhum `require`). 2.323 linhas de Go.

**13 testes, todos passando em 3,0 s**, contra um servidor de mentira que imita a
API do GitHub (`/search/code`, `/search/repositories`, `/repos/*/contents/*`,
headers de limite de taxa e 429 com `retry-after`):

| teste | o que ele trava |
|---|---|
| `TestAchaSegredoReal` | o `AKIA` de formato válido e entropia alta sai como achado |
| **`TestNaoAchaExemploDeDocumentacao`** | **o teste mais importante**: um `.env.example` com `AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/…EXAMPLEKEY`, `sk-proj-XXXX…`, `your_key_here`, `ghp_000…`, `${STRIPE_SECRET_KEY}` e `gsk_aaaa…` produz **zero** achados — e recusas registradas, para provar que o arquivo casou os padrões e foi filtrado, não que passou batido |
| `TestRecusaTemMotivoPorExtenso` | cada recusa traz motivo e detalhe; nenhum descarte é silencioso |
| `TestValorSaiPorExtenso` | o valor não é mascarado nem truncado, e a impressão digital é campo extra, diferente do valor |
| `TestRespeitaRetryAfter` | `retry-after: 1` faz a busca levar **2,00 s** em vez de voltar na hora, e o recuo é contado |
| `TestSemTokenABuscaDeCodigoFalhaComMotivo` | sem token, o erro explica a causa |
| `TestMaxAcimaDoTetoDoGitHubERecusado` | `-max 5000` sai com status 2 |
| `TestPadraoDoUsuario` | `-padrao` casa e reporta |
| `TestNaoVerificavelNuncaViraMorta` | provedor sem checagem, e `AKIA` sem o secret ao lado, saem NÃO VERIFICÁVEL |
| `TestVerificacaoDesligadaNaoTocaEmProvedor` | `-sem-verificar` não faz requisição nenhuma |
| `TestCatalogoOrdenadoDoPrefixoMaisLongo` | `anthropic` vem antes de `openai-legado` |
| `TestChaveAnthropicNaoViraOpenAI` | `sk-ant-api03-…` casa como Anthropic |

**Contra a API real do GitHub**, com o token do `gh CLI`:

```
$ ghdork -palavra AKIA -org golang -sem-verificar -max 5 -v
nome de repositório "AKIA": 0 de 0
código "AKIA in:file org:golang": 1 de 1 arquivo(s)
achados : 0  (VIVA 0 · morta 0 · não verificável 0)
consultas: 2 · requisições ao GitHub: 3
```

**Um defeito real que o teste contra a API viva pegou**, e que nenhum teste
sintético teria pego: um `401` era tratado como *"esta consulta falhou, siga para
a próxima"*. Com `-chave` são ~40 consultas, e a busca de código roda a 10 por
minuto — a ferramenta gastava **mais de quatro minutos** repetindo o mesmo `401`
antes de dizer o óbvio. Token inválido não melhora na consulta seguinte. Agora
aborta a execução inteira:

```
$ GITHUB_TOKEN=token-invalido ghdork -json -chave -org acme
exit=1  tempo=0s
{"kind":"begin","tool":"ghdork","v":1,…}
{"kind":"end","ok":false,"count":1,"dur_ms":192,
 "err":"401 do GitHub: a busca de CÓDIGO exige autenticação válida. …"}
```

### O que ainda não foi provado

- **Nenhum verificador de provedor foi exercitado contra o provedor real.** Os
  testes rodam com `-sem-verificar` de propósito: exercitá-los exigiria uma chave
  viva de cada um dos 18 serviços. O caminho de decisão (200 → VIVA, 401/403 →
  morta, 429 → NÃO VERIFICÁVEL) é testado; o formato exato da resposta de cada
  provedor não.
- **A assinatura SigV4 do `sts:GetCallerIdentity` não foi conferida contra a AWS
  real.** Só o caminho "sem secret ao lado → NÃO VERIFICÁVEL" tem teste.
- **O limite secundário real do GitHub nunca foi provocado** — o `retry-after` é
  testado contra o servidor de mentira, não contra um 403 de verdade.
- Os arquivos não passaram por `gofmt -w` (o comando foi barrado pelo ambiente).
  `go vet` está limpo.
