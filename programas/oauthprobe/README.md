# oauthprobe — para onde o `code` pode ir, e o que de fato chegou lá

Validação de `redirect_uri` em OAuth 2.0/OIDC (WSTG-ATHZ-05, CWE-601/CWE-1385),
com o open redirect tratado como **elo da cadeia** em vez de achado isolado.

A classe é tomada de conta por SSO. Não há payload: há uma máquina de estados de
três partes (Authorization Server, Relying Party, navegador) e **uma** pergunta —
para qual destino o AS aceita emitir credencial.

Fazer isto à mão custa caro porque `curl -L` e o navegador **seguem** o
redirecionamento e destroem a evidência: o `code` some da barra de endereço, o
hop intermediário não fica em lugar nenhum e o que sobra na tela é "entrou
normal". Aqui cada salto é dado à mão e cada `Location` fica gravado em bytes
crus — fragmento incluído, que é onde o fluxo implícito esconde o
`access_token` e que nenhum navegador entrega a servidor nenhum.

```bash
# a bateria completa contra o SEU login social, com a sua sessão
oauthprobe -u 'https://sso.alvo.lab/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp.alvo.lab%2Fcb&response_type=code&state=s7' \
           -c @cookies-sso.txt -troca -userinfo -rate 5

# máquina de estados: PKCE, state, reuso de code, response_type — com NDJSON
oauthprobe -u 'https://sso.alvo.lab/authorize?client_id=abc&redirect_uri=…&response_type=code' \
           -c @conta1.txt -c2 @conta2.txt -troca -pkce -state -resptype -json -o cadeias/

# open redirect como primitiva de encadeamento (o elo que fura allowlist correta)
oauthprobe -redirect -u 'https://app.alvo.lab/ir?next=/painel' -p next -matriz barra,encoding,unicode -v

# só superfície: metadata + os três controles, e para
oauthprobe -u 'https://sso.alvo.lab/authorize?client_id=abc&redirect_uri=…' -metadata

# o laboratório embutido (AS de mentira, cliente frouxo e cliente correto)
oauthprobe -lab 127.0.0.1:9000
```

## A prova é uma trinca

Esta é a parte que decide se o relatório sobrevive à triagem. **Status code não é
prova, e 302 não é achado.** O que vale é isto, nesta ordem:

| perna | o que é | por que o alvo não produziria sozinho |
|---|---|---|
| 1 | o `Location` do 302 apontando para o **destino mutado**, com `code=`/`access_token=`, e o **nonce desta execução** dentro do `state` | o nonce foi sorteado segundos antes: nenhum cache, página de erro ou resposta pronta poderia tê-lo escrito ali |
| 2 | **`POST /token` com o MESMO `redirect_uri` mutado, byte a byte, ACEITO** | o RFC 6749 §4.1.3 **obriga** o AS a comparar esse valor com o da autorização. Troca aceita é o AS declarando, com o estado interno dele, que aceitou o destino do atacante |
| 3 | `/userinfo` (ou o `id_token` decodificado) **nomeando a conta de teste** | sem ela o achado não diz de QUEM é o token, e o triador tem razão em não acreditar |

`Location` para fora **sem** a troca aceita é open redirect / vazamento de code:
severidade menor, e a ferramenta escreve qual perna faltou em vez de inflar.

Não existe coletor embutido no fluxo do `redirect_uri`, e isso é deliberado: o
cliente HTTP desta casa devolve `http.ErrUseLastResponse` (o padrão do
`authzprobe` e do `jwtprobe`), então **nada é seguido para fora** — um coletor
nunca veria o `code`, e uma regra do tipo "sem hit no coletor é só indício"
rebaixaria 100% dos achados. O `-oob` existe para o modo `-redirect` (onde a
ferramenta segue o próprio salto de propósito) e para Host header injection.

## Os controles, e o que faz a ferramenta parar

Segunda regra da casa: **toda medição precisa de controle; sem controle a
ferramenta para e imprime o motivo.** São quatro, disparados antes de qualquer
mutação e o positivo reexecutado a cada `-recheck` tentativas:

| | controle | se falhar |
|---|---|---|
| C1 | o `redirect_uri` **legítimo** tem de chegar a `emissao` | para: sem um "sim" reconhecível, toda variante "rejeitada" significa "não perguntada" |
| C2 | `https://evil.invalid/cb` (TLD reservado do RFC 2606) tem de ser **recusado** | se foi aceito, o controle negativo **virou o achado** e a matriz não roda: não há allowlist para furar |
| C3 | C1 e C2 têm de ser **distinguíveis** (estágio, `error=`, status ou 5%/32 bytes de corpo) | para: o endpoint não separa aceito de recusado, nenhuma mutação provaria nada |
| C4 | se C2 chega a `emissao` **no callback legítimo**, o parâmetro é **decorativo** (PAR/JAR, RFC 9101/9126) | para: mutar um campo que não participa da decisão testa nada |

E o **estágio**, que é o que decide se o teste aconteceu. Cada resposta é
classificada em `login` / `consent` / `validacao` / `emissao`; o histograma sai no
fim. Um AS que responde `302 → /login` a tudo produziria 38 "rejeitado" que o
operador leria como "validação sólida" — aqui isso sai como **`TESTE NÃO
ACONTECEU`**, com as instruções para colher a sessão.

No modo `-redirect` os controles são outros dois: **R1 é sink** (um valor interno
legítimo tem de virar desvio) e **R2 não é reflexão crua** (`zz9f7k`, que não tem
forma de URL, não pode aparecer no `Location`).

## As nove famílias

36 variantes derivadas do `redirect_uri` legítimo (38 com `-chain`). Nada de
wordlist: cada valor é função do que o alvo já usa.

| família | a ideia |
|---|---|
| `dominio` | sufixo (`host.evil.tld`), subdomínio (`oa.host`), porta trocada, downgrade de esquema |
| `userinfo` | tudo antes do último `@` é credencial: `https://host@evil.tld/cb` |
| `barra` | `//`, `/\`, `\\`, `:///` — caminho para o `net/url`, autoridade para o navegador |
| `traversal` | `..`, `%2e%2e`, `%2f..`, `..;/`, barra final: passa no `HasPrefix` e normaliza depois |
| `param` | redirecionador aberto no próprio callback — allowlist correta **+** open redirect = ato |
| `fragmento` | `#@evil/`, o legítimo dentro do `#`, `%23@` |
| `encoding` | `%2f%2f`, `%252f`, `%5c`, `%09`, `%00`: quem decodifica primeiro ganha |
| `unicode` | `。` `｡` `．` `／` — separadores de rótulo do IDNA que o navegador mapeia para `.`/`/` |
| `loopback` | RFC 8252 §7.3: para `127.0.0.1` a porta costuma ser livre |

### A ferramenta não escolhe entre os dois parsers

`net/url` e a regra do WHATWG (o navegador) **discordam** exatamente nos casos que
interessam. Medido, com asserção no `go test`:

| valor | `net/url` | navegador |
|---|---|---|
| `https://app.alvo.lab@oa.invalid/cb` | `oa.invalid` | `oa.invalid` |
| `https://app.alvo.lab\@oa.invalid/cb` | *não parseia* | `app.alvo.lab` |
| `/\oa.invalid/cb` | (relativo) `app.alvo.lab` | `oa.invalid` |
| `https://app.alvo.lab。oa.invalid/cb` | `app.alvo.lab。oa.invalid` | `app.alvo.lab.oa.invalid` |

Quando discordam, o achado sai marcado com `parser_divergiu` e **rebaixado uma
casa** (`crit` → `high`), porque quem decide o destino é o navegador da vítima e a
ferramenta não inventa esse veredito. O juiz de última instância continua sendo
empírico: o `Location` que o alvo devolveu.

## O defeito do `http.Client` que esta ferramenta teve de contornar

`http.Client.do` **parseia o `Location` de um 3xx com `net/url` ANTES** de
consultar o `CheckRedirect` — no código do `net/http`, o `req.URL.Parse(loc)` vem
no topo do laço e o `ErrUseLastResponse` só depois. Consequência medida contra o
laboratório:

```
Get "http://127.0.0.1:9000/oauth/authorize?…": failed to parse Location header
"http://127.0.0.1:9000%2f%2foa.invalid/oa/x/cb?code=cod_fbae7924…&state=oap91b0c7d4":
parse "…": invalid port ":9000%2f%2foa.invalid" after host
```

A resposta **inteira** era descartada: status, corpo e o próprio `Location`. Ou
seja, justamente as famílias `encoding` e `unicode` — que existem porque `net/url`
e o navegador discordam — sumiam como `HTTP 0, ambíguo`. Falso negativo
silencioso, no lugar exato onde a evidência mora.

Por isso `hops.go` fala direto com o `RoundTripper` (`roundtrip`), e o jar de
cookies e o timeout passaram a ser responsabilidade dele. O teste
`TestLocationCruSobreviveAoCliente` fixa as duas metades: que o `cli.Do` **falha**
naquele Location e que a ferramenta **não** falha.

## O que sai

| ftype | sev | quando |
|---|---|---|
| `oauth-code-vazado` | crit | as três pernas fecham (troca aceita + conta nomeada) |
| `oauth-token-fragmento` | crit | `access_token`/`id_token` no fragmento para destino mutado |
| `pkce-nao-verificado` | crit | troca aceita com `code_verifier` sorteado agora |
| `oauth-code-cross-client` | crit | `code` de um cliente resgatado por outro (`-client2`) |
| `oauth-redirect-aceito` | high | emitiu para fora, mas a troca não foi demonstrada |
| `pkce-downgrade` | high | PKCE anunciado e não exigido, ou rebaixado a `plain` |
| `oauth-state-nao-vinculado` | high | o RP aceita callback de outra sessão (`-c2`) |
| `redirect-vaza-segredo` | high | o desvio para fora leva `code`/token junto |
| `oauth-redirect-indicio` | med | `Location` para fora, sem segredo e sem troca |
| `oauth-code-reutilizavel` | med | o mesmo `code` trocado duas vezes |
| `oauth-state-ausente` | med | o AS emite sem `state` |
| `oauth-uri-nao-exato` | low | aceita variante do URI registrado, destino ainda interno |
| `open-redirect` | low | desvio para fora, sem segredo (nasce `low` de propósito) |
| `oauth-implicito-habilitado` | low | implícito ligado (RFC 9700 desaconselha) |
| `oauth-superficie` | info | os endpoints do metadata |
| `oidc-idtoken-none` | high | metadata oferece `alg: none` no id_token |
| `oidc-idtoken-hmac` | med | id_token pode ser HMAC (confusão RS256→HS256) |
| `oauth-ropc` | med | grant `password` (ROPC) oferecido — depreciado pela RFC 9700 |
| `oauth-pkce-plain-anunciado` | low | metadata oferece PKCE `plain` |
| `oauth-device-code` | info | device grant habilitado (phishável, Storm-2372) |
| `oauth-dcr` | info | registro dinâmico de cliente publicado (superfície de SSRF) |
| `oauth-oraculo-cego` | info | **o motivo declarado de a ferramenta ter parado** |

Com `-json`, o contrato de `../EVENTOS.md`: primeira linha `begin`, última sempre
`end` (`ok`, `count`, `dur_ms`, `err` quando falhou), mais os eventos próprios
`oauthtry` (uma linha por tentativa), `oauthctl` (um por controle), `estagios` e
`hop` (só com `-v`).

## O laboratório

`labs/lab-prog-oauthprobe/` sobe um Authorization Server de mentira com **dois
clientes registrados no mesmo AS**, e a diferença entre eles é uma linha de
validação:

- `cliente-frouxo` — casa o `redirect_uri` por **prefixo do host** e por **sufixo
  do domínio**, não confere o `code_verifier`, aceita o mesmo `code` duas vezes e
  liga o fluxo implícito;
- `cliente-correto` — **comparação exata de string** (RFC 6749 §3.1.2.3), exige
  `state`, confere o PKCE, queima o `code` no primeiro uso, só `response_type=code`.

```bash
cd labs/lab-prog-oauthprobe && docker compose up -d --build   # 127.0.0.1:9000
# ou, sem Docker, o mesmo AS embutido:
oauthprobe -lab 127.0.0.1:9000
```

Contas e marca são falsas (`ana@lab.invalid`, `bob@lab.invalid`, cookie
`sid=lab-ana`); a vulnerabilidade é real.

## Como isto foi validado

Go 1.22.2. `go build` e `go vet ./...` limpos; `go test -race ./...` **ok em
1,12 s** (11 testes). Os números abaixo são de execuções contra o laboratório em
contêiner, com `-rate 20`:

| experimento | medido |
|---|---|
| `cliente-frouxo`, bateria completa (`-troca -userinfo -pkce -state -resptype -c2`) | **21 achados** em 38 tentativas, 4,0 s — 9 `crit`, 4 `high`, 2 `med`, 6 `low`, 1 `info` |
| — estágios dessa execução | `login=0 consent=0 validacao=8 emissao=29 desconhecido=1` |
| — a trinca fechada | `Location` para `oa.127.0.0.1:9000` + `POST /token` HTTP 200 com o mesmo URI mutado + `/userinfo` = `sub=lab-ana-01 email=ana@lab.invalid` |
| **`cliente-correto`, a MESMA bateria** | **0 achados** em 53 tentativas, 3,9 s (só o `info` de superfície) |
| — estágios dessa execução | `login=0 consent=0 validacao=42 emissao=11 desconhecido=0` — e o C1 em `emissao`, ou seja: **o teste aconteceu** |
| `-redirect` contra `/ir` (família `barra`) | 4 achados em 5 variantes: 1 `low` + 3 `med` (os três com `parser_divergiu`) |
| `-redirect` contra `/ir-correto` | 0 em 5 |
| sessão morta (AS manda tudo para `/login`) | `emissao=0`, nenhum achado técnico, um `oauth-oraculo-cego` info e `TESTE NÃO ACONTECEU` |
| AS que aceita qualquer destino | a matriz **não roda**: só as 2 tentativas dos controles, e o C2 vira o achado |
| host inexistente, `-json` | `begin` … `end {"ok":false,"err":"…no such host"}`, **exit 1** |
| `-h` | exit 0, ajuda no stderr (85 linhas, 5 exemplos, todas as flags listadas) |
| `--flag-que-nao-existe` | ajuda no stderr, **exit 2**, stdout vazio |
| `-rate 50` | recusado: teto de 20 req/s, exit 2 |
| `-u https://accounts.google.com/…` sem `-idp` | recusado, exit 2 |

O teste do alvo corrigido é o mais importante do arquivo — **falso positivo é o
pior defeito desta casa** — e ele carrega junto as asserções que impedem passar
por engano: o C1 tem de estar em `emissao`, pelo menos duas tentativas têm de ter
chegado à emissão e a bateria não pode ter parado no meio. "Nenhum achado" só
vale como resultado quando o teste aconteceu.

## Freios

- **`-rate` tem teto de 20 req/s** (padrão 5). Uma authorize URL dispara sessão,
  log e às vezes e-mail no AS: isto não é fuzzing de diretório.
- `429`/`503` freiam a ferramenta automaticamente, e a saída **diz** quantas
  respostas vieram sob freio — resposta freada é ausência de teste, não recusa.
- **IdP grande** (`accounts.google.com`, `login.microsoftonline.com`, Okta, Auth0,
  GitHub, Slack…) é recusado sem `-idp`: o alvo desta ferramenta é o **cliente**,
  não o provedor.
- `-oob` fora de loopback/RFC1918 exige `-oob-externo` e imprime o aviso: um
  `code` de verdade vai trafegar até lá.
- A cadeia **nunca é seguida para host de terceiro**. Um `Location` para fora é
  gravado e o laço para.
- `-escopo` recusa `-u` fora dos hosts autorizados.
- Nada aqui escreve no alvo além do que o próprio fluxo de login já escreve.

## O que a ferramenta NÃO faz

- **Não executa JavaScript.** Desvio que só existe depois do JS sai como
  `candidata`, nunca como confirmado — confirme no `navcap` ou no navegador.
- **Não faz SAML**, nem WS-Federation, nem CAS. Só OAuth 2.0/OIDC.
- **Não testa fixação de sessão, CORS, nem atributos de cookie** do RP.
- **Não valida assinatura de `id_token`** — para isso existe o `jwtprobe`. Aqui o
  payload é decodificado apenas para **nomear a conta**.
- **Não ataca o `/par`** (RFC 9126) nem objetos de requisição assinados (RFC 9101).
  Quando o C4 detecta PAR/JAR, ela diz que o `redirect_uri` da query é decorativo
  e para — o alvo da classe passa a ser outro endpoint.
- **Não faz brute force de `client_id`** nem descobre clientes. O `client_id` e o
  `-client2` vêm de você.
- **Não segue o `code` até o host do atacante**, e por isso não existe "prova por
  coletor" no fluxo de `redirect_uri`: a prova é a troca aceita no `/token`.
- **Sem `-c` (cookies do AS) a bateria inteira para em `login`** e o resultado é
  **vazio, não negativo**. A ferramenta diz isso em letras grandes; leia antes de
  concluir qualquer coisa.
- **Sem `-troca` nada passa de `high`**, e sem `-userinfo` nenhum achado nomeia a
  conta.
- O `-c2` (segunda conta sua) é a única forma de testar `state` cross-sessão; sem
  ele esse teste é **pulado**, e o relatório final lista isso como pendência.
- "Nada confirmado" nunca vira "o SSO é seguro": o encerramento **sempre** lista o
  que não foi testado nesta execução.

### Limites conhecidos desta versão

- O teste de `code` cross-client (`-client2`) e o `-chain` **não foram exercitados
  no laboratório** — o AS de mentira só registra dois clientes com callbacks
  distintos, e a cadeia `-chain` precisa de um open redirect no caminho do próprio
  callback. As duas rotas existem no código e estão cobertas por leitura, não por
  medição.
- O `-oob` (coletor) foi exercitado só como **destino das mutações**; não houve
  execução ponta a ponta com o `oobcatch` recebendo um `code`.
- O laboratório é HTTP em `127.0.0.1`. O `redirect_uri` legítimo dele é `http://`,
  então a variante de **downgrade de esquema** (`dominio/4`) coincide com o URI
  registrado e aparece como `= o URI registrado (nada mutado)` em vez de ser
  testada de verdade. Contra alvo `https://` ela é uma variante real.
- `labs/lab-prog-oauthprobe/as/main.go` é uma **cópia autônoma** de
  `lab.go` (o mesmo AS, com um `main`). São dois arquivos: mudar um pede mudar o
  outro.
