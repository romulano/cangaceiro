# jwtprobe — o que o token diz, e o que o servidor aceita

O catálogo tinha o [`flasksigcrack`](../flasksigcrack/) (cookie de sessão do
Flask) e mais nada de token. JWT é a forma dominante de sessão em API, e
`WSTG-SESS-10` é inteirinha sobre ele.

O que se fazia à mão era colar o token no jwt.io, olhar os claims e **parar ali**
— porque o passo seguinte, forjar e ver se o servidor aceita, exige montar
base64url e HMAC na unha.

```bash
# só ler o token, offline
jwtprobe -token eyJhbGciOi...

# tentar o segredo com uma wordlist (offline, não toca no alvo)
jwtprobe -token eyJhbGciOi... -w seclists/Passwords/Common-Credentials/10k-most-common.txt

# perguntar ao servidor o que ele aceita
jwtprobe -token eyJhbGciOi... -u https://api.alvo.lab/me -onde auth

# confusão de algoritmo, com a chave pública que o alvo publica
jwtprobe -token eyJhbGciOiJSUzI1... -u https://api.alvo.lab/me -pub jwks-pub.pem
```

## Duas coisas diferentes, que costumam ser confundidas

| | o que é | severidade |
|---|---|---|
| **o que se LÊ do token** — sem `exp`, `jku`/`x5u` no cabeçalho, `kid` com cara de caminho | não é falha explorável: é o que muda o que se testa a seguir | `low` / `med` |
| **o que o SERVIDOR ACEITA** — `alg=none`, assinatura adulterada, confusão RS→HS, segredo quebrado | é falha, e a prova é o servidor devolver conteúdo autenticado para um token que ninguém assinou | `crit` |

Misturar as duas é como um relatório de JWT vira uma página de observações que
o programa fecha como *informative*.

## O oráculo vem antes das forjas

Antes de forjar qualquer coisa, a ferramenta mede como o endpoint responde:

```
oráculo  : com token → 200 (4.812 bytes) · com token inválido → 401 (28 bytes)
```

Se as duas respostas forem **iguais**, ela para:

```
PARANDO: este endpoint responde IGUAL com token válido e com token inválido.
Ele não distingue sessão, então nenhuma forja provaria nada aqui.
```

Sem essa medição, "o servidor devolveu 200 para o token forjado" não significa
nada: endpoint público devolve 200 para qualquer coisa, e a ferramenta
reportaria `alg=none` crítico em toda página de login. Um relatório com
`alg=none` falso é pior que um relatório sem nada.

A comparação usa a régua do [`dirfuzz`](../dirfuzz/): status igual e tamanho
dentro de uma margem de 5% (mínimo de 32 bytes), porque página autenticada tem
token de CSRF, timestamp e saudação com o nome — bytes que mudam a cada
requisição sem que a decisão mude.

## As forjas

| variante | o que a aceitação prova |
|---|---|
| `alg=none`, `None`, `NONE`, `nOnE` | a biblioteca desliga a verificação quando o **token** manda. As quatro grafias existem porque a comparação do servidor costuma ser sensível a maiúscula, e `nOnE` passa onde `none` é bloqueado |
| **assinatura adulterada** (um byte trocado) | a aplicação **decodifica** o JWT sem verificá-lo — `jwt.decode(t)` em vez de `jwt.decode(t, chave, algorithms=[…])`. É a mais grave e a mais fácil de escrever sem querer |
| **assinatura vazia** | implementação que trata "sem assinatura" como "nada a verificar" |
| **alg desconhecido** (`""`, `jwtprobe`, `HS256 `) | superset do alg=none: biblioteca que cai no caminho padrão para um alg que não reconhece pula a verificação (CVE-2026-23993). Não precisa da palavra 'none' nem que ela passe pela blocklist |
| **injeção de `kid`** (só quando o token usa `kid`) | `kid→../../dev/null` faz a chave ser vazia (forja HS256 de segredo vazio); `kid` com `' UNION SELECT 'x'-- -` prova SQLi pré-auth e devolve a chave que o atacante assinou |
| **confusão RS256→HS256** | o servidor escolhe o algoritmo pelo que o token diz, e a **chave pública** — que é pública — vira o segredo do HMAC |

A confusão só é montada quando o token original é `RS*` **e** há `-pub`: montá-la
a partir de um HS256 produziria um token que não testa nada. A chave usada é o
conteúdo **literal** do arquivo (com cabeçalho PEM e quebras de linha), porque é
exatamente esse texto que o servidor vulnerável passa para a função de
verificação.

## Segredo fraco (`-w`) — offline

`-w` não toca no alvo: HMAC é uma conta local, e ou o segredo assina o token que
você já tem, ou não assina. Só faz sentido em `HS256/384/512`, e a ferramenta diz
isso em vez de rodar a wordlist inteira contra um `RS256`.

Quando não acha, a mensagem é a honesta: *"o segredo não está NESTAS listas"* —
não *"o segredo é forte"*.

## As partes cruas importam

A conferência usa o cabeçalho e o payload **como vieram**, não reserializados. A
ordem das chaves faz parte do que foi assinado, e `encoding/json` ordena as
chaves alfabeticamente: remontar o token para conferi-lo quebraria a assinatura
de qualquer token cujo cabeçalho seja `{"typ":"JWT","alg":"HS256"}` — que é a
ordem que metade das bibliotecas emite.

## Onde o token vai (`-onde`)

```
auth            → Authorization: Bearer <token>   (padrão)
header:X-Token  → nesse cabeçalho, cru
cookie:sessao   → nesse cookie
query:token     → nesse parâmetro da URL
```

## O que ela não faz

- **Não afirma nada sem oráculo** — ver acima.
- **Não escala.** Confirmada a aceitação, quem decide trocar `"role":"user"` por
  `"role":"admin"` é quem opera.
- **`kid` é testado ativamente** quando o token o usa (traversal p/ chave vazia e
  SQLi por UNION SELECT). Já **`jku`/`x5u` só são apontados**: explorá-los exige um
  servidor seu do outro lado (use o [`oobcatch`](../oobcatch/)) para hospedar o JWKS.
- **Não conclui que o token é seguro** quando nenhuma forja passa: ela diz que a
  assinatura e o algoritmo são verificados, e que isso não cobre o resto.

## Eventos (`-json`)

Segue o [`../EVENTOS.md`](../EVENTOS.md): `begin`, `finding`
(`jwt-alg-none`, `jwt-alg-desconhecido`, `jwt-sem-verificacao`, `jwt-confusao-algoritmo`,
`jwt-kid-traversal`, `jwt-kid-sqli`, `jwt-segredo-fraco` — todos `crit`; `jwt-sem-expiracao` `low`;
`jwt-chave-remota`, `jwt-kid-caminho` `med`), `log` (oráculo inconclusivo) e
`end`.

## Verificação

`go test` cobre, sem rede: a decodificação (com e sem `Bearer`) e a recusa do que
não é JWT; a conferência de HMAC exata; que a conferência usa as **partes cruas**
— o teste monta um cabeçalho com as chaves fora da ordem alfabética, que é
justamente o que quebraria numa implementação que reserializa; as quatro grafias
de `none`, todas com assinatura vazia; que a forja **não estraga o token
original** (as variantes são montadas em sequência e uma mexe no `alg`); que a
assinatura adulterada é de fato diferente e deixa de conferir — sem isso o
"teste" mandaria o token legítimo e concluiria que ele foi aceito; que a confusão
só é montada com `RS*` **e** chave pública, e que o token resultante confere com
a chave pública como segredo (que é literalmente o que o servidor vulnerável
faz); os três avisos de claims, e que um token bem formado não gera nenhum.

Do oráculo: que a margem absorve ruído de CSRF/timestamp, que uma diferença
grande não passa, que status diferente nunca passa, e que a margem mínima
protege a resposta pequena.
