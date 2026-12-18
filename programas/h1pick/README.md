# h1pick — qual programa de bug bounty vale a sessão

A decisão mais cara do modo bounty é a primeira: **qual programa atacar**. Errar aqui
custa a sessão inteira antes do primeiro teste — foi o que aconteceu duas vezes:

- `coupang_tw`: cadastro exigia telefone taiwanês e o time não fornece conta de teste.
  Toda a superfície autenticada (IDOR/BOLA, lógica de negócio) ficou fora de alcance.
  Além disso, 969 relatórios recebidos em 90 dias — a vitrine do H1 mostrava "5", porque
  o card conta **resolvidos**, não recebidos.
- `box_private`: programa maduro, 35 hipóteses testadas, nenhum achado.

Os critérios são os do modo bounty (listados abaixo). Esta ferramenta os aplica de forma
mecânica e auditável, para a escolha não depender de impressão.

```bash
h1pick -exemplo > candidatos.json                     # formato de entrada
h1pick -in candidatos.json -dir ./bounty     # ranking, já reprovando os trabalhados
h1pick -in candidatos.json -excluir notion,kong       # mesma coisa, lista à mão
h1pick -in candidatos.json -todos                     # inclui reprovados e o motivo
cat candidatos.json | h1pick -json                    # NDJSON (EVENTOS.md)
```

## Não fala com a rede

`h1pick` não faz uma requisição sequer. O catálogo do HackerOne é lido pelo **navegador
MCP** (é lá que está a sessão do usuário) e despejado aqui como JSON. A ferramenta é
aritmética pura sobre esses números — não vê cookie, não vê credencial, não guarda nada.

## Filtros duros — reprova em um, está fora

| filtro | regra |
|---|---|
| `bounty_min >= 1` | o programa paga **dinheiro** em Low. VDP, swag e reputação não contam |
| `cadastro_gratis` | dá para criar conta de teste sem pagar |
| `servico_gratis` | dá para usar o produto sem assinar/comprar |
| `!exige_convite` | sem convite, NDA, VPN ou credencial fornecida pelo time |
| `superficie_web` | há aplicação web alcançável pelo navegador |
| `friccao_cadastro` | `cartao`, `documento` e `telefone-estrangeiro` reprovam: o cadastro não se completa sozinho |
| `ja_trabalhado` | **regra 19**: já existe pasta em `bounty/<handle>/`. Terreno lavrado, escopo peneirado. Vem do JSON, de `-dir` ou de `-excluir` |

## Ranqueamento — 100 pontos: pouca concorrência e fila viva

| peso | critério | por quê |
|---|---|---|
| 25 | poucos relatórios em 90 dias | duplicata paga zero |
| 20 | programa novo | superfície ainda não peneirada |
| 20 | tabela de bounty **baixa** (≥ US$ 1) | bounty gordo atrai fila; bounty pequeno, não |
| 15 | **time responde rápido** | regra 2: relatório parado na triagem não vira dinheiro nem aprendizado — e a sessão inteira aposta num alvo só |
| 7 | escopo com wildcard | mais superfície por unidade de esforço |
| 6 | cadastro sem fricção | destrava a superfície autenticada |
| 5 | último relatório resolvido recente | fila curta pode ser programa morto (`insightly`: 196 recebidos, US$ 0 pagos, cinco meses sem resolver) |
| 2 | safe harbor | proteção legal |

A nota de bounty é **invertida de propósito**: US$ 1 vale 20 pontos, US$ 500 vale 0.
Não é erro de sinal — é a regra 5 do modo.

Resposta e atividade andam em par: `resposta_dias` sozinho é meio indicador, porque um
time pode responder rápido e não resolver nada. Por isso `dias_ultimo_resolvido` pontua
separado e dispara **atenção** acima de 90 dias.

## Campo ausente é pendência, não zero

Um candidato sem `relatorios_90d` não fica com nota zero naquele critério e segue como se
estivesse avaliado: ele vira **`pendente`**, com a lista do que falta ler na página do
programa. O status é `aprovado` só quando todos os filtros duros foram verificados de fato.

Alguns fatos não reprovam, mas mudam a tática, e saem como **atenção**: escopo sem
wildcard (enumerar subdomínio não gera alvo novo), captcha no cadastro (cada conta custa
uma interrupção do usuário), política que proíbe scanner, fila alta de relatórios.

## Saída

Texto em `stdout` (greppável), erros em `stderr`, `-json` emitindo NDJSON conforme
[`EVENTOS.md`](../EVENTOS.md): `begin`, um evento `programa` por candidato, `end`.

## Testes

`go test ./...` cobre os filtros duros um a um, a inversão da nota de bounty, a
transformação de campo ausente em pendência e a ordem final (aprovado → pendente →
reprovado, e por nota dentro de cada faixa).
