# lsalookupsids

Traduz SIDs em nomes de contas via LSARPC (`LsarLookupSids`) usando sessão nula SMB2.
Escrito em Go, somente com a biblioteca padrão.

**Use apenas em sistemas para os quais você tem autorização.** A ferramenta só faz consultas, mas gera eventos de logon anônimo no alvo.

## Compilação

    go build

## Uso

    lsalookupsids -target <ip> [-domain-sid <SID>] [-start 1000] [-end 1200] [opções]

O alvo também pode ser o primeiro argumento: `lsalookupsids <ip> [opções]`.

| Flag | Padrão | Descrição |
|---|---|---|
| `-target` | | IP ou hostname do alvo (obrigatório) |
| `-port` | `445` | Porta TCP do SMB |
| `-domain-sid` | | SID base; se omitido, é consultado no alvo |
| `-start` | `1000` | Primeiro RID |
| `-end` | `1200` | Último RID (inclusivo) |
| `-batch` | `100` | SIDs por chamada (1 a 1000) |
| `-timeout` | `10s` | Timeout da conexão e de cada operação |
| `-verbose` | `false` | Mostra também RIDs não mapeados |
| `-json` | `false` | Saída NDJSON em stdout |

## Exemplos

Contas embutidas e criadas, com descoberta automática do SID:

    lsalookupsids -target 192.0.2.10 -start 500 -end 1500

Grupos locais BUILTIN:

    lsalookupsids -target 192.0.2.10 -domain-sid S-1-5-32 -start 544 -end 582

## Etapas

`connect`, `negotiate`, `session_setup`, `tree_connect`, `pipe_open`, `rpc_bind`, `open_policy`, `query_domain_sid` (só sem `-domain-sid`) e `lookupsids`.

Cada etapa informa sucesso ou falha, e a execução para na primeira falha.

Diagnóstico comum:

- `session_setup` negado: o alvo recusa logon anônimo.
- `tree_connect` ou `pipe_open` com `STATUS_ACCESS_DENIED`: sessão nula aceita, mas sem acesso ao IPC$ ou ao pipe (`RestrictNullSessAccess`, `NullSessionPipes`).
- `open_policy` ou `lookupsids` negado: a política LSA bloqueia anônimos.
- `query_domain_sid` negado: tente informar `-domain-sid`.

## Saída humana

Os resultados vão para stdout, separados por tabulação: RID, SID, `DOMINIO\nome` e tipo.
Etapas, erros, resumo e RIDs não mapeados vão para stderr.

## Formato do -json

Um objeto por linha em stdout. Todos têm `event` e `target`. Erros de uso saem em texto por stderr.

| `event` | Campos |
|---|---|
| `step` | `step`, `status` (`ok` ou `fail`), `detail` ou `error` |
| `domain` | `domain`, `sid` |
| `result` | `rid`, `sid`, `domain`, `name`, `account`, `type`, `type_id` |
| `unmapped` | `rid`, `sid`, `type` (só com `-verbose`) |
| `summary` | `success`, `queried`, `resolved`, `error` (se houver) |

Exemplo ilustrativo:

    {"detail":"IPC$","event":"step","status":"ok","step":"tree_connect","target":"192.0.2.10"}
    {"account":"LAB\\ana","domain":"LAB","event":"result","name":"ana","rid":1104,"sid":"S-1-5-21-1-2-3-1104","target":"192.0.2.10","type":"SidTypeUser","type_id":1}
    {"event":"summary","queried":201,"resolved":1,"success":true,"target":"192.0.2.10"}

## Códigos de saída

- `0`: consulta concluída, mesmo que nenhum RID tenha sido resolvido
- `1`: falha em alguma etapa
- `2`: erro de uso

## Limitações

- Dialetos SMB 2.0.2, 2.1, 3.0 e 3.0.2. Não há suporte a SMB1 nem a alvos que aceitem somente 3.1.1.
- Sem assinatura ou criptografia SMB: alvos que as imponham à sessão nula vão recusar a conexão.
- As consultas são sequenciais, pois usam um único pipe. Ajuste `-batch` para reduzir o número de chamadas.
- O código foi entregue sem ter sido compilado ou testado contra um servidor real. Valide em laboratório antes de usar em um trabalho.
