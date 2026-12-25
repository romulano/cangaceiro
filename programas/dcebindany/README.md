# dcebindany

Testa se um endpoint DCE/RPC sobre TCP aceita bind **anônimo** para uma interface arbitrária. Envia um único BIND (v5.0, um presentation context, transfer syntax NDR 2.0, sem autenticação), lê a resposta e encerra. Nenhum método RPC é chamado.

Use somente em alvos para os quais você tem autorização.

## Compilação

    go build

Requer Go 1.23; só usa a biblioteca padrão.

## Uso

    dcebindany [flags] <host> <port> <uuid> [<version>]

- `uuid`: formato 8-4-4-4-12
- `version`: major.minor, default `1.0`

Flags, aceitas antes ou depois dos argumentos:

| Flag | Default | Descrição |
|---|---|---|
| `-timeout` | `5s` | Prazo total para conectar, enviar e ler |
| `-json` | desligado | Saída em NDJSON |
| `-h`, `--help` | | Ajuda |

## Interfaces de interesse

| Protocolo | UUID | Versão |
|---|---|---|
| MS-RPRN (spooler) | `12345678-1234-abcd-ef00-0123456789ab` | 1.0 |
| MS-EFSRPC (via lsarpc) | `c681d488-d850-11d0-8c52-00c04fd90f7e` | 1.0 |
| MS-EFSRPC (via efsrpc) | `df1941c5-fe89-4e79-bf10-463657acf44d` | 1.0 |
| MS-DFSNM | `4fc742e0-4a10-11cf-8273-00aa004ae673` | 3.0 |
| MS-DRSR | `e3514235-4b06-11d1-ab04-00c04fc2dcd2` | 4.0 |

## Exemplos

    dcebindany dc01.exemplo 49667 e3514235-4b06-11d1-ab04-00c04fc2dcd2 4.0
    dcebindany 192.0.2.10 49670 12345678-1234-abcd-ef00-0123456789ab -timeout 2s -json

Saída humana:

    [+] dc01.exemplo:49667 e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4.0: BIND_ACK, bind anônimo aceito (result=0) sec_addr="49667"

## Formato do -json

Um objeto por execução, em uma linha:

    {"event":"bind_result","time":"2026-01-01T12:00:00Z","host":"192.0.2.10","port":49670,"uuid":"12345678-1234-abcd-ef00-0123456789ab","version":"1.0","status":"rejected","accepted":false,"response":"bind_ack","result_code":2,"reason_code":1,"reason":"provider_rejection: abstract_syntax_not_supported (interface/versão não registrada neste endpoint)","secondary_address":"49670","elapsed_ms":12}

- `status`: `accepted`, `rejected` ou `error`
- `response`: `bind_ack`, `bind_nak` ou `fault`; ausente se nenhuma dessas respostas foi recebida
- `result_code`, `reason_code`, `reason`, `fault_status`, `secondary_address`, `error`: presentes quando aplicáveis

Erros de uso vão para stderr em texto, mesmo com `-json`.

## Códigos de saída

| Código | Significado |
|---|---|
| 0 | Bind aceito |
| 1 | Bind rejeitado (contexto recusado, BIND_NAK ou FAULT) |
| 2 | Erro de uso |
| 3 | Erro de rede ou parse |

## Interpretação e limites

- Bind aceito **não** prova vulnerabilidade nem acesso anônimo aos métodos: o servidor pode exigir autenticação só na chamada.
- Uma rejeição vale só para o endpoint testado; a interface pode estar em outra porta.
- Só há suporte a TCP direto (`ncacn_ip_tcp`). Muitas dessas interfaces, como MS-DFSNM e MS-EFSRPC, costumam ser expostas por named pipes em SMB (445), que esta ferramenta não testa. Não aponte para a porta 445.
- Portas RPC costumam ser dinâmicas; descubra-as pelo endpoint mapper (TCP 135).
