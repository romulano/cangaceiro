# dcerpcbind — testa bind anônimo DCE/RPC (MSRPC) nas interfaces LSARPC e SAMR e diz se cada uma foi aceita, rejeitada ou deu erro

Sonda de bind anonimo DCE/RPC (MSRPC) sobre TCP. Para cada interface (LSARPC e SAMR) abre uma conexao TCP nova, envia um PDU BIND (tipo 0x0b, versao 5.0, sem autenticacao, `auth_length=0`) com um unico contexto (NDR 2.0) e interpreta a resposta:

- `BIND_ACK` (0x0c) -> **ACEITO**
- `BIND_NACK` (0x0d) -> **REJEITADO** + `reject_reason` numerico
- timeout, conexao recusada, RST/EOF ou resposta invalida -> **ERRO**

Se vier `BIND_ACK` mas o contexto for recusado (result != 0), o veredito e REJEITADO com detalhe.

Interfaces testadas:

| Nome   | UUID                                 | Versao |
|--------|--------------------------------------|--------|
| LSARPC | 12345778-1234-abcd-ef00-0123456789ab | 0.0    |
| SAMR   | 12345778-1234-abcd-ef00-0123456789ac | 1.0    |

Apenas biblioteca padrao (Go 1.23). Use somente em sistemas que voce esta autorizado a testar.

## Build

    go build -o dcerpcbind .

## Uso

    dcerpcbind <host> [-port 135] [-timeout 5s] [-json]

| Flag       | Descricao                                   | Default |
|------------|---------------------------------------------|---------|
| `-port`    | porta TCP do alvo                           | 135     |
| `-timeout` | timeout de rede por teste (dial + I/O)      | 5s      |
| `-json`    | saida NDJSON (um objeto por linha)          | off     |

Nota: o PDU e enviado cru sobre TCP. Em 135 (epmap) e comum receber BIND_NACK para interfaces que nao sao do endpoint mapper; em 445 o servico espera SMB, entao o resultado tende a ser ERRO.

Codigos de saida: `0` testes concluidos, `1` ao menos um teste com ERRO de rede, `2` erro de uso.

## Exemplos

    dcerpcbind alvo.exemplo
    dcerpcbind alvo.exemplo -port 135 -timeout 3s -json

Saida texto:

    host=alvo.exemplo porta=135 interface=LSARPC veredito=REJEITADO reject_reason=4 (protocol_version_not_supported)
    host=alvo.exemplo porta=135 interface=SAMR veredito=ACEITO (BIND_ACK: SAMR bind anonimo ACEITO)

## Formato -json (NDJSON)

Um objeto por interface:

    {"host":"alvo.exemplo","port":135,"interface":"LSARPC","verdict":"REJEITADO","pdu_type":"BIND_NACK","reject_reason":4,"reason_text":"protocol_version_not_supported"}
    {"host":"alvo.exemplo","port":135,"interface":"SAMR","verdict":"ERRO","error":"timeout aguardando resposta"}

Campos: `host`, `port`, `interface`, `verdict` (`ACEITO`|`REJEITADO`|`ERRO`), `pdu_type`, `reject_reason`, `reason_text`, `detail`, `error` (os ultimos omitidos quando vazios).
