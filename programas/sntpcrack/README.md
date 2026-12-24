# sntpcrack

Quebra de hash **MS-SNTP** (ataque *timeroast*, formato `$sntp-ms$`, equivalente ao modo **31300** do hashcat) por dicionario. Uso **autorizado** apenas.

## Como funciona

O MS-SNTP assina a resposta NTP com um MAC derivado do hash NTLM da conta de computador:

```
NTLM   = MD4(UTF-16LE(senha))        # MD4 implementado manualmente (stdlib nao tem)
MAC    = HMAC-MD5(key=NTLM, msg=bytes_do_pacote_NTP)
```

Para cada candidato, `sntpcrack` calcula o MAC e compara (em hex) com o `<hexmd5>` do hash. Se bater, a senha foi encontrada.

## Formato do hash

```
$sntp-ms$<hexmd5>$<hexpacket>
```

- `<hexmd5>`  : digest HMAC-MD5 esperado (16 bytes / 32 chars hex)
- `<hexpacket>`: bytes do pacote NTP (hex)

## Uso

```
sntpcrack -hash '$sntp-ms$<hexmd5>$<hexpacket>' -w <wordlist> [-rules] [-t n] [-q] [-json]
```

### Flags

| Flag     | Descricao |
|----------|-----------|
| `-hash`  | Hash MS-SNTP no formato `$sntp-ms$<hexmd5>$<hexpacket>` (obrigatorio) |
| `-w`     | Arquivo de wordlist, uma senha por linha (obrigatorio) |
| `-rules` | Aplica variacoes: capitalize, upper, lower + sufixos `123 ! 2023 2024 2025 01` |
| `-t`     | Numero de workers concorrentes (padrao: NumCPU) |
| `-q`     | Silencioso: imprime apenas o achado final |
| `-json`  | Saida NDJSON (um objeto JSON por linha) |
| `-h`     | Ajuda |

## Exemplos

```bash
sntpcrack -hash '$sntp-ms$aabbccdd...$ddeeff...' -w rockyou.txt -rules -t 8
sntpcrack -hash '$sntp-ms$...$...' -w senhas.txt -json
```

## Saida

Humano:
```
CRACKED: P@ssw0rd
```
ou `nao quebrado` (codigo de saida 1).

### Formato `-json` (NDJSON)

Um objeto por linha:

```json
{"event":"start","message":"iniciando ataque de dicionario"}
{"event":"cracked","password":"P@ssw0rd","tried":1423}
{"event":"not_found","tried":500000,"message":"nao quebrado"}
```

Campos: `event` (`start`|`cracked`|`not_found`), `password`, `tried` (candidatos testados), `message`.

## Codigos de saida

- `0` : senha encontrada
- `1` : nao quebrado
- `2` : erro de uso / parse

## Build

```bash
go build -o sntpcrack .
```

Somente biblioteca padrao. Sem dependencias externas.
