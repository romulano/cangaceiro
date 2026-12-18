# krbtgscrack — quebra offline por dicionário de hashes Kerberoast $krb5tgs$23$ (RC4-HMAC)

Ferramenta de linha de comando em Go (apenas biblioteca padrao, sem dependencias externas) para quebra offline por dicionario de hashes **Kerberoast** no formato `$krb5tgs$23$` (etype 23, RC4-HMAC/RFC4757).

Uso **somente em ambientes/sistemas com autorizacao explicita para teste de seguranca**.

## Como funciona

Para cada senha candidata da wordlist:

1. `NTLM = MD4(UTF16LE(senha))` — o MD4 e implementado manualmente em Go puro (RFC 1320), pois a stdlib nao possui `crypto/md4`.
2. `usage_bytes = 0x02 0x00 0x00 0x00` (little-endian do inteiro 2, key usage do Kerberoast).
3. `K1 = HMAC-MD5(key=NTLM, msg=usage_bytes)`
4. `K3 = HMAC-MD5(key=K1, msg=checksum)`
5. `plaintext = RC4(key=K3).decrypt(edata2)` (usando `crypto/rc4` da stdlib)
6. `checksum_calc = HMAC-MD5(key=K1, msg=plaintext)`
7. Se `checksum_calc == checksum`, a senha esta correta.

O trabalho e dividido entre `-t` goroutines workers que consomem a wordlist de um canal compartilhado; ao encontrar a senha, um canal `done` e fechado para interromper rapidamente as demais goroutines e a leitura da wordlist.

## Build

```sh
go build -o krbtgscrack .
```

(Go 1.23, sem necessidade de rede nem `go get`.)

## Formato do hash de entrada

O arquivo passado em `-hash` deve conter (em qualquer linha nao vazia) algo como:

```
$krb5tgs$23$*usuario$REALM.LOCAL$cifs/servidor.realm.local*$<32 hex chars = checksum>$<edata2 em hex>
```

- O campo apos o 2º `*`, dividido por `$`, fornece o checksum (16 bytes / 32 hex chars) e o edata2 (hex, pode ter sido quebrado em varios segmentos pelo `$`, todos sao concatenados).

## Flags

| Flag    | Obrigatoria | Descricao |
|---------|-------------|-----------|
| `-hash` | sim | Arquivo contendo a linha do hash `$krb5tgs$23$...` |
| `-w`    | sim | Wordlist, uma senha candidata por linha |
| `-o`    | nao  | Arquivo onde gravar a senha encontrada |
| `-t`    | nao  | Numero de workers paralelos (padrao: numero de CPUs) |
| `-json` | nao  | Saida em NDJSON em vez de texto legivel |

## Exemplos

Saida legivel:

```sh
./krbtgscrack -hash hash.txt -w rockyou.txt -t 8
```

Saida NDJSON (para paineis/pipelines):

```sh
./krbtgscrack -hash hash.txt -w rockyou.txt -t 8 -o achada.txt -json
```

## Formato do `-json` (NDJSON)

Cada linha e um objeto JSON com os campos:

```json
{"type":"progress","tried":1000,"time":"..."}
{"type":"found","password":"senha123","tried":45231,"time":"..."}
{"type":"notfound","tried":14344399,"time":"..."}
{"type":"error","message":"descricao do erro","time":"..."}
{"type":"info","message":"alvo: user=... realm=... spn=...","time":"..."}
```

- `progress`: emitido a cada 1000 tentativas.
- `found`: senha correta encontrada (programa sai com codigo 0).
- `notfound`: wordlist esgotada sem sucesso (programa sai com codigo 1).
- `error`: erro de uso/parse/IO (programa sai com codigo 1 ou 2).

## Codigos de saida

- `0`: senha encontrada.
- `1`: senha nao encontrada ou erro de execucao (ex.: falha de I/O).
- `2`: erro de uso (flags obrigatorias ausentes).
