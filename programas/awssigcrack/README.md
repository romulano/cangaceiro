# awssigcrack — quebra offline da secret key de uma URL pré-assinada AWS SigV4

Reconstrói a *canonical request* a partir da própria URL, recalcula a assinatura para cada
candidata da wordlist e compara com o `X-Amz-Signature`. **Zero requisições ao alvo.**

Serve para S3, MinIO, Ceph, R2 — qualquer implementação que fale SigV4.

## Por que funciona

Uma URL pré-assinada vazada entrega de graça o access key, a região, o serviço, a data, o
escopo **e** uma assinatura HMAC válida sobre uma canonical request que dá para reconstruir
inteira. Isso é um oráculo offline perfeito: milhões de candidatas testadas sem rate limit,
sem log e sem ruído no alvo.

`john` e `hashcat` não têm modo para SigV4, e o [`hashcrack`](../hashcrack/) cobre só
md5/sha\*/NTLM/crypt — daí a ferramenta separada.

## Uso

```bash
awssigcrack -url 'https://bucket.s3.amazonaws.com/f.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&...' \
            -w ../../seclists/Passwords/Leaked-Databases/rockyou.txt

awssigcrack -url '<url>' -w lista.txt -rules      # Word, WORD, word123, word!, word2026
awssigcrack -url '<url>' -show-canonical          # confere o que está sendo assinado
awssigcrack -url '<url>' -verify 'minhachave'     # testa uma só e mostra a assinatura
```

| opção | o que faz |
|---|---|
| `-url` | URL pré-assinada completa, com `X-Amz-Signature` |
| `-w` | wordlist de candidatas (`-` lê do stdin) |
| `-X` | método HTTP assinado (padrão: deduzido de `x-id`, senão `GET`) |
| `-c` | goroutines (padrão: número de CPUs) |
| `-rules` | variações simples por palavra |
| `-show-canonical` | imprime canonical request e string-to-sign e sai |
| `-verify` | testa uma única secret |
| `-q` | só imprime a secret encontrada |
| `-json` | emite NDJSON em stdout; o acerto vira o finding `aws-secret-quebrada` (crit) |

Saída: `secret: <valor>` em stdout, progresso em stderr. Status `0` achou, `1` wordlist
esgotada, `2` erro de uso.

## Verificação

Usada em `ctf-02`. `-show-canonical` permite conferir a reconstrução contra a documentação
do SigV4 antes de gastar wordlist, e `-verify` fecha o ciclo mostrando a assinatura
calculada ao lado da do alvo.

**Vetor independente** (2026-07-27): uma URL pré-assinada foi gerada por uma implementação
SigV4 escrita em Python direto da especificação — derivação de chave `AWS4` →
data → região → serviço → `aws4_request`, canonical request com `UNSIGNED-PAYLOAD` — com a
secret `wJalrXUtnFEMI`. A ferramenta recuperou a secret a partir da URL. Prova que a
reconstrução da canonical request bate com a de um assinador que não compartilha código com
ela.

Ainda **sem `go test`** (o vetor acima foi conferido à mão, não está automatizado). Com
`-json`, o acerto é emitido como o finding `aws-secret-quebrada` (crit). O insumo — uma URL
pré-assinada vazada — é achado de julgamento, não fato derivável de porta aberta.
