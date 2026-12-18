# flasksigcrack — quebra offline do SECRET_KEY de um cookie de sessão Flask

Substituto de `flask-unsign --unsign`. Reconstrói a assinatura `itsdangerous` para cada
candidata e compara com a do cookie. **Zero requisições ao alvo.**

## Por que funciona

Um cookie de sessão Flask é `payload.timestamp.assinatura`, tudo em claro menos a chave. É um
oráculo offline: dá para testar milhões de candidatas a `SECRET_KEY` sem tocar no servidor.
Com a chave, forja-se qualquer sessão — `{"uid":1}`, `{"admin":true}`, o que a aplicação ler.

Existe porque `flask-unsign`/`itsdangerous` quase nunca estão instalados no host de onde se
está trabalhando.

## Uso

```bash
flasksigcrack -c 'eyJ1aWQiOjMzfQ.ambc0A.BqCK...' \
              -w ../../seclists/Passwords/Leaked-Databases/rockyou.txt

flasksigcrack -c '<cookie>' -verify 'dev'          # testa uma só e mostra as assinaturas
flasksigcrack -c '<cookie>' -w lista.txt -salt outro-salt
```

| opção | o que faz |
|---|---|
| `-c` | cookie de sessão completo (`payload.ts.sig`) |
| `-w` | wordlist de candidatas (`-` lê do stdin) |
| `-all` | testa todas as combinações derivação × digest (padrão ligado) |
| `-salt` | salt do signer (Flask usa `cookie-session`) |
| `-c-workers` | goroutines (padrão: nº de CPUs) |
| `-verify` | testa uma única secret |
| `-q` | só imprime a secret encontrada |

Cobre as derivações `hmac` (default do Flask), `concat` e `django-concat`, com `sha1` e
`sha256`. Saída: `secret: <valor>  [derivacao/digest]`. Status `0` achou, `1` esgotou,
`2` erro de uso.

## Verificação

Usada em `ctf-11`. O modo `-verify` serve de teste manual: dado um cookie de chave
conhecida, a assinatura calculada tem que bater com a do cookie.

**Vetor independente** (2026-07-27): um cookie foi assinado por uma implementação do esquema
`itsdangerous` escrita em Python direto da especificação — `chave = HMAC(secret, "cookie-session",
sha1)`, depois `sig = HMAC(chave, "payload.timestamp", sha1)` em base64url sem padding — com a
chave `dev-secret-123`. A ferramenta recuperou a chave **e** classificou corretamente a
derivação (`[hmac/sha1]`, o default do Flask).

Ainda **sem `go test`** (o vetor acima foi conferido à mão, não está automatizado) e **sem
`-json`**: não está no catálogo do `ctfmotor`, porque o insumo — um cookie colhido do
navegador — não é fato derivável de porta aberta.
