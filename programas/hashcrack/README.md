# hashcrack — quebrador de hash por dicionário, paralelo

**Substitui:** `ctf-08/exploits/ntcrack.py` (NTLM = MD4 do UTF-16LE, multiprocesso) e
`john`/`hashcat` quando não estão no host.

**Por que existe:** na ctf-08 nem john nem hashcat estavam instalados, e o NT hash do
`svc_scada` (extraído da keytab, etype 23 = rc4-hmac = NT hash) precisava ser quebrado
para descobrir o padrão de senha do domínio. O `ntcrack.py` resolveu, mas era single-format
e dependia do PyCryptodome. Aqui é um binário estático, sem dependência, com mais formatos.

## Build

```bash
cd programas/hashcrack && go build -o hashcrack .
```

Três arquivos, todos Go puro: [main.go](main.go) (CLI + workers), [md4.go](md4.go) (MD4 para
NTLM — a stdlib não traz), [unixcrypt.go](unixcrypt.go) (os formatos do shadow).

## Formatos

| suportado | detecção |
|---|---|
| `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512` (hex) | por comprimento |
| `ntlm` (MD4 do UTF-16LE) | hex de 32 → force com `-f ntlm` (colide com md5) |
| md5crypt `$1$`, sha256crypt `$5$`, sha512crypt `$6$` (com/sem `rounds=`) | por prefixo |

**Não suportados** (exigiriam dependência): bcrypt `$2*$`, yescrypt `$y$`, argon2. O
programa detecta, avisa e sugere john/hashcat só para esses.

Todos os algoritmos foram conferidos contra referência: md5/sha* contra `hashlib`,
NTLM contra os vetores canônicos, e `$1$/$5$/$6$` contra o `libcrypt` do sistema.

## Desempenho e paralelismo

- A wordlist é lida **uma vez**, em lotes de 2048 linhas distribuídos para N workers
  (padrão: nº de CPUs) — para hash raw o gargalo é a leitura, não o cálculo.
- Primeiro acerto de cada hash cancela o resto; com vários hashes, para quando todos caem.
- `-rules` reproduz o mangling do ntcrack.py (capitalize/upper + sufixos `1 123 ! 2026 …`),
  útil para achar o padrão de senha de um domínio a partir de uma palavra-base.

## Uso

```bash
hashcrack -h

# NT hash do svc_scada, como na ctf-08
hashcrack -f ntlm -hash <nthash> \
          -w seclists/Passwords/Leaked-Databases/rockyou.txt -rules

# /etc/shadow inteiro (formato usuario:hash), auto-detecção por linha
hashcrack -hf shadow.txt -w seclists/Passwords/Leaked-Databases/rockyou.txt -o loot/cracked.txt

# md5 avulso
hashcrack -hash 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt

# wordlist pela entrada padrão (encadear com crunch/cewl)
cewl http://alvo | hashcrack -hf hashes.txt -w -
```

Senhas quebradas vão para stdout; com `-q`, só a senha (para pipe). Sai 0 se quebrou ao
menos um, 1 se nenhum — encadeável.

## Saída NDJSON (`-json`)

`-json` **acrescenta** um modo: sem a flag a saída de texto é exatamente a de sempre. Com
ela o **stdout vira NDJSON** (um evento por linha, escrito no instante do acerto) e o
progresso/avisos continuam no **stderr**. `-q` não altera o NDJSON. `-o` não é afetado.
Contrato completo em [../EVENTOS.md](../EVENTOS.md).

```bash
hashcrack -hf shadow.txt -w rockyou.txt -json | jq -c .
```

```json
{"argv":["-hf","shadow.txt","-w","rockyou.txt","-json"],"kind":"begin","start":"2026-07-26T21:48:05Z","tool":"hashcrack","v":1}
{"kind":"cracked","plain":"letmein","tool":"hashcrack","type":"unix-crypt","user":"root","value":"$6$abcdefgh$rP8HGKCp…"}
{"kind":"cracked","plain":"password","tool":"hashcrack","type":"md5","user":"alice","value":"5f4dcc3b5aa765d61d8327deb882cf99"}
{"count":2,"dur_ms":3,"kind":"end","ok":true,"tool":"hashcrack"}
```

| evento | campos |
|---|---|
| `begin` | `tool`, `v`, `argv`, `start` — sempre a primeira linha |
| `cracked` | `value` (o hash normalizado), `plain` (a senha), `type` (tipo detectado), `user` (só quando a entrada era `usuario:hash`) |
| `end` | `tool`, `ok`, `count` (quantos `cracked`), `dur_ms`, `err`? — sempre a última linha |

`end` sai também em erro fatal (`ok:false` + `err`, exit 2) e em Ctrl+C
(`ok:false`, `err:"interrompido antes de esgotar a wordlist"`) — é o que distingue
"terminou sem achar" de "morreu no meio". Nada quebrado continua sendo exit 1 com
`{"ok":true,"count":0}`. `-h` e erro de uso continuam em texto puro no stderr, sem NDJSON.

> Contexto do playbook: brute/crack de senha é **último recurso** (`ctf.md` §3). O uso
> legítimo aqui é o da ctf-08 — quebrar **um** hash já obtido para descobrir o padrão de
> senha e testar reuso, não varrer o domínio às cegas.
