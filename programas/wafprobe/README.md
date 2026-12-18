# wafprobe — mapeia o que um WAF bloqueia (palavras-chave e operadores) e encontra a variação de payload que passa

Mapeia o que um WAF bloqueia e encontra o payload que passa. Nasceu em um
desafio de CTF com SQLi confirmada pelo erro verboso do PDO, mas
um WAF devolvia **403** para `or`, `and`, `||`, `order by` e `group_concat` —
enquanto deixava `union`, `select` e `--` passarem. Descobrir isso na mão custa
dezenas de `curl`; a ferramenta manda as variações, classifica cada resposta
contra um oráculo calibrado e diz qual passou.

## Uso

```bash
wafprobe -u '<url com FUZZ>' [-mode detect|tokens|bisect|bypass] [flags]
```

O `FUZZ` marca onde o payload entra: na URL, no corpo (`-d`) ou num header (`-H`).

### Modos

| modo | o que faz |
|---|---|
| `detect` | só calibra o oráculo e diz se existe WAF e como ele se manifesta (status ou marcador) |
| `tokens` | **(padrão)** testa um dicionário de tokens (sqli/xss/cmdi/lfi/ssti/xxe/nosql) e diz quais são bloqueados |
| `bisect` | reduz um payload bloqueado ao menor trecho que ainda dispara o WAF (ddmin por palavra e por caractere) |
| `bypass` | aplica ~28 transformações a `-payload` e reporta as que passam; com `-hit` marca as que chegam ao back-end |

### Oráculo

Sem flag, calibra sozinho: manda 3 payloads benignos (base) e 5 hostis, e procura
um **status distinto e consistente** ou um **marcador de página de bloqueio**
(Access Denied, mod_security, Cloudflare…). Alvo sem WAF não gera oráculo — e
isso é reportado, em vez de classificar tudo como bloqueado. Force com
`-block-code 403` / `-block-str "Access Denied"` quando já souber o sinal.

## Exemplos

```bash
# que palavras o WAF derruba no parâmetro de busca?
wafprobe -u 'http://alvo/?search=FUZZ' -mode tokens -class sqli -b 'PHPSESSID=abc'

# por que ESTE payload é bloqueado? (reduz ao gatilho mínimo)
wafprobe -u 'http://alvo/?search=FUZZ' -mode bisect \
  -payload "a' UNION SELECT group_concat(name) FROM sqlite_master--"

# achar uma variação que passe E chegue no banco
wafprobe -u 'http://alvo/?search=FUZZ' -mode bypass -payload "a' or 1=1--" -hit SQLSTATE
```

## NDJSON

Com `-json` emite o contrato de `../EVENTOS.md`: `wafcheck` (por token),
`wafblock` (gatilho mínimo), `wafbypass` (transformação que passou) e `finding`
(`waf-presente`, `waf-tokens-bloqueados`, `waf-gatilho`, `waf-bypass`). O
`waf-bypass` só é `high` quando há prova (`-hit`) de que o payload chegou ao
back-end — "passou pelo WAF" não é o mesmo que "injetou".
