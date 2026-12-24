# openredir — redirecionamento aberto, provado pelo cabeçalho Location (não pelo corpo)

Injeta variações de uma URL cujo **host é um canário** num parâmetro de redirect e
confirma o achado **só quando o host efetivo do `Location` é o canário**. Reflexão
apenas no corpo (meta-refresh / `location.href`) sai como achado de severidade baixa e
é opt-in (`-corpo`). Isso evita o falso-positivo clássico de "o valor apareceu na
página".

## Método

1. Para cada parâmetro candidato, injeta payloads que cobrem os truques de bypass:
   absoluto (`https://canary/`), scheme-relative (`//canary/`), scheme sem barra
   (`https:/canary`), barra invertida (`/\canary`), userinfo (`https://canary@canary`),
   encodados (`%2f%2f`), etc.
2. **Não segue o redirect.** Lê o `Location`, resolve contra a base e extrai o host
   efetivo com a mesma normalização que um navegador faz (`\`→`/`, `%2f`→`/`,
   `scheme:/`→`scheme://`).
3. Achado (`high`) quando o host é o canário ou um subdomínio dele.

## Uso

```
openredir -u "https://alvo/login?next=/painel"
openredir -u "https://alvo/go?u=x" -p u
openredir -u "https://alvo/r?a=1&b=2" -comuns          # testa nomes comuns também
openredir -u https://alvo/login?next=/x -H "Cookie: s=..." -json
```

Padrão: testa só os parâmetros presentes na query (ou o de `-p`). Sem nenhum presente,
cai na lista de nomes comuns; `-comuns` força a lista mesmo com parâmetros presentes.

## O que prova / não prova

- **Prova:** o alvo manda o navegador para um host que o atacante controla (phishing,
  roubo de token OAuth via `redirect_uri`, SSRF em alguns casos).
- **Não prova:** validação de allowlist robusta, nem redirecionamentos server-side que
  não passam pelo `Location`. Reflexão no corpo é sinal fraco (use `-corpo` e confirme à mão).

`-json`: NDJSON em stdout (ver `../EVENTOS.md`). Emite `http` por tentativa e `finding`
`open-redirect` no acerto.
