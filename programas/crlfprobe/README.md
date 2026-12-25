# crlfprobe — injeção de CRLF / divisão de resposta HTTP, provada por cabeçalho autoral

Injeta um cabeçalho **canário de nome único** (`X-Crlf-<rand>`) e um `Set-Cookie`
canário via várias codificações de CRLF, e **só acusa quando esse cabeçalho reaparece na
resposta**. Reflexão do valor dentro de um cabeçalho legítimo (ex.: o payload ecoado no
`Location`) é explicitamente ignorada — isso é reflexão, não injeção de cabeçalho.

## Método

Para o parâmetro alvo, testa as codificações: `%0d%0a`, `%0D%0A`, `%0a`, `%0d`,
duplo-encode (`%250d%250a`), unicode overlong (`%e5%98%8a%e5%98%8d`) e variante com
espaço após os dois-pontos. Duas famílias de carga:

- **header**: injeta `X-Crlf-<rand>: <val>` → confirma se a resposta traz um cabeçalho
  **com esse nome** (o servidor nunca emitiria esse nome sozinho).
- **set-cookie**: injeta `Set-Cookie: <cookie-rand>=<val>` → confirma só no `Set-Cookie`.

Acerto em qualquer uma → `finding` `crlf-injection` (`crit`). Não segue redirect.

## Uso

```
crlfprobe -u "https://alvo/redir?url=x"
crlfprobe -u "https://alvo/p?a=1&b=2" -todos -json
```

Padrão: testa os parâmetros presentes na query (ou o de `-p`); `-todos` cobre todos.

## O que prova / não prova

- **Prova:** o atacante escreve cabeçalhos de resposta → injeção de `Set-Cookie`, cache
  poisoning, XSS via cabeçalho, bypass de cabeçalhos de segurança.
- **Não prova:** injeção que só funcione via corpo/CRLF em contexto diferente de query.
  Clientes HTTP modernos (Go incluso) normalizam parte dos casos; um proxy intermediário
  pode mascarar ou revelar o efeito.

`-json`: NDJSON em stdout (ver `../EVENTOS.md`).
