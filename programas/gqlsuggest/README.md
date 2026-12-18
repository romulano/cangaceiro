# gqlsuggest — enumera o schema de um endpoint GraphQL com a introspecção desligada, a partir das sugestões de campo do próprio servidor

Enumera o schema de um endpoint GraphQL **quando a introspecção está desligada**.

## Por que existe

Desligar a introspecção (`introspection: false` no Apollo) é a defesa padrão, e ela impede
`__schema`. Mas o mesmo servidor continua respondendo a um campo inexistente com:

```
Cannot query field "userss" on type "Query". Did you mean "users" or "user"?
```

A sugestão é gerada por distância lexical sobre os campos **reais** do tipo. Ou seja: o
schema continua vazando, um vizinho de cada vez. Esta ferramenta sopra um vocabulário de
nomes candidatos, colhe as sugestões e realimenta as rodadas seguintes com variações do
que já achou.

Também detecta campo existente pelo erro *oposto*: `must have a selection of subfields` e
`argument "x" of type "T!" is required` só aparecem para campo que existe.

## Uso

```bash
gqlsuggest -u https://alvo/api/gql -H "authorization: Bearer $TOKEN"
gqlsuggest -u https://alvo/api/gql -type Mutation -w minha-lista.txt -rate 8
gqlsuggest -u https://alvo/api/gql -json | jq -r 'select(.kind=="field") | .field'
```

| flag | efeito |
|---|---|
| `-u` | endpoint GraphQL (obrigatório) |
| `-type` | `Query` (padrão) ou `Mutation` |
| `-w` | wordlist de candidatos; sem ela usa o vocabulário embutido de SaaS multi-tenant |
| `-H` | header extra, repetível — é assim que se autentica |
| `-rate` | **teto de requisições por segundo**, padrão 10, **máximo 20** |
| `-c` | simultâneas, padrão 4 |
| `-rounds` | rodadas de expansão a partir do que já foi achado, padrão 3 |
| `-json` | NDJSON no stdout (contrato de `../EVENTOS.md`) |

## Freio

Nasce com teto porque foi escrita para o **modo bounty**, onde o alvo é produção de
terceiro: `-rate` acima de 20 é rebaixado automaticamente e avisado no stderr. Contra
laboratório próprio, suba o `-c` — a taxa continua limitada de propósito.

## Dica de rendimento

O vocabulário embutido acha o óbvio. O que rende de verdade é derivar a wordlist do
**bundle JavaScript do próprio alvo**: nomes de rota, de recurso e de campo aparecem lá em
texto claro, mesmo minificados.

```bash
grep -oE '"/[a-z_]+' bundle.js | tr -d '"/' | sort -u > palavras.txt
awk '{print; print $0"_by_id"; print $0"ById"; print $0"s"}' palavras.txt | sort -u > lista.txt
gqlsuggest -u https://alvo/api/gql -w lista.txt -H "authorization: Bearer $T"
```

Primeiro uso real: `bounty/faraday_inc` (2026-08-07) — reconstruiu 13 campos de `Query` e
7 de `Mutation` de um Apollo com introspecção desligada.
