# loginmatrix — testa uma matriz fixa de logins POST e reporta status, Set-Cookie, Location e se veio o erro de credencial (feito para o lab titan.hc)

Testa uma **matriz de tentativas de login POST** contra um endpoint e reporta,
para cada tentativa: rotulo, HTTP status, header `Set-Cookie`, header `Location`
e se o corpo da resposta contem a string de erro `Invalid tenant credentials`
(`ERR`) ou nao (`OK?`).

> Ferramenta para uso **AUTORIZADO** em testes de intrusao. Nao segue redirects
> (permite observar respostas `302`). Nenhum alvo e embutido: o alvo vem via `-url`.

## Build

```sh
go build -o loginmatrix .
```

Somente biblioteca padrao (Go 1.23). Nenhuma dependencia externa.

## Uso

```sh
loginmatrix -url http://titan.hc/login [-json] [-timeout 10s]
```

### Flags

| Flag       | Default | Descricao                                            |
|------------|---------|------------------------------------------------------|
| `-url`     | (vazio) | URL do endpoint de login. **Obrigatoria**.           |
| `-json`    | `false` | Saida em NDJSON (um objeto JSON por linha).          |
| `-timeout` | `10s`   | Timeout por requisicao.                              |
| `-h`       |         | Ajuda.                                               |

Sem `-url` o programa sai com codigo `2`.

## O que testa

Tentativas nomeadas (corpo form-urlencoded ou JSON):

1. `form` `username=hc@pentest1.hc` `password=Cangaceiro#2026`
2. `form` `email=hc@pentest1.hc` `password=Cangaceiro#2026`
3. `form` `username` + `password` + `tenant=pentest1`
4. `form` `user=hc@pentest1.hc` `password=...`
5. `form` `username=hc` `password=...` `tenant=pentest1`
6. `json` `{tenant, email, password}`
7. `json` `{username, password}`
8. `json` `{tenant, username=hc, password}`

Depois, uma matriz de credenciais default (`form` `username`/`password`):

- usuarios: `admin@titan.hc`, `admin@admin.hc`, `admin@pentest1.hc`,
  `sre@titan.hc`, `titan@titan.hc`, `admin@default.hc`, `root@titan.hc`,
  `admin@sre.hc`
- senhas: `admin`, `password`, `titan`, `changeme`, `sre`, `Titan2026`,
  `admin123`, `titan123`

(8 x 8 = 64 combinacoes.)

O corpo da resposta e lido com limite de **20000 bytes**. O cliente HTTP usa
`CheckRedirect` retornando `http.ErrUseLastResponse`, entao redirects **nao sao
seguidos**.

## Saida humana

Tabela alinhada:

```
LABEL                          CT    STATUS  SET-COOKIE          LOCATION   VERDICT
form username+password         form  302     session=abc...      /dashboard OK?
...
```

Colunas `SET-COOKIE` e `LOCATION` mostram `-` quando ausentes.

## Saida -json (NDJSON)

Um objeto por linha, por exemplo:

```json
{"label":"form username+password","content_type":"form","status":302,"set_cookie":"session=abc; Path=/","location":"/dashboard","error_string":false,"verdict":"OK?"}
```

Campos:

- `label` — rotulo da tentativa
- `content_type` — `form` ou `json`
- `status` — codigo HTTP
- `set_cookie` — valor do header `Set-Cookie` ou `-`
- `location` — valor do header `Location` ou `-`
- `error_string` — `true` se o corpo contem `Invalid tenant credentials`
- `verdict` — `ERR` (string de erro presente), `OK?` (ausente) ou `-` (falha)
- `error` — presente apenas em falha de requisicao

## Exemplo

```sh
loginmatrix -url http://titan.hc/login -json | grep '"verdict":"OK?"'
```
