# loginmatrix — descobre o formato de login de um endpoint testando uma matriz de POSTs

Para uma mesma credencial, testa **vários formatos de login POST** contra um
endpoint (form-urlencoded e JSON; campos `username`/`email`/`user`; com e sem
`tenant`) e reporta, por tentativa: rótulo, HTTP status, header `Set-Cookie`,
header `Location` e um veredito. Serve para **descobrir qual estrutura de payload**
o login aceita. Opcionalmente faz um brute leve a partir de listas.

> Ferramenta para uso **AUTORIZADO** em testes de intrusão. Não segue redirects
> (permite observar respostas `3xx`). Nada de alvo fica embutido: a URL vem por
> `-url`, e as credenciais por `-user`/`-pass` (default genérico `admin`/`admin`).

## Build

```sh
go build -o loginmatrix .
```

Somente biblioteca padrão (Go 1.23). Nenhuma dependência externa.

## Uso

```sh
loginmatrix -url http://ALVO/login -user admin -pass admin [-json] [-timeout 10s]
```

### Flags

| Flag        | Default   | Descrição                                                        |
|-------------|-----------|------------------------------------------------------------------|
| `-url`      | (vazio)   | URL do endpoint de login. **Obrigatória**.                       |
| `-user`     | `admin`   | Identidade principal testada nos formatos (username/email/user). |
| `-pass`     | `admin`   | Senha principal testada nos formatos.                            |
| `-tenant`   | (vazio)   | Tenant/org; vazio pula as variações com tenant.                  |
| `-err`      | (vazio)   | String no corpo que indica **falha** de login (verdict `ERR`).   |
| `-ok`       | (vazio)   | String no corpo que indica **sucesso** de login (verdict `OK`).  |
| `-userlist` | (vazio)   | Arquivo com usuários (um por linha) para brute opcional.         |
| `-passlist` | (vazio)   | Arquivo com senhas (uma por linha) para brute opcional.          |
| `-json`     | `false`   | Saída em NDJSON (um objeto JSON por linha).                       |
| `-timeout`  | `10s`     | Timeout por requisição.                                          |
| `-h`        |           | Ajuda.                                                           |

Sem `-url` (ou com URL inválida) o programa sai com código `2`.

## O que testa

Com a credencial principal (`-user`/`-pass`), tentativas nomeadas:

1. `form` `username` + `password`
2. `form` `email` + `password`
3. `form` `user` + `password`
4. `json` `{username, password}`
5. `json` `{email, password}`

Se `-tenant` for informado, acrescenta:

6. `form` `username` + `password` + `tenant`
7. `json` `{tenant, email, password}`
8. `json` `{tenant, username, password}`

Se `-userlist` **e** `-passlist` forem informados, acrescenta um brute
`form username+password` para cada par (produto das duas listas; linhas vazias e
começadas por `#` são ignoradas).

O corpo da resposta é lido com limite de **20000 bytes**. O cliente usa
`CheckRedirect` retornando `http.ErrUseLastResponse`, então redirects **não são
seguidos**.

## Veredito

- `-ok` fornecido e presente no corpo → `OK`.
- `-err` fornecido e presente no corpo → `ERR`.
- Sem marcadores: heurística — `Set-Cookie` novo **ou** redirect `3xx` → `OK?`,
  caso contrário `ERR?`.
- `-` quando a requisição falha.

## Saída humana

Tabela alinhada:

```
LABEL                          CT    STATUS  SET-COOKIE          LOCATION   VERDICT
form username+password         form  302     session=abc...      /dashboard OK?
...
```

Colunas `SET-COOKIE` e `LOCATION` mostram `-` quando ausentes.

## Saída -json (NDJSON)

Um objeto por linha, por exemplo:

```json
{"label":"form username+password","content_type":"form","status":302,"set_cookie":"session=abc; Path=/","location":"/dashboard","verdict":"OK?"}
```

Campos: `label`, `content_type` (`form`/`json`), `status`, `set_cookie` (ou `-`),
`location` (ou `-`), `verdict`, e `error` apenas em falha de requisição.

## Exemplo

```sh
# Descobrir o formato aceito, marcando falha pela mensagem do app
loginmatrix -url http://ALVO/login -user admin -pass admin -err "Invalid credentials" -json \
  | grep -v '"verdict":"ERR"'

# Brute leve com listas próprias
loginmatrix -url http://ALVO/login -userlist users.txt -passlist pass.txt -json
```
