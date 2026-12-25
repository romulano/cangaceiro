# csrfprobe — proteção contra CSRF: token no formulário, SameSite no cookie e prova ativa opt-in

Passivo por padrão: busca a página, acha o `<form>` (prefere POST) e aponta falta de
token anti-CSRF e cookie de sessão sem `SameSite`. Com `-prove` (opt-in, **intrusivo**,
exige `-cookie` de uma sessão válida) reenvia a ação **sem** o token para provar que o
servidor não valida — isso **executa a ação de estado**.

## Método

- **Token ausente** (`med`): form `method=POST` sem campo cujo nome bata com
  `csrf`/`xsrf`/`_token`/`authenticity_token`/`csrfmiddlewaretoken`/
  `__RequestVerificationToken`/`nonce`.
- **Cookie de sessão** (`low`/`med`): sem `SameSite`, ou `SameSite=None` sem `Secure`.
- **Prova ativa** (`high`, `-prove`): reenvia a `action` do form com todos os campos
  **menos** o token, usando o `-cookie`. Se for aceita (2xx/3xx, sem 401/403/419 e sem
  sinais de bloqueio como "csrf"/"invalid token"/"token mismatch"), emite
  `csrf-sem-validacao`.

## Uso

```
csrfprobe -u https://alvo/conta/perfil
csrfprobe -u https://alvo/conta/email -cookie "session=..." -prove -json
```

## O que prova / não prova

- **Passivo:** indica *superfície* (falta de token/SameSite). Sozinho não é exploração.
- **-prove:** prova que a ação é aceita sem token — CSRF explorável. Como dispara a ação
  real, use só com autorização e num endpoint cujo efeito você aceita acionar.
- **Limites:** o parser de formulário é por regex (bom para HTML típico, não para DOM
  montado por JS). Confirme SPAs à mão. A heurística de "aceito" pode errar em apps que
  respondem 200 com erro no corpo sem palavra-chave conhecida.

`-json`: NDJSON em stdout (ver `../EVENTOS.md`).
