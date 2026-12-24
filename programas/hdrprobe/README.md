# hdrprobe — cabeçalhos de segurança da resposta e clickjacking (passivo, uma requisição)

Uma requisição, zero payload: lê os cabeçalhos de resposta e aponta o que falta. O
achado de maior peso é **clickjacking** — página enquadrável por qualquer origem (sem
`X-Frame-Options` **e** sem CSP `frame-ancestors`). Os demais (HSTS, CSP,
`X-Content-Type-Options`, `Referrer-Policy`, flags de cookie) saem como `info`/`low`
porque, sozinhos, raramente são exploráveis.

## Método

- **Clickjacking** (`med`, ou `high` com `-sensivel`): sem XFO e sem `frame-ancestors`.
  `-sensivel` marca a URL como página de login/ação crítica e eleva a severidade.
- **HSTS** (`low`): HTTPS sem `Strict-Transport-Security` → risco de downgrade/SSL-strip.
- **Cookies**: para cada `Set-Cookie`, verifica `HttpOnly`, `Secure`, `SameSite`;
  cookies de sessão (nome com `sess`/`sid`/`auth`/`token`…) pesam mais.
- CSP ausente, `nosniff` ausente, `Referrer-Policy` ausente → `info`.

## Uso

```
hdrprobe -u https://alvo/login
hdrprobe -u https://alvo/conta -sensivel -json
hdrprobe -u https://alvo/ -H "Cookie: s=..."
```

## O que prova / não prova

- **Prova:** a página pode ser embutida em `<iframe>` (clickjacking) e a ausência de
  proteções de transporte/cookie.
- **Não prova:** que exista uma ação sensível aproveitável no frame — isso o operador
  confirma. Não testa CSP quanto a bypass, só presença.

`-json`: NDJSON em stdout (ver `../EVENTOS.md`). Emite `http` e um `finding` por lacuna.
