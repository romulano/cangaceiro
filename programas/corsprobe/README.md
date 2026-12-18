# corsprobe — má configuração de CORS (leitura cross-origin de resposta autenticada)

CORS é o caso em que **o navegador do usuário faz o trabalho do atacante**. Não
há payload, não há caractere mágico: o servidor recebe um cabeçalho `Origin` e
**responde** dizendo se aquela origem pode ler o corpo. Se ele reflete uma origem
que o atacante controla **e** marca `Access-Control-Allow-Credentials: true`,
então uma aba aberta em `evil.example` lê a resposta autenticada da vítima em
`alvo.com` — e-mail, saldo, token de CSRF, o que estiver ali.

É um achado clássico e caro no HackerOne (CWE-942 / OWASP `WSTG-CLNT-07`), e a
prova é definitiva e não destrutiva: **uma requisição** com um `Origin` forjado,
e o cabeçalho que volta.

```bash
# básico: o endpoint reflete origem arbitrária?
corsprobe -u https://api.alvo.com/conta

# o caso que importa: mande seu próprio cookie/token de teste para provar que a
# RESPOSTA AUTENTICADA fica legível para outra origem
corsprobe -u https://api.alvo.com/conta -H "Cookie: session=SEU_COOKIE_DE_TESTE"
```

## O método, e por que ele tem três partes

```
requisição de controle (sem Origin)  +  origem-isca ALEATÓRIA  +  comparação literal
```

As três são necessárias. Sem a origem-isca **aleatória** não se distingue
"reflete qualquer coisa" (a falha) de "reflete a própria origem do site" (o
comportamento normal). Sem o **controle** não se sabe o que o servidor manda por
conta própria. E a comparação é **literal**: refletir é ecoar a origem verbatim —
um `Access-Control-Allow-Origin` fixo (a origem do próprio front) não conta.

O oráculo tem duas metades, e as **duas** decidem a severidade:

1. a origem-isca voltou em `Access-Control-Allow-Origin`? (**reflexão**)
2. veio `Access-Control-Allow-Credentials: true`? (**credenciais**)

Reflexão **sem** credenciais lê apenas dado que já é público — achado `low`.
Reflexão **com** credenciais é a falha cara, e sobe para `high`.

## A bateria

A primeira origem testada é sempre a **arbitrária** (o controle positivo). Se ela
já reflete, o servidor reflete qualquer coisa, e a ferramenta **não** roda os
testes estreitos — refletir tudo os torna redundantes. Ela procura a suposição
**mais fraca** que está quebrada:

| teste | origem enviada (ex.: `api.alvo.com`) | detecta |
|---|---|---|
| arbitraria | `https://corsprobe-<rand>.example` | reflexão de origem arbitrária |
| null | `null` | confiança em `Origin: null` (iframe sandbox, `data:`, redirect) |
| subdominio | `https://corsprobe-<rand>.alvo.com` | confiança em qualquer subdomínio |
| prefixo | `https://api.alvo.com.corsprobe-<rand>.example` | checagem por `startsWith` |
| sufixo | `https://corsprobe<rand>alvo.com` | checagem por `endsWith`/substring |
| ponto | `https://apiXalvo.com` | regex com `.` não escapado |
| esquema | `http://api.alvo.com` | downgrade de esquema (MITM na rede) |

## O que ela NÃO faz, de propósito

- **Só manda o método que você declarar** (padrão GET). Provar leitura
  cross-origin não exige escrever nada no alvo de terceiro.
- **Não guarda o corpo** da resposta: registra tamanho e um resumo `sha256`,
  nunca o conteúdo de terceiro. O que se prova é o **cabeçalho**.
- **Não conclui nada** quando não há reflexão nem curinga: imprime o
  `Access-Control-Allow-Origin` que o servidor manda sozinho e para.
- **Não segue redirecionamento**: os cabeçalhos de CORS que liberam a leitura
  estão na resposta do próprio recurso, não na do `Location`.

## Freio

O volume é fixo e pequeno (~8 requisições), então `-rate` raramente morde. Mas o
freio do **alvo** não é opcional: `429`/`503` não é "não vulnerável", é "não
testei", e continuar na mesma cadência depois de um `429` vira negação de
serviço. O backoff automático (com `Retry-After`) vale mesmo com `-rate 0`, e sob
freio a ferramenta acrescenta `rate_limited` ao evento `end` — como o resto da
família.

## `-json`

`-json` **acrescenta**, nunca substitui (contrato em [`../EVENTOS.md`](../EVENTOS.md)).
Sem a flag, a saída de texto é a de sempre. Com a flag, sai NDJSON: `begin`, um
`log` por origem testada (a matriz), um `finding` por achado — com o `detail`
trazendo o `Access-Control-Allow-Origin` verbatim e um `curl` de repro em `cmds` —
e `end` por último.

```bash
corsprobe -u https://api.alvo.com/conta -json | jq -c 'select(.kind=="finding")'
```

## Achados (`ftype`)

| ftype | sev | condição |
|---|---|---|
| `cors-origem-refletida` | `high` / `low` | reflete origem arbitrária (qualquer site) |
| `cors-null-confiavel` | `high` / `low` | reflete `Origin: null` |
| `cors-bypass-parser` | `high` / `low` | checagem burlável (prefixo/sufixo/ponto/esquema) |
| `cors-subdominio-confiavel` | `med` / `info` | reflete qualquer subdomínio (pivô) |
| `cors-curinga` | `info` | `Access-Control-Allow-Origin: *` |

A coluna de severidade é **com credenciais / sem credenciais**.
