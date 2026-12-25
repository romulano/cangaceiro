# protopollute — prototype pollution server-side (Node/JS) provado por gadget, não por adivinhação

Confirma pollution de `Object.prototype` pelo **efeito observável**, não por "mandei
`__proto__` e torci". Dois sinais: o gadget seguro **"json spaces"** do Express (passa a
indentar o JSON de resposta) e **reflexão** de um canário poluído. Modifica estado global
do processo-alvo — use só com autorização; ao fim tenta reverter o `json spaces`.

## Método

1. Baseline: lê a resposta JSON do `-probe` (ou da `-u`).
2. Injeta via **`__proto__`** e **`constructor.prototype`**:
   - `"json spaces": 7` → se a indentação do JSON de `-probe` mudar para 7, confirma
     pollution (`high`). (Ímpar de propósito, improvável de ser o padrão.)
   - `"<rand>": "<canário>"` → se o canário voltar numa resposta, há reflexão de
     propriedade poluída (`high`).
3. Reverte `"json spaces": 0` ao final (best-effort).

`-reflexao-so` usa só o canário (não toca na formatação; totalmente não-destrutivo).

## Uso

```
protopollute -u https://alvo/api/perfil -m POST -data '{"nome":"x"}'
protopollute -u https://alvo/api/set -probe https://alvo/api/me -json
protopollute -u https://alvo/api/set -reflexao-so
```

## O que prova / não prova

- **Prova:** o merge do app polui `Object.prototype` (gadget de formatação mudou, ou
  canário refletido) → base para DoS, bypass de lógica e, com gadget certo, RCE.
- **Não prova:** o impacto final (RCE depende de gadget específico do app/deps). O gadget
  json-spaces é específico de Express; outros frameworks precisam de outro gadget.
- **Atenção:** é intrusivo (altera protótipo global até o restart). Prefira `-reflexao-so`
  quando não puder arriscar efeito colateral.

`-json`: NDJSON em stdout (ver `../EVENTOS.md`).
