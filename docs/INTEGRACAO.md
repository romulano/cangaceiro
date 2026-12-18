# Integração — conectar sistemas externos ao cangaceiro (ao vivo, por URL)

A aba **Integração** conecta o cangaceiro a sistemas que já sabem quais vulnerabilidades de **código** afetam um
framework/versão — ex.: a auditoria do código do framework feita pelo cve-php.

**Nada é copiado.** O cangaceiro guarda só a conexão (URL base + token opcional) e o **catálogo** (o índice de
frameworks/linguagens que o sistema cobre). As vulnerabilidades são **pedidas ao vivo** ao sistema externo no momento
em que a missão precisa delas.

## Como o agente usa

1. **Planejador**: recebe só o catálogo (framework → nº de itens, severidades, versões), relido a cada 10 min.
2. **Detecção**: a cada rodada, os fatos e ativos da missão são varridos atrás dos nomes do catálogo
   (`Laravel 13.48.0`, `laravel_session`, `PHP/8.3.1`). Ao detectar, o cangaceiro chama
   `GET <url>/itens?framework=laravel&framework-version=13.48.0` e o planejador recebe até 8 itens que casam.
   O operador vê `[integração] laravel 13.48.0 detectado — N item(ns)` no console.
3. **Worker**: usa a ferramenta `framework_intel` (`lookup` / `get` / `catalog`), que também consulta ao vivo, e recebe
   automaticamente os itens citados na hipótese.
4. Item de integração é **pista forte, não achado**: só vira finding depois do teste decisivo no alvo.
   `REFUTADO`, `REFUTADO_POR_EXECUCAO` e `INVALIDO` nunca viram hipótese.
5. Sistema externo fora do ar: a missão segue sem ele e o operador recebe **um** aviso
   (`[integração] ⚠ integração X indisponível`).
6. Consultas idênticas são reaproveitadas por 60 s. A integração vai **direto**, sem passar pelo proxy de
   gravação nem pela VPN da tarefa, porque é infraestrutura do operador e não tráfego do alvo.

## O contrato (v1) que o sistema externo implementa

O operador cadastra só a **URL base**. Todas as respostas são JSON com HTTP 200. Autenticação opcional: o cangaceiro
manda `Authorization: Bearer <token>` (ou o cabeçalho que o operador escrever como `Cabeçalho: valor`).

| método | rota | obrigatório | para quê |
|---|---|---|---|
| GET | `<url>/catalogo` | sim | o que o sistema cobre. É lido ao conectar e a cada 10 min |
| GET | `<url>/itens?framework=&framework-version=&linguagem=&linguagem-version=&local=&q=&incluir_refutados=1` | sim | os itens que casam com o que foi detectado. Parâmetro ausente = não filtrar |
| GET | `<url>/itens/<id_externo>` | não | um item completo, quando o agente pede um que não veio numa consulta recente |

**Alternativa: documento único.** Se `<url>/catalogo` não existir, o cangaceiro tenta a própria `<url>`. Se ela devolver o
envelope com `"itens"` (todos de uma vez), a conexão entra no **modo documento**: o catálogo é derivado dos itens, o
documento é relido no máximo 1× por minuto (por conexão, não por consulta) e o filtro é todo do cangaceiro. Nada é
gravado no banco. É o modo do cve-php: `http://127.0.0.1:8791/api/integracao/laudos` (354 itens em 18/12/2026).

Filtre do seu lado quando puder. O cangaceiro **também** aplica os filtros (faixa de versão, local, situação), então
devolver itens a mais não quebra nada.

### `GET <url>/catalogo`

```json
{
  "cangaceiro_integracao": "1",
  "fonte": { "id": "cve-php", "nome": "cve-php (auditoria de código PHP)", "tipo": "analise-codigo" },
  "catalogo": [
    { "framework": "laravel", "linguagem": "php", "versoes": [">=13.40 <=13.48.0"],
      "itens": 50, "por_severidade": { "alto": 14, "medio": 17, "baixo": 19 } }
  ]
}
```

### `GET <url>/itens?framework=laravel&framework-version=13.48.0`

```json
{
  "cangaceiro_integracao": "1",
  "fonte": { "id": "cve-php" },
  "tags_padrao": { "framework": "laravel", "framework-version": ">=13.40 <=13.48.0", "linguagem": "php" },
  "itens": [
    {
      "id_externo": "20261217-225444/91190c6677d03071",
      "titulo": "FailOnUnknownFields ignora campos extras vindos da query string e de uploads",
      "tags": {
        "framework": "laravel", "framework-version": ">=13.40 <=13.48.0",
        "linguagem": "php", "linguagem-version": ">=8.2",
        "local": ["requests", "query", "upload"], "componente": "Illuminate/Foundation/Http", "cwe": "CWE-915"
      },
      "severidade": "alto", "situacao": "COMPROVADO",
      "onde": "...", "entrada": "...", "mecanismo": "...", "efeito": "...",
      "precondicao": "...", "como_testar": "...", "sinal_externo": "...", "poc": "...",
      "correcao": "...", "referencias": ["..."], "extra": {}
    }
  ]
}
```

`GET <url>/itens/<id_externo>` devolve o mesmo envelope com `"item": { ... }`.

A especificação campo a campo e os exemplos completos estão na própria aba (seção **Contrato**) e em
`GET /api/integrations/contract`.

Regras que importam:

- **`tags.framework` ou `tags.linguagem`** (em cada item ou em `tags_padrao`): é por aí que o item casa com o alvo.
- **Versões são faixas**: `13.48.0`, `13` / `13.x`, `>=13.40 <=13.48.0` (espaço ou vírgula = E), `^13.4`, `~8.2`,
  `13.0 - 13.48`, `<11 || >=13.40`. Uma versão detectada parcial ("laravel 13") casa com qualquer faixa que cruze a série.
  Vazio = qualquer versão. **Informe a faixa afetada quando souber.** Com versão exata, um alvo em outra versão fica sem o item.
- **`tags_padrao`** preenche o que o item não trouxer. A versão padrão só vale para o mesmo framework/linguagem padrão.
- **`sinal_externo`** (como reconhecer/testar de fora numa aplicação real) é o campo mais útil para o pentest.
- **`precondicao`** diz o que a aplicação precisa fazer para ficar exposta. O planejador usa para decidir se vale testar.
- **`id_externo` estável**: o cangaceiro deriva dele o id curto que o agente cita (`framework_intel action=get id=<id>`).
- Aliases aceitos nas tags: `lingagem`, `language`, `framework_version`, `language_version`, etc. `local` aceita lista ou string.
- Severidade: `critico|alto|medio|baixo|info` (ou `critical|high|medium|low`).

## Rotas do cangaceiro

| rota | o quê |
|---|---|
| `GET /api/integrations` | conexões (sem token), catálogo combinado |
| `POST /api/integrations/connect` `{url, token?, id?, nome?, limpar_token?}` | testa `GET <url>/catalogo` e salva; reconectar a mesma URL sem token mantém o salvo |
| `POST /api/integrations/test` `{id}` | relê o catálogo agora |
| `POST /api/integrations/toggle` `{id, enabled}` · `/delete` `{id}` | ligar/desligar · remover (o sistema externo não é afetado) |
| `GET /api/integrations/items?framework=&version=&language=&language_version=&local=&q=&refuted=1` | a mesma consulta ao vivo que o agente faz |
| `GET /api/integrations/item?id=` | item completo + o texto exato que o worker recebe |
| `GET /api/integrations/contract` | o contrato (rotas, campos, exemplos) |

Autenticação = o mesmo token da UI (cookie `cangaceiro_token`, Bearer ou `?token=`).

## Exemplo pronto: cve-php

`docs/integracao/servidor_exemplo_cvephp.py` implementa o contrato lendo **ao vivo** o `estado.json` de uma rodada do
modo persistente (cada requisição relê o arquivo: o que o cve-php comprovar aparece no cangaceiro na hora):

```
python3 docs/integracao/servidor_exemplo_cvephp.py /mnt/dados/cve-php/artefatos/persistente/<execucao> --porta 8792 [--token X]
```

Na aba Integração → **Conectar URL** → `http://127.0.0.1:8792` (+ o token, se usou `--token`).
Validado com a rodada `20261217-225444`. O definitivo deve morar no próprio cve-php (ex.: `http://127.0.0.1:8791/api/cangaceiro`).

O link da interface do cve-php (`http://127.0.0.1:8791/#/rodada/...`) **não** serve como URL de integração: é uma
página. O cangaceiro recusa esse link e explica o motivo.
