---
name: cangaceiro-missao
description: Dirige missões de pentest AUTORIZADO do Cangaceiro a partir do Claude Code, pelo servidor MCP de engajamento (modo `cangaceiro -mcp`). Use quando o usuário pedir para iniciar/acompanhar/cancelar uma missão do Cangaceiro, ver findings/facts ou o laudo, ou mandar uma nota para a missão em andamento.
---

# Dirigir missões do Cangaceiro (MCP de engajamento)

O Cangaceiro é uma plataforma de pentest AUTORIZADO guiada por IA. Esta skill o controla pelo
servidor MCP dele — ferramentas `mission_*`, `findings`, `facts` — que falam com uma instância do
Cangaceiro rodando em `-serve`. **Todo o enforcement (escopo, proxy/VPN, shield anti-injeção, broker,
RoE) vive na instância em -serve**; aqui você só orquestra.

## Pré-requisitos

1. Uma instância do Cangaceiro servindo: `./cangaceiro -serve -auto -scope <alvos> -web-token <TOKEN>`.
2. O servidor MCP registrado no Claude Code (veja `docs/MCP.md` no repo). Ele roda
   `cangaceiro -mcp -mcp-base http://127.0.0.1:8799 -mcp-token <TOKEN>`.

As ferramentas MCP aparecem como `mission_list`, `mission_start`, `mission_status`, `mission_note`,
`mission_cancel`, `findings`, `facts`, `mission_report`.

## Regras

- **Só alvos autorizados.** Nunca inicie missão sem o usuário ter confirmado o escopo. O escopo é uma
  allowlist exata; a instância em -serve recusa o que estiver fora, mas não chute alvos.
- Passe o `scope` em `mission_start` como lista de hosts/IPs/domínios autorizados.
- Uma missão por vez: o Cangaceiro roda uma de cada vez. Use `mission_status` antes de iniciar outra.

## Fluxo típico

1. **Confirme o escopo e o objetivo** com o usuário.
2. `mission_start { goal, scope }` → guarde o `task` devolvido.
3. Acompanhe com `mission_status { task }` (campo `running`, contagens) — a intervalos, sem floodar.
4. `findings { task }` e `facts { task }` para ver o que foi comprovado/observado.
5. Para orientar o agente no meio do caminho: `mission_note { text, task_id }`.
6. Ao concluir: `mission_report { task }` para o laudo (Markdown) e resuma ao usuário.
7. Se precisar abortar: `mission_cancel`.

## Boas práticas

- Relate ao usuário os **findings confirmados** (vulnerabilidade com prova), não suposições.
- Não repita o polling em rajada; espere alguns segundos entre `mission_status`.
- Se o MCP devolver erro de conexão, a instância em -serve provavelmente não está de pé — avise o
  usuário para subir `cangaceiro -serve` e conferir `-mcp-base`/`-mcp-token`.
