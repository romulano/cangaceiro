# Cangaceiro como servidor MCP de engajamento

O Cangaceiro pode se expor como um servidor **MCP (Model Context Protocol)** por stdio, para você
dirigir missões a partir do Claude Code (ou outro cliente MCP) sem abrir a UII web. O modo `-mcp`
NÃO roda o motor: ele é um **cliente da API HTTP** de uma instância em `-serve` — onde vivem o escopo,
o proxy/VPN, o shield anti-injeção, o broker e o RoE.

## 1. Suba a instância que executa as missões

```bash
./cangaceiro -serve -auto -scope <alvos-autorizados> -web-token SEU_TOKEN
# UI/API em http://127.0.0.1:8799
```

## 2. Registre o servidor MCP no Claude Code

Via CLI:

```bash
claude mcp add cangaceiro -- \
  /caminho/para/cangaceiro -mcp -mcp-base http://127.0.0.1:8799 -mcp-token SEU_TOKEN
```

Ou num `.mcp.json` do projeto:

```json
{
  "mcpServers": {
    "cangaceiro": {
      "command": "/caminho/para/cangaceiro",
      "args": ["-mcp", "-mcp-base", "http://127.0.0.1:8799", "-mcp-token", "SEU_TOKEN"]
    }
  }
}
```

(`-mcp-base` e `-mcp-token` também saem das env `CANGACEIRO_MCP_BASE` e `CANGACEIRO_WEB_TOKEN`.)

## 3. Ferramentas expostas

| Ferramenta | O que faz |
|---|---|
| `mission_list` | lista missões/tarefas (id, status, findings) |
| `mission_start` | inicia uma missão `{goal, scope[]}` (pula reescrita e confirma); devolve o `task` |
| `mission_status` | status geral ou de uma `task` |
| `mission_note` | nota do operador para a missão em andamento |
| `mission_cancel` | cancela a missão em andamento |
| `findings` | findings (vulns confirmadas) de uma `task` |
| `facts` | fatos observados de uma `task` |
| `mission_report` | laudo/transcrição (Markdown ou `format=html`) |

A skill `cangaceiro-missao` (em `.claude/skills/`) ensina o Claude Code a usar essas ferramentas com
segurança (confirmar escopo, uma missão por vez, relatar só o comprovado).

## Anexar MCPs externos (Kali MCP / HexStrike) — follow-up

Fazer o Cangaceiro ser **cliente** de MCPs externos e expor as tools deles como arsenal é um item
separado (o Cangaceiro viraria cliente MCP, com ciclo de vida e bridging de tools). O campo
`Skill.MCP` já existe no modelo de skills como gancho para isso. Ainda não implementado.
