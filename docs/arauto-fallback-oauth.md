# Desenho (para o repo do ARAUTO, não para o Cangaceiro)

> O **arauto** é o gateway de LLM (projeto separado; aqui só existem as env `ARAUTO_BASE_URL` /
> `ARAUTO_TOKEN`). Este documento registra o desenho pretendido do Tier 3 item 4 para quando o
> trabalho for feito **no repo do arauto**. Nada disto é implementado no Cangaceiro.
>
> Do lado do Cangaceiro, o fallback em cadeia já existe: `llm/failover.go` (`FailoverClient` tenta os
> clientes em ordem, trocando em erro transitório/resposta vazia). O que falta é no gateway.

## Objetivo

Não trocar o arauto por LiteLLM. Portar para o arauto duas ideias:

1. **Fallback por TIER × credencial declarada.** O operador declara suas credenciais com uma
   prioridade e um tier; o gateway monta a cadeia `primary → fallback` por tier automaticamente.
2. **OAuth de assinatura.** Suporte a Claude Max e ChatGPT via login OAuth (assinatura), além de
   chaves de API.

## Esboço de configuração

```jsonc
{
  "credentials": [
    { "id": "anthropic-max",  "kind": "oauth",  "provider": "anthropic", "tier": "premium", "priority": 1 },
    { "id": "openai-sub",     "kind": "oauth",  "provider": "openai",    "tier": "premium", "priority": 2 },
    { "id": "anthropic-key",  "kind": "apikey", "provider": "anthropic", "tier": "standard", "priority": 1 },
    { "id": "together-key",   "kind": "apikey", "provider": "together",  "tier": "budget",   "priority": 1 }
  ],
  "routing": {
    "default_tier": "premium",
    "fallback_tiers": ["premium", "standard", "budget"]
  }
}
```

- Para um pedido, o gateway resolve o tier (default ou pedido no request), ordena as credenciais
  daquele tier por `priority` e tenta em cadeia; esgotado o tier, desce para o próximo em
  `fallback_tiers`. Mesma condição de troca do `FailoverClient` do Cangaceiro: erro transitório
  (429/5xx/timeout) ou resposta vazia → próxima credencial.
- O modelo concreto por credencial pode ser mapeado por alias (ex.: `sonnet` → o melhor disponível
  naquele provider/tier).

## OAuth de assinatura

- Fluxo OAuth por provider (Anthropic/OpenAI), com refresh token guardado com segurança no arauto.
- A credencial `kind: "oauth"` usa o token de acesso renovável em vez de API key.
- Expor status (expira em, re-login necessário) para o painel.

## Impacto no Cangaceiro

Nenhum obrigatório: o Cangaceiro continua falando o protocolo OpenAI com o arauto. Opcional: um campo
no request para pedir um `tier` específico, se o arauto passar a aceitá-lo.
