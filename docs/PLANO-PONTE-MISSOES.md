# Ponte de Missões

**Situação:** instalada e ligada em 24/12/2026. Falta autorizar o primeiro serviço: ver a [seção 6](#6-como-ligar).

## 1. O que é

Um módulo do Cangaceiro que deixa serviços externos **lerem** missões encerradas. O primeiro será o Relatório de Ensino.

**O Cangaceiro nunca envia nada.** Ele não conhece o endereço do serviço, não acompanha o trabalho dele e não guarda o resultado.

| Documento | Conteúdo |
|---|---|
| Este | O módulo **dentro do Cangaceiro** |
| [CONTRATO-PONTE-MISSOES.md](CONTRATO-PONTE-MISSOES.md) | Requisições e respostas entre os dois |
| [PLANO-RELATORIO-ENSINO.md](PLANO-RELATORIO-ENSINO.md) | O **serviço** de ensino e o prompt para criá-lo |

A aba Integração já existente faz o contrário: nela, o Cangaceiro consulta um sistema externo durante a missão. Os dois contratos são separados.

## 2. Como funciona

```mermaid
flowchart RL
    subgraph K["Docker"]
        S["Serviço"]
    end
    subgraph H["Cangaceiro (nativo no host)"]
        A["API de leitura<br/>172.31.90.1:8798"] --> T{"Token<br/>válido?"}
        T -- sim --> G{"Encerrada e<br/>com achado?"}
        G -- sim --> D["Dossiê"] --> M["Máscara"]
        P["Painel<br/>127.0.0.1:8799"] -- "autoriza, revoga<br/>e mostra a prévia" --> T
    end
    S -- "GET /v1/missoes/{id}" --> A
    M -- "missão mascarada" --> S
```

O painel escuta só em `127.0.0.1`, então um contêiner não o alcança. Por isso, a leitura tem uma porta própria, que não serve nenhuma rota do painel.

## 3. O que foi criado

| Parte | Local | Função |
|---|---|---|
| Contrato | [ponte/contrato.go](../ponte/contrato.go) | Formato da resposta |
| Dossiê | [ponte/dossie.go](../ponte/dossie.go) | Junta a missão e escolhe as requisições |
| Máscara | [ponte/mascara.go](../ponte/mascara.go) | Troca os dados sensíveis |
| API | [ponte/api.go](../ponte/api.go) | Porta de leitura |
| Autorizações | [store/ponte.go](../store/ponte.go) | Token de cada serviço, guardado só como hash |
| Rotas do painel | [server/ponte.go](../server/ponte.go) | Autorizar, revogar e ver a prévia |
| Tela | [server/web/ponte.js](../server/web/ponte.js) | Seção "Serviços que leem missões", na aba Integração |

| Rota do painel | Função |
|---|---|
| `GET /api/ponte` | Endereços e serviços autorizados |
| `POST /api/ponte` | Autoriza `{nome}` e devolve o token, uma única vez |
| `POST /api/ponte/revogar` | Revoga `{id}` |
| `GET /api/ponte/missoes` | Missões que podem ser lidas |
| `GET /api/ponte/previa?id=` | Exatamente o que o serviço recebe |

## 4. Segurança

- **Desligada por padrão.** Sem `CANGACEIRO_PONTE_ADDR`, nenhuma porta é aberta.
- **Só leitura,** e só de missão encerrada com achado.
- **Um token por serviço.** O token do painel não funciona aqui, nem o contrário.
- **Endereço específico obrigatório.** `0.0.0.0` é recusado, porque deixaria a porta à vista da rede do alvo pela VPN.
- **A máscara não pode ser desligada.** Campo novo já nasce mascarado.
- **Trava final.** Depois da máscara, o texto é varrido de novo. Uma requisição que ainda traga dado conhecido é retirada. Se o dado estiver em outro campo, nada é entregue.
- **Limite:** outros contêineres do host também podem alcançar essa porta. O que os impede de ler é o token.

## 5. Correção no proxy

Respostas compactadas eram gravadas danificadas. Na missão do exemplo, isso atingiu 36 de 138, inclusive a que mostra o segredo.

[proxy.go](../proxy/proxy.go) agora descompacta a **cópia gravada** de `gzip` e `deflate`. O agente continua recebendo os bytes originais. A correção vale só para missões novas: nas antigas, a resposta chega como `ilegivel`. Respostas em `br` e `zstd` também continuam ilegíveis.

## 6. Como ligar

1. ✅ No `.env`, defina `CANGACEIRO_PONTE_ADDR=172.31.90.1:8798`. Esse é o endereço do host na rede Docker do serviço.
2. ✅ Compile e reinicie.
3. No painel, abra **Integração → Autorizar serviço** e copie o token para o `.env` do serviço.

O endereço só existe depois que a rede do serviço sobe. Até lá, o painel mostra o erro, e o Cangaceiro tenta de novo a cada 15 segundos.

## 7. O que foi testado

- Testes automáticos: máscara, escolha das requisições, cada recusa, token revogado e rotas do painel ausentes na porta de leitura.
- Instância isolada, com a missão `1d4239ae30` copiada: um contêiner leu a lista e a missão inteira (744 KB em 0,4 s), sem nenhum endereço do alvo, e não alcançou o painel.
- As 31 missões reais disponíveis: nenhum item do escopo apareceu no texto entregue.
- Tela: autorizar, ver a prévia e revogar.

Falta testar com o serviço de ensino, que ainda não existe.
