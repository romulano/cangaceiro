# navprobe — testa pelo navegador o que o HTTP puro não alcança

O resto de `programas/` fala HTTP puro: vê o HTML que o servidor entrega, e só. O
[`navcap`](../navcap/) fechou metade do buraco — ele **captura** a página depois de o
JavaScript rodar. Falta a outra metade: **fazer perguntas** a ela.

```bash
navprobe -listar                                        # o que existe, e o que cada um pergunta
navprobe -u https://alvo/painel/ -escopo 10.0.0.0/8     # roda tudo
navprobe -u http://alvo.lab -so login-so-no-cliente -v   # um cenário, mostrando cada passo
```

## O caso que fez a ferramenta existir

No painel **egSYS Orion** a tela de login funcionava e recusava senha errada — mas o
servidor não validava token nenhum. O portão inteiro estava no React. Bastou o front
acreditar numa resposta de `/auth/login` para o painel de administração abrir, com dados
reais, porque a API atendia qualquer requisição.

Nenhuma varredura de caminho, nenhum fuzzing e nenhum `openapi.json` fazem essa pergunta.
Ela só existe depois de o JavaScript rodar:

```
$ navprobe -u https://sc.hml.mobile.egsys.com.br/orion/ -escopo 200.19.221.154 \
           -so login-so-no-cliente

  ✓ login-so-no-cliente   Autenticação decidida no cliente: login contornável sem credencial [crit]
      Com usuário e senha INEXISTENTES, a resposta de login foi sintetizada dentro do
      navegador e a aplicação renderizou a área autenticada — o campo de senha sumiu e a
      navegação montou. Texto da tela: 34 caracteres antes, 662 depois. Menu montado:
      Dashboard | Executar Comandos | Comandos SQL | … | Auditoria e Gestão de Usuários
```

## O que ele pergunta

Um cenário por pergunta, em `../ctfmotor/cenarios/*.json` — fora do binário, porque a
lista cresce a cada máquina e crescer não pode exigir recompilar.

| cenário | pergunta |
|---|---|
| `login-so-no-cliente` | o login é validado no servidor, ou só na tela? |
| `sessao-forjada-armazenamento` | a sessão é restaurada do `localStorage` sem conferir com o servidor? |
| `api-sem-o-header-do-front` | a API responde igual **com** e **sem** a credencial que o front manda? |
| `jwt-sem-verificacao` | o servidor confere a assinatura do JWT? |
| `menu-escondido-por-permissao` | as funções escondidas por perfil somem por decisão do cliente? |
| `rotas-de-spa-sem-guarda` | as telas internas do roteador renderizam sem autenticação? |
| `segredo-no-armazenamento` | o front guarda credencial, chave ou cookie sem HttpOnly? |
| `xhr-inventario` | que rotas a aplicação realmente usa, depois do render? |

Escrever um novo: [`../ctfmotor/cenarios/README.md`](../ctfmotor/cenarios/README.md).

## Como fala com o navegador

```
navprobe ──WebSocket──► hub.js ──WebSocket──► extensão Chrome ──► SEU navegador
```

Mesma ponte do `navcap` e dos clientes MCP. `ws.go`, `hub.go`, `token.go` e `escopo.go`
são **cópia** dos do navcap, não import: cada ferramenta de `programas/` é um módulo Go
próprio, compila estática e vai para o alvo num `scp`. Corrigiu num, corrija no outro.

**Pré-requisito:** Chrome aberto, extensão carregada, badge em **on**.

## O trilho

Quem visita a página é o **seu** navegador, com as **suas** sessões abertas. Daí as
travas — nenhuma delas é detalhe de implementação:

- **Escopo conferido duas vezes**, antes de navegar e sobre a URL **final**. Alvo que
  responda `302` para um site real faria o navegador segui-lo já autenticado como você.
  O padrão é `172.16.0.0/12` (a faixa da VPN); amplie com `-escopo`.
- **Aba própria, sempre fechada**, inclusive quando o cenário falha no meio.
- **Cenário que escreve no alvo só roda com `-intrusivo`.** Sem a flag ele é pulado *com
  o motivo dito por extenso* — pular em silêncio faria "não achei nada" parecer resultado.
- **Cenário que mexe no armazenamento restaura o que mexeu.** Há um teste que reprova
  cenário publicado que não restaura.
- **Manobra de login não manda nada ao servidor.** A resposta de `/auth/login` é
  sintetizada dentro da própria página; a credencial usada é inexistente por construção
  (`navprobe-senha-invalida-<timestamp>`).

## Pulado, negativo e inconclusivo são coisas diferentes

A saída distingue os três, e isso é o ponto:

```
  ⊘ cenario   pulado: cenário escreve no alvo e -intrusivo não foi passado
  · cenario   não confirmou (temAberta foi falso)
  ✓ cenario   Título do achado [crit]
```

Um cenário que não pôde perguntar não é um cenário que perguntou e ouviu "não". Relatório
que confunde os dois diz que está tudo bem quando o teste apenas não aconteceu.

## Pelo motor

```bash
ctfmotor -U https://alvo/painel/ -mcp
```

A regra `mcp-cenarios` roda o navprobe contra cada base web e ingere os achados. Sem
`-mcp` ela não propõe nada: abrir aba no navegador de quem opera é decisão dele, não do
motor. No painel, é a caixa **"Usar o MCP browser (cenários de navegador)"**.
