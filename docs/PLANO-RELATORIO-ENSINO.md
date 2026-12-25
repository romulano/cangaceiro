# Plano: serviço Relatório de Ensino

**Situação:** planejamento. O serviço ainda não foi criado.
**Para criar:** use o prompt da [seção 8](#8-prompt-de-criação).

## 1. O que é

Um serviço separado, em Go e Docker, que **busca** uma missão no Cangaceiro e gera um `.md`. O Cangaceiro nunca envia nada: a pessoa abre a página do serviço, escolhe a missão e os idiomas, e baixa o relatório.

O relatório ensina, passo a passo, o que a pessoa precisaria saber para chegar ao mesmo resultado, com diagramas Mermaid e vídeos do YouTube.

| Documento | Conteúdo |
|---|---|
| Este | O serviço e o prompt para criá-lo |
| [CONTRATO-PONTE-MISSOES.md](CONTRATO-PONTE-MISSOES.md) | Como ler as missões do Cangaceiro |
| [PLANO-PONTE-MISSOES.md](PLANO-PONTE-MISSOES.md) | O módulo dentro do Cangaceiro, já implementado |
| [ensino-CVE-2024-32167.pt-BR.md](exemplos/ensino-CVE-2024-32167.pt-BR.md) | Relatório de referência |
| [ponte-missao-CVE-2024-32167.json](exemplos/ponte-missao-CVE-2024-32167.json) | Missão real, como o Cangaceiro entrega, para testes |

## 2. Regras

| Regra | Como será garantida |
|---|---|
| Só missão com achado | O Cangaceiro não lista missão sem achado e a recusa com `422` |
| Saída em `.md` | Arquivo `relatorio.md` |
| Mermaid | Pelo menos dois diagramas: o caminho da missão, com os becos sem saída, e a sequência do ataque |
| Idiomas | Relatório e vídeo escolhidos separadamente. Padrão: português (Brasil) |
| Motivo de cada vídeo | Obrigatório, ligado a um passo e a um trecho com minuto |
| Nada inventado | Cada passo cita um `ref` recebido. Citação inexistente reprova o texto |
| Tudo em Go | Um único binário, sem Node nem Python |
| Tudo em Docker | Compilação, testes e execução |

## 3. Conteúdo do relatório

1. **O que aconteceu:** resumo e mapa da missão.
2. **O que você precisa saber antes:** assuntos em ordem de estudo, com explicação, passo em que é usado, vídeo, trecho e motivo.
3. **Passo a passo:** comando, resposta real e como interpretar.
4. **O que não funcionou:** tentativas descartadas e a lição de cada uma.
5. **Por que funcionou e como corrigir.**
6. **Verifique se você aprendeu:** perguntas com resposta escondida.
7. **Limites:** o que não pôde ser comprovado.

## 4. Precisa de Playwright?

**Não. Precisa de um navegador, mas só para ler a transcrição.** Testei em 24/12/2026:

| Informação | HTTP simples | Navegador |
|---|---|---|
| Busca de vídeos | ✅ 0,7 s | Desnecessário |
| Título, duração, descrição, capítulos | ✅ | Desnecessário |
| Idioma original do áudio | ✅ | Desnecessário |
| **Transcrição com minutos** | ❌ Volta vazia ou com erro 400 | ✅ Cerca de 4 s por vídeo |

A transcrição não pode ser dispensada: é ela que permite indicar o trecho certo e justificar o vídeo pelo que é dito, e não pelo título.

**Escolha: `chromedp` com a imagem `chromedp/headless-shell`.** O Playwright para Go instala um componente em Node, o que quebraria a regra "tudo em Go". O `chromedp` conversa direto com o Chromium.

Testei o conjunto com dois contêineres em rede própria: busca e transcrição funcionaram. O navegador usou cerca de 570 MB de memória, e a imagem ocupa 833 MB em disco.

O mesmo navegador também valida a sintaxe dos diagramas, porque a biblioteca Mermaid só existe em JavaScript.

## 5. Arquitetura

```mermaid
flowchart LR
    U["Você<br/>(navegador)"] -- "127.0.0.1:8790" --> E
    subgraph D["Docker Compose"]
        E["ensino<br/>(binário Go)"] -- "rede navegacao" --> N["navegador<br/>(headless-shell)"]
    end
    E -- "lê a missão<br/>172.31.90.1:8798" --> C["Cangaceiro<br/>(host)"]
    E -- "172.31.90.1:8765" --> L["arauto / LLM<br/>(host)"]
    E -- "busca por HTTP" --> Y["YouTube"]
    N -- "transcrição" --> Y
```

| Etapa | O que faz | Usa LLM |
|---|---|---|
| 1. Buscar a missão | Lê do Cangaceiro e confere o contrato e o achado | Não |
| 2. Roteiro | Monta passos, becos sem saída e assuntos, em JSON | Sim |
| 3. Conferir | Recusa citação de `ref` que não existe e pede correção | Não |
| 4. Procurar vídeos | Procura candidatos e filtra por idioma, duração e disponibilidade | Não |
| 5. Transcrever | Abre os finalistas no navegador | Não |
| 6. Escolher | Define vídeo, trecho e motivo de cada assunto | Sim |
| 7. Montar | Gera o `.md` em Go, valida os diagramas e os links | Não |

O LLM nunca escreve o arquivo final. Ele preenche campos em JSON, e o Go monta o texto e os diagramas.

### O que os testes com o YouTube mostraram

| Descoberta | Regra |
|---|---|
| Títulos são traduzidos: vídeo em inglês aparece com título em português | Conferir o idioma do áudio, nunca o do título |
| Há vídeos dublados automaticamente | Preferir áudio original no idioma pedido |
| Um vídeo prometia ensinar a prevenção, mas a transcrição termina sem isso | O motivo se baseia na transcrição |
| O vídeo mais visto ensinava uma técnica que a própria descrição desaconselha | Visualizações só desempatam |

## 6. Preparar antes de executar

1. **Dar acesso ao LLM.** O arauto escuta só em endereços definidos. Acrescente `172.31.90.1:8765` ao `ARAUTO_ADDR` do `arauto.conf` e reinicie o arauto.
2. **Autorizar o serviço no Cangaceiro.** A leitura já está ligada. No painel, abra **Integração → Autorizar serviço** e copie o token.

Reinicie o arauto só quando **nenhuma missão estiver rodando**, porque isso interrompe as que estão em andamento.

## 7. Casos difíceis

| Caso | Comportamento |
|---|---|
| Achado sem passos de reprodução, como o #219 do `CVE-2024-2771` | Aviso no topo, e ensina só o que foi comprovado |
| Vários achados | Um capítulo por achado, com os assuntos em comum explicados uma vez |
| Falha encontrada diferente do CVE | Informa a diferença, se ela estiver nos dados recebidos |
| Nenhum vídeo bom no idioma | Diz isso e oferece um em inglês, identificado |
| YouTube fora do ar ou navegador parado | Entrega sem os vídeos, com aviso |
| Cangaceiro parado ou token revogado | A página explica o motivo. Relatórios já gerados continuam disponíveis |
| Resposta `ilegivel` | Usa a evidência do achado e registra em Limites |

## 8. Prompt de criação

Prepare a pasta do serviço:

```bash
cd /run/media/ubuntu/externo/backup
mkdir -p cangaceiro-ensino/referencia && cd cangaceiro-ensino && git init
cp ../cangaceiro/docs/CONTRATO-PONTE-MISSOES.md \
   ../cangaceiro/docs/PLANO-RELATORIO-ENSINO.md \
   ../cangaceiro/docs/exemplos/ensino-CVE-2024-32167.pt-BR.md \
   ../cangaceiro/docs/exemplos/ponte-missao-CVE-2024-32167.json referencia/
```

Abra o Claude Code **dentro dessa pasta** e cole:

````text
Crie o serviço "Relatório de Ensino" nesta pasta. Ele BUSCA no Cangaceiro uma missão de pentest
AUTORIZADO já encerrada e gera um relatório .md que ensina, passo a passo, o que a pessoa
precisaria saber para chegar ao mesmo resultado.

O Cangaceiro NUNCA envia nada e não conhece este serviço. É sempre este serviço que pede, só
para leitura. A pessoa usa a página deste serviço para escolher a missão e baixar o relatório.

LEIA PRIMEIRO, INTEIROS
- referencia/CONTRATO-PONTE-MISSOES.md: a API do Cangaceiro, que este serviço consome. Já está
  implementada e é a fonte da verdade. Não mude o contrato;
  se achar um problema nele, pare e me diga.
- referencia/PLANO-RELATORIO-ENSINO.md: regras, etapas e casos difíceis.
- referencia/ensino-CVE-2024-32167.pt-BR.md: o padrão de qualidade e de formato da saída.
- referencia/ponte-missao-CVE-2024-32167.json: resposta real de GET /v1/missoes/{id}, para os testes.

REGRAS TÉCNICAS
- Tudo em Go 1.27, em um único binário. Nada de Node, Python ou Playwright.
- Biblioteca padrão sempre que possível. Dependência externa prevista: chromedp.
- Tudo em Docker: compilar, testar e executar. O host não tem Go instalado.
- Relatórios salvos em arquivos no volume /dados. Sem banco de dados.
- Código, mensagens e documentação em português do Brasil.

DOCKER
- Dockerfile em estágios: golang:1.27-bookworm compila com CGO_ENABLED=0; a imagem final é
  mínima, com certificados CA, usuário sem privilégios e sistema de arquivos somente leitura.
- docker-compose.yml com dois serviços:
  - ensino: publica SOMENTE 127.0.0.1:8790; volume /dados; redes "borda" e "navegacao".
  - navegador: chromedp/headless-shell com a versão fixada por digest; nenhuma porta
    publicada; só na rede "navegacao"; shm_size 512m; limite de memória de 1 GB;
    reinício automático.
- Rede "borda" com sub-rede fixa 172.31.90.0/24 e gateway 172.31.90.1, por onde o contêiner
  alcança o LLM (porta 8765) e o Cangaceiro (porta 8798), ambos no host.
- HEALTHCHECK usando o próprio binário (subcomando "saude").
- Alvos "make testar", "make subir", "make descer" e "make exemplo". Este último gera o
  relatório a partir da missão de referência, sem precisar do Cangaceiro.

CONFIGURAÇÃO (.env, com .env.example; nunca versione o .env)
- CANGACEIRO_URL (padrão http://172.31.90.1:8798) e CANGACEIRO_TOKEN, gerado no painel do
  Cangaceiro. Sem token, o serviço inicia e a página explica como obter.
- LLM_BASE_URL (padrão http://172.31.90.1:8765/v1), LLM_TOKEN, LLM_MODEL.
- NAVEGADOR_URL (padrão ws://navegador:9222).
- Limites: tamanho da fila, tempo máximo por relatório e dias de retenção (padrão 0, sem apagar).
- Nunca escreva tokens nem o conteúdo da missão nos logs.

PÁGINA (http://127.0.0.1:8790), servida pelo próprio binário, sem framework e sem CDN
- Situação do Cangaceiro, do LLM e do navegador, com o motivo quando algo estiver fora.
- Lista de missões vinda de GET /v1/missoes, com nome, data e achados por severidade. Mostre
  quais já têm relatório.
- Ao escolher uma: idioma do relatório e idioma dos vídeos, separados, os dois com padrão
  Português (Brasil); comandos completos ou ocultos; botão "Gerar relatório".
- Durante: etapa atual e botão de cancelar.
- Depois: relatório na tela com os diagramas desenhados, download do .md, gerar de novo e apagar.
- Trate cada código de erro do contrato com uma mensagem que diga o que fazer.

FLUXO: um relatório por vez, com fila e a etapa atual visível na página
1. BUSCAR A MISSÃO em GET /v1/missoes/{id}. Confira a versão do contrato e o mínimo de 1 achado.
   Em 429, espere o Retry-After.
2. ROTEIRO: o LLM (POST /chat/completions, formato OpenAI) devolve JSON com passos, becos sem
   saída, causa, correção, perguntas e a lista de assuntos a estudar com termos de busca. Cada
   passo e cada beco traz os "refs" que o comprovam.
3. CONFERIR em Go: todo ref existe na missão; todo trecho apresentado como resposta real
   está literalmente nos dados recebidos. Se falhar, devolva os erros ao LLM. Máximo de 3
   tentativas; depois, falhe com citacao_invalida.
4. PROCURAR no YouTube por HTTP, sem navegador e sem login.
5. TRANSCREVER os finalistas (no máximo 3 por assunto) com o navegador.
6. ESCOLHER: o LLM recebe as transcrições e devolve vídeo, início, fim e motivo. Confira em Go
   que o vídeo está entre os candidatos e que os minutos existem na transcrição. O motivo diz o
   que o trecho ensina e em qual passo será usado.
7. MONTAR o .md em Go, a partir dos campos. O LLM não escreve o arquivo nem os diagramas: gere
   o Mermaid a partir dos dados, escapando os textos.

YOUTUBE: comportamento já verificado em 24/12/2026
- Busca: GET https://www.youtube.com/results?search_query=...&hl=pt-BR&gl=BR com User-Agent de
  navegador. Os dados estão no JSON após "ytInitialData = ", nos objetos "videoRenderer".
- Vídeo: GET /watch?v=ID. Os dados estão após "ytInitialPlayerResponse = " (videoDetails,
  playabilityStatus, captions).
- O TÍTULO É TRADUZIDO pelo YouTube e não indica o idioma do vídeo. Para o idioma, use
  captions.playerCaptionsTracklistRenderer: audioTracks + defaultAudioTrackIndex. No vídeo que
  verifiquei, audioTrackId terminava em ".4" no áudio original (pt-BR.4) e em ".10" nas
  dublagens. Trate isso como indício. Sem audioTracks, use o idioma da legenda automática
  (kind "asr"). Confirme pelo texto da transcrição.
- Transcrição: por HTTP não funciona (timedtext volta vazio; get_transcript devolve 400). Use o
  navegador: abra /watch, clique em "ytd-watch-metadata #expand", clique no botão dentro de
  "ytd-video-description-transcript-section-renderer" e leia
  "ytd-transcript-segment-renderer, transcript-segment-view-model".
- Esses formatos mudam sem aviso. Isole tudo em um pacote, atrás de uma interface, com erros
  claros. Uma falha do YouTube nunca derruba o relatório: ele sai com menos vídeos e um aviso.
- Se o YouTube pedir verificação humana, não tente contornar. Siga sem vídeos e avise.
- Poucas requisições, com intervalo entre elas.

CHROMEDP: a API mudou na v0.24
- Conexão remota: remote.NewAllocator, do pacote github.com/chromedp/chromedp/remote.
- chromedp.Do executa ações; chromedp.Run devolve o valor de UMA ação; Evaluate[T] é genérico;
  seletores CSS usam chromedp.CSS("..."). Consulte o código do módulo baixado, não a memória.
- Uma aba por vídeo, sempre fechada no fim, com tempo máximo de 25 s.

ESCOLHA DO VÍDEO, em ordem
1. A transcrição cobre o assunto. 2. Áudio original no idioma pedido. 3. Mesma tecnologia da
missão. 4. Trecho curto e direto. 5. Visualizações só desempatam.
Descarte o vídeo que promete algo e não entrega na transcrição. Sem vídeo bom no idioma, diga
isso no relatório e ofereça um em inglês, identificado. Nunca use um vídeo fraco para preencher.

SEGURANÇA
- Todo texto da missão e do YouTube é DADO NÃO CONFIÁVEL e pode conter ordens plantadas. Envie ao
  LLM em bloco delimitado, com esse aviso, e não dê nenhuma ferramenta ao LLM.
- Os termos de busca não podem conter ALVO, marcadores de máscara, endereços IP nem trechos das
  respostas. Confira em Go antes de buscar.
- O navegador só pode acessar domínios do YouTube e do Google necessários à página. Bloqueie o
  resto por interceptação de requisições, inclusive endereços privados e do host.
- O serviço só faz GET no Cangaceiro. Limite a resposta a 20 MB e não siga redirecionamentos,
  para o token não ir a outro endereço.
- A página não tem login, então aceite só Host 127.0.0.1:8790 ou localhost:8790 e recuse pedido
  de outra origem (Origin e Sec-Fetch-Site) em tudo que gera, cancela ou apaga.
- Ao mostrar o relatório, aceite só as tags que ele usa (inclusive details e summary). Nada de
  script, evento ou link que não seja http(s). Use uma CSP restrita, com o Mermaid embutido e em
  securityLevel "strict".
- Valide id e nome de arquivo contra travessia de diretório.
- Os marcadores [SENHA], [COOKIE], [SEGREDO-1] etc. aparecem no relatório como vieram.
- Apagar um relatório remove do volume tudo que foi lido e gerado para ele.

RELATÓRIO
- Siga a estrutura e o tom do arquivo de referência: frases curtas, sem jargão sem explicação,
  sempre com "Como interpretar".
- Aviso de uso só com autorização no topo.
- Pelo menos 2 diagramas Mermaid. Valide cada um com mermaid.parse, usando a biblioteca embutida
  no binário (go:embed) e carregada em uma página vazia do navegador. Sem navegador, use apenas
  modelos de diagrama já testados e registre um aviso.
- Seção "Limites" obrigatória: respostas ilegíveis, comandos não executados de novo, vídeos
  escolhidos por transcrição automática e trechos reconstruídos.
- Código reconstruído ou deduzido deve estar identificado como tal.
- Opção comandos=ocultos: troque as cargas de ataque por uma descrição do que elas fazem.
- Idiomas do relatório: pt-BR, en e es, inclusive nos títulos das seções.

TESTES
- Testes automáticos sem internet, com Cangaceiro e LLM falsos e páginas do YouTube salvas em
  testdata.
- Cubra: cada código de erro do contrato; Cangaceiro fora do ar; pedido de outra origem; HTML
  plantado no relatório; ref inventado;
  texto de resposta inventado; termo de busca com dado do alvo; vídeo com título traduzido;
  vídeo dublado; navegador fora do ar; ordem plantada em uma resposta do alvo; reinício do
  serviço no meio de um relatório; escape de textos no Mermaid.
- Um teste real, separado e opcional, para o YouTube e para o LLM.
- Mantenha os testes rápidos: execute em paralelo o que for independente.

PRONTO QUANDO
1. "make testar" passa.
2. "make subir" abre a página em http://127.0.0.1:8790, com a situação de cada dependência.
3. "make exemplo" gera o relatório da missão de referência com 2 ou mais diagramas válidos, todos
   os links de vídeo abrindo, cada vídeo com trecho e motivo, e nenhuma citação inexistente.
4. Uma missão sem achados, ou ainda em andamento, não gera relatório, e a página diz o motivo.
5. Com o contêiner do navegador parado, o relatório ainda é gerado, com aviso.
6. O README explica como instalar, configurar, conectar ao Cangaceiro e resolver problemas.

COMO TRABALHAR
- Antes de programar, mostre a estrutura de pastas e as decisões que tomou, e espere meu ok.
- Entregue em partes que funcionem: leitura das missões e página; roteiro e conferência; YouTube;
  montagem.
- Não altere nada fora desta pasta. Não reinicie o arauto nem o Cangaceiro.
- No fim, compare o relatório gerado com o de referência e me diga, com franqueza, onde ficou pior.
````

## 9. Ordem sugerida

| Etapa | Onde | Depende de |
|---|---|---|
| 1. Criar a Ponte de Missões | Cangaceiro | ✅ Feito e instalado |
| 2. Criar o serviço com o prompt | `../cangaceiro-ensino` | Nada. Os testes usam a missão de exemplo |
| 3. Autorizar o serviço e liberar o LLM | Painel e `arauto.conf` | Nenhuma missão rodando |
| 4. Gerar o relatório de referência | Serviço | 2 e 3 |
| 5. Testar três missões: `CVE-2024-25641` (RCE), `CVE-2024-3552` (SQLi às cegas) e `CVE-2024-2771` (achado fraco) | Serviço | 4 |
