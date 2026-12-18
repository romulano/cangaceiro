# racer — a mesma requisição N vezes, no mesmo instante

Para procurar **TOCTOU** (race condition) em endpoint que *checa e depois age*:
resgatar cupom uma vez, completar um passo que paga uma vez, sacar saldo, aceitar
convite, consumir um OTP, aplicar desconto.

A entrada é o que já se tem na mão — o pedido cru copiado do **Burp** ou o
**"Copy as cURL"** do navegador. A ferramenta detecta o formato sozinha.

```bash
# padrão: single-packet attack, 20 requisições
racer -f pedido.txt

# janela estreita: insistir (o estado costuma ser consumido na 1ª rodada)
racer -f pedido.txt -n 30 -repeat 10

# corrida ENTRE endpoints diferentes (máquina de estados)
racer -f adiciona-cupom.txt -f finaliza-pedido.txt -n 20

# 50 requisições, listando cada uma e os limites que o servidor anunciou
racer -f pedido.txt -n 50 -v

# alvo só fala HTTP/1.1
racer -f pedido.txt -n 30 -sync lastbyte

# saber a resposta normal antes da corrida (atenção: consome uma vez)
racer -f pedido.txt -n 20 -baseline

# guardar as respostas para diff
racer -f pedido.txt -n 20 -o respostas/

# passar pelo Burp para inspecionar (cai no modo gate, corrida mais frouxa)
racer -f pedido.txt -n 10 -proxy http://127.0.0.1:8080
```

## Os três modos de sincronia

| `-sync` | como funciona | dispersão medida no alvo local |
|---|---|---|
| `spa` (padrão em h2) | N streams numa conexão HTTP/2; os quadros `DATA`+`END_STREAM` que completam **todas** saem numa escrita só, logo num pacote só | **0,2 ms** |
| `lastbyte` | HTTP/1.1 cru, uma conexão por requisição: tudo escrito antes, só o **último byte** retido até o disparo | 0,3 ms |
| `gate` | cliente HTTP normal, N conexões com TLS já pronto, soltas juntas | 1,2 ms |

A escolha `auto` usa `spa` quando o pedido é HTTP/2 sobre TLS, `lastbyte` quando é
HTTP/1.1 ou texto claro, e `gate` quando há `-proxy`.

Por que a diferença importa: janela de TOCTOU real costuma durar poucos
milissegundos. No `gate`, o que separa a primeira da última requisição é o jitter
de N conexões independentes — a corrida pode simplesmente não acontecer, e o
resultado negativo não significa nada. No `spa` o jitter de rede sai da conta: o
servidor recebe tudo junto e o que resta é a dispersão dele mesmo.

O handshake TLS é sempre feito **antes** do disparo, nos três modos. Deixá-lo
para depois é o erro que faz um teste de corrida não reproduzir nada.

## A sincronia pode falhar sem ninguém perceber

Este é o detalhe que separa um teste de corrida honesto de um falso negativo.

O que segura a requisição no HTTP/2 é o quadro final retido. Só que **alguns
servidores despacham a requisição assim que leem os cabeçalhos** (Go e Node, por
exemplo, quando o código não toca no corpo) — o quadro retido não segura nada, as
requisições são processadas em fila e o resultado "não é vulnerável" não vale
nada.

O `racer` mede isso: se a resposta chegou **antes** do disparo, ele diz.

```
SINCRONIA FALHOU: 8 de 8 respostas chegaram ANTES do disparo — o servidor
         não esperou o quadro retido (típico de requisição sem corpo em Go/Node).
         A corrida NÃO aconteceu. Tente -pad (1 byte de corpo para reter) ou
         -sync lastbyte, onde o que fica retido é o fim do cabeçalho.
```

Dois caminhos quando isso aparece:

- `-pad` acrescenta 1 byte de corpo à requisição que não tem nenhum. Serve para
  servidor que só despacha depois de ler o corpo inteiro — o caso do nginx com
  `proxy_request_buffering` (padrão) na frente de PHP, uwsgi, Rails.
- `-sync lastbyte`, onde o que fica retido é o fim do cabeçalho: aí não existe
  requisição nenhuma até o disparo, e nenhum servidor pode despachar antes.

## O que a ferramenta não faz

Não decide que houve falha. Ela agrupa as respostas por `status + tamanho` e
mostra a dispersão:

```
respostas
  200  30 bytes                      ×9     #2,3,4,6,7,8,9,10,11
  200  31 bytes                      ×6     #1,5,12,13,14,15

janela : primeira resposta em 30.9 ms, última em 31.1 ms (dispersão 0.2 ms)

SINAL  : 15 requisições de PUT foram aceitas (2xx). Se o efeito devia
         acontecer UMA vez, confirme no estado — saldo, contador, e-mail,
         registro no banco — e não no código de status.
```

`SINAL` é sinal, não veredito. **A prova de um TOCTOU é o efeito no estado**, não
o código de status: 15 respostas `200` podem ser 15 créditos ou uma resposta
idempotente repetida 15 vezes. Confirme lendo o saldo, o contador, a caixa de
e-mail, o registro — e guarde essa leitura como evidência, com o `-o` ao lado.

## Marcadores no arquivo

Quando a requisição precisa ser única em algum campo (idempotency key, nonce de
cliente) e mesmo assim disputar o mesmo recurso:

| marcador | vira |
|---|---|
| `{{n}}` | o índice da requisição (1..n) |
| `{{rand}}` | 16 hex aleatórios, diferentes a cada requisição |
| `{{uuid}}` | um UUID v4-ish |

Valem no caminho, nos cabeçalhos e no corpo.

## Corrida entre endpoints diferentes

Nem toda corrida é a mesma requisição N vezes. A clássica de máquina de estados é
*A e B ao mesmo tempo*: aplicar o cupom enquanto o pedido fecha, trocar o e-mail
enquanto o token de confirmação é gerado. Repita `-f`:

```bash
racer -f troca-email.txt -f confirma-token.txt -n 20
```

As entradas se alternam (A, B, A, B, …) e viajam **no mesmo pacote**. No relatório
cada uma aparece com sua letra:

```
respostas
  A 200  24 bytes     ×2   #1,3
    {"ok":true,"credited":1}
  A 409  29 bytes     ×3   #5,7,9
    {"error":"already completed"}
  B 200  24 bytes     ×1   #4
```

No modo `spa` todos os `-f` precisam do mesmo host (é uma conexão só); para hosts
diferentes, `-sync lastbyte`.

## Detalhes que evitam surpresa

- `Content-Length` do arquivo é **descartado e recalculado**. O do Burp costuma
  estar errado depois de qualquer edição no corpo.
- `Connection`, `Transfer-Encoding`, `Keep-Alive`, `Upgrade` e `TE` são
  descartados: quem gerencia o socket é a ferramenta.
- A ordem original dos cabeçalhos é preservada — ordem trocada muda fingerprint.
- `-k` é o padrão (certificado não é validado). O alvo desses testes é quase
  sempre um ambiente com proxy no meio.
- O que o servidor anuncia em `SETTINGS` é obedecido: `MAX_FRAME_SIZE` fatia os
  quadros (cookie/JWT grande passa dos 16 KiB e viraria `FRAME_SIZE_ERROR`),
  `INITIAL_WINDOW_SIZE` e os `WINDOW_UPDATE` controlam quanto corpo sai antes do
  disparo (30 requisições de 3 KiB já estouram a janela de 64 KiB da conexão), e
  `MAX_CONCURRENT_STREAMS` vira aviso **antes** de abrir stream demais. Ignorar
  qualquer um dos três derruba a conexão — e conexão derrubada se parece com
  "alvo não vulnerável". `-v` mostra os três valores negociados.
- Antes de disparar, o `racer` manda um `PING` e espera o `ACK`: isso **prova**
  que o servidor consumiu tudo o que veio antes. Sem essa confirmação o `-warm`
  é chute, e em rede lenta a corrida vira uma fila. Se o `ACK` não vier, ele avisa.
- Se o disparo passar de ~1400 bytes ele não cabe num pacote e a ferramenta avisa
  para reduzir o `-c`.
- Respostas são agrupadas por **conteúdo** (hash), não por tamanho: dois corpos
  diferentes de mesmo tamanho (`{"r":"aaaa"}` e `{"r":"bbbb"}`) são grupos
  distintos, e uma linha de prévia mostra o começo de cada um.
- `Accept-Encoding` é removido por padrão para a resposta vir legível;
  `-keep-encoding` mantém o pedido exatamente como no arquivo.
- `Ctrl-C` fecha a rodada corrente e relata o que já chegou.
- `-proxy` só existe no modo `gate`, e com o *intercept* do Burp ligado tudo
  trava esperando clique (o `curl` trava igual — não é bug da ferramenta).
- `-baseline` manda **uma** requisição antes da corrida. Em endpoint de uso único,
  ela consome o uso; rode contra um recurso descartável.

## Como isto foi validado

Contra um laboratório com `check → janela → use` (CWE-367) e postura de servidor
real (quadro de 16 KiB, janela de 64 KiB), medindo o **estado**, não o status:

| experimento | resultado |
|---|---|
| 30 requisições **uma de cada vez** (`-c 1`) | 1 aceita — linha de base |
| as mesmas 30 sincronizadas, janela de 30 ms | **30 creditadas** nos três modos |
| janela de 1 ms | `gate` oscila (12, 29, 30); `lastbyte` e `spa` estouram sempre |
| janela de 0 ms | 1–2 — sem lacuna, sem overrun |
| endpoint corrigido (check+use atômicos) | 1 aceita, com as 30 chegando em 0,8 ms |
| leitura no socket do servidor (`spa`, n=10) | **uma** leitura de 122 bytes completa as 10 streams |
| leitura no socket (`lastbyte`, n=10) | 10 leituras de 23 bytes em 0,17 ms |

## Cuidado de escopo

Isto dispara N requisições idênticas contra um alvo. Em programa de bug bounty,
`-n` alto em endpoint que cobra, envia e-mail ou cria registro vira ruído e pode
violar a política. Comece com `-n 5`, confirme o efeito no estado, e só suba se
precisar da janela.
