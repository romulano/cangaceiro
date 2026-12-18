# vigia — o supervisor da corrida

**Substitui:** olhar para a tela. Ele não decide nada sobre o alvo; só não deixa
a corrida morrer calada.

```bash
cd programas/vigia && go build -o vigia .

vigia -out ctf-01 -- 172.20.2.67 -ia -ia-executar
vigia -out ctf-01 -prazo 8h -tentativas 5 -- 172.20.2.67 -ia -budget 1h
vigia -out site    -prazo 2h -- https://alvo.lab -ia -perguntas-espera 10m
```

## Por que existe

O `ctfmotor -retomar` já sabia continuar uma corrida: relê os logs NDJSON, repõe
os fatos, os achados e as marcas de cobertura, e devolve à fila o que a IA tinha
pedido e não chegou a rodar ([`../ctfmotor/retomar.go`](../ctfmotor/retomar.go)).
Era uma capacidade completa — e **ninguém a chamava**.

Corrida que morria às três da manhã era noite perdida. De manhã, a pasta tinha
meia enumeração e o caminho mais curto era recomeçar do zero: refazer o
`portscan -p-`, refazer o `dirfuzz` de trinta mil palavras, regastar o orçamento
de inferência para voltar ao ponto em que já se estava. As causas são sempre as
mesmas e nenhuma delas é um defeito do motor: a instância do CTF expira, o
processo é morto por falta de memória, a VPN cai, o provedor de IA devolve 500
numa chamada que não tinha repetição, a máquina reinicia.

Este programa é o que transforma aquela capacidade em comportamento:

```
roda o motor  →  morreu sem terminar?  →  roda de novo com -retomar
              →  terminou?              →  acabou, não insiste
              →  prazo acabou?          →  pede que termine e espera o relatório
```

## As quatro decisões que o fazem seguro

**1. Saída 0 é "terminou", e terminar não se relança.** O motor sai com 0 quando
ELE decide parar — ponto fixo, objetivo alcançado, orçamento esgotado — e nesses
casos já escreveu a trilha, a base de fatos e o relatório. Relançar ali seria
discordar da decisão dele e girar para sempre, porque a corrida seguinte
atingiria o mesmo ponto fixo. **O vigia não opina sobre o resultado**: uma
corrida que terminou sem achar nada terminou. Quem decide que vale insistir é
quem opera, e a forma de insistir é outra corrida com outro escopo — não um laço
aqui.

**2. Ctrl+C não é crash.** O sinal do terminal vai para o GRUPO de processos,
então o vigia e o motor o recebem juntos. Sem tratar isso, apertar Ctrl+C
mataria o motor e o vigia o relançaria em seguida — o oposto exato do que quem
apertou quis. Aqui o sinal marca "parada pedida por quem opera", é repassado ao
motor e o vigia encerra junto (saída 130).

**3. O prazo PEDE, não mata.** Vencido o `-prazo`, o vigia manda `SIGINT` e
espera a `-graca` (90s por padrão): é por esse caminho que o motor escreve a
trilha, a base de fatos e o relatório. Matar na hora devolveria a pasta com os
logs crus e nada que se entregue — seria o vigia destruindo justamente o que ele
existe para preservar. Só depois da graça, e dizendo isso no diário, vem o
`SIGKILL` — no grupo inteiro, para não deixar órfão o `analista observar` nem as
ferramentas em voo.

**4. Motor que não sobe não vira gerador de tentativas.** Crash depois de meia
hora de trabalho é acidente e vale retomar na hora. Morte em menos de um minuto,
repetida, é configuração errada (binário faltando, flag inválida, alvo fora do
escopo) — e relançar isso em laço enche o disco de log e esconde a mensagem de
erro que explicaria tudo. A espera cresce (10s, 20s, 40s… até 2min) e, depois de
`-tentativas`, ele desiste e sai com 1.

E uma decisão menor que evita um erro caro: `-retomar` só é passado quando há
**log para retomar**. Crash antes do primeiro log deixa a pasta vazia, e
`-retomar` ali seria uma flag a mais escondendo a causa real.

## Por que `-out` é obrigatório

Para retomar é preciso saber qual pasta retomar. O motor deriva a pasta de
`-out`, `-ctf` ou `-trainer`, e reimplementar essa derivação aqui criaria uma
segunda verdade que divergiria na primeira mudança — o mesmo motivo pelo qual o
painel chama `ctfmotor -manual` em vez de copiar a árvore de decisão.

Então o vigia exige a pasta e **recusa** quando ela também aparece nos
argumentos do motor:

```
vigia: os argumentos do motor trazem -ctf, e o vigia já define a pasta com -out:
       duas fontes para o mesmo caminho divergiriam no primeiro crash. Use só -out
```

No lugar de `-ctf 01`, `-out ctf-01`.

## O diário

Toda decisão vai para `<out>/vigia.ndjson`, uma linha por evento:

```json
{"kind":"vigia.tentativa","n":1,"retomar":false,"argv":["…/ctfmotor","172.20.2.67","-ia","-out","ctf-01"],"ts":"…"}
{"kind":"vigia.crash","tentativa":1,"erro":"signal: killed","saida":-1,"viveu":"41m18s","retomavel":true,"ts":"…"}
{"kind":"vigia.relanca","em":"2s","proxima":2,"com_retomar":true,"ts":"…"}
{"kind":"vigia.fim","porque":"o motor terminou por conta própria (ponto fixo, objetivo ou orçamento)","tentativas":2,"ts":"…"}
```

Ele existe porque, sem ele, uma corrida retomada três vezes chegaria ao relatório
como se tivesse sido uma só — e o relatório não teria como explicar os buracos de
tempo entre as ondas. Mesmo sem `-v`, a decisão do vigia aparece no stderr no
meio da saída do motor: ela explica um buraco que alguém olhando a tela veria
sem entender.

## O que ele NÃO faz — de propósito

- **Não mexe nos argumentos do motor**, além de acrescentar `-out` e `-retomar`.
  O `-budget` que você passou vale por tentativa, como sempre valeu; o `-prazo`
  do vigia é o teto do conjunto. Dois tetos com nomes diferentes é mais honesto
  que um vigia reescrevendo a flag de alguém.
- **Não roda do painel.** O painel inicia o motor diretamente e tem o próprio
  botão de parar, que mata o grupo de processos; um supervisor disparado de lá
  competiria com esse botão — o operador pararia a corrida e algo a relançaria.
  Por isso o `vigia` está fora do catálogo do painel
  ([`../visual-web/arsenal.go`](../visual-web/arsenal.go)). Ele é ferramenta de
  terminal, para a corrida longa sem ninguém olhando.
- **Não julga achado, não escolhe passo, não fala com IA.** Nada aqui sabe o que
  é um alvo. É um laço de `exec` com quatro regras e um diário.

## Opções

| | |
|---|---|
| `-out <pasta>` | pasta da corrida (obrigatória) |
| `-prazo <dur>` | tempo total da supervisão, somando todas as tentativas |
| `-tentativas <n>` | quantos relances depois de um crash (padrão 3; `0` = só supervisiona) |
| `-graca <dur>` | quanto esperar o motor terminar depois do `SIGINT` (padrão 90s) |
| `-motor <caminho>` | binário do `ctfmotor` (padrão: ao lado deste, ou o do `PATH`) |
| `-v` | imprime o diário inteiro no stderr |

## Saídas

| código | o que aconteceu |
|---|---|
| 0 | o motor terminou por conta própria, ou o prazo venceu e ele escreveu o relatório |
| 1 | desistiu depois das tentativas, ou não conseguiu nem começar |
| 2 | argumentos inválidos |
| 130 | parada pedida por quem opera |
