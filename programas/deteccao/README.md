# deteccao — do rastro da corrida para o pacote que o defensor carrega

**Substitui:** a seção "recomendações" que diz *"implemente monitoramento"* e
não diz o quê.

```bash
cd programas/deteccao && go build -o deteccao .

deteccao ctf-01/motor-resultado.json
deteccao bounty/egsys/motor-resultado.json -cliente "egSYS Orion" \
  -origem 203.0.113.7 -janela "2026-11-17 09:00 a 18:00 BRT"
deteccao -conferir ..        # o catálogo ainda casa com o arsenal?
```

## Por que existe

A corrida já grava a coisa mais difícil de obter depois: **o comando literal de
cada ação, em ordem, com o fato que a motivou** (`motor-resultado.json`, de
[`../ctfmotor/jsonout.go`](../ctfmotor/jsonout.go)). Desse material sai, quase
de graça, algo que quase nenhuma entrega de pentest traz — não *"o que achamos"*,
mas **"é assim que você detecta o que fizemos"**.

A assimetria é a razão de ser disto. Quem atacou sabe exatamente qual
User-Agent mandou, em que ordem, com qual payload de prova e em qual janela de
tempo. O defensor passa meses tentando reconstruir isso de log. Entregar o
pacote junto do relatório transforma um teste de intrusão num exercício de
detecção, e a conversa de *"vocês acharam uma falha"* em **"nós medimos o que o
seu SIEM vê"**.

E o passo que vale mais é o que vem depois: repetir a corrida com as regras
carregadas e contar o que **não** alertou. O que rodou e não alertou é falta de
telemetria, não falta de regra — e descobrir isso com um atacante conhecido é
muito mais barato que descobrir com um desconhecido.

## O que sai

```
<out>/deteccao/
  README.md                     o que é, como carregar, e o que NÃO é
  sigma/*.yml                   regras para o SIEM (log já coletado)
  suricata/arsenal.rules        regras para o sensor de rede (o pacote, antes do log)
  attack/navigator-layer.json   camada do MITRE ATT&CK Navigator
  ioc/indicadores.csv           indicadores, um por linha, com a fonte de cada um
  ioc/misp-event.json           os mesmos, em evento MISP
  cobertura.json                o que a corrida fez × o que o pacote cobre
```

As três camadas existem porque nenhuma substitui a outra: Sigma vê o que já
virou log, Suricata vê o que não vira log nenhum (o protocolo sem log de acesso,
o pacote antes da resposta), e a camada do ATT&CK não detecta nada — ela é o mapa
para a conversa com quem decide orçamento.

## O catálogo é conferível, e isso não é zelo documental

O catálogo ([`catalogo.go`](catalogo.go)) afirma coisas sobre o fonte de **outros
programas**: *"o dirfuzz manda o User-Agent `dirfuzz/`, em
dirfuzz/main.go:649"*. Afirmação assim envelhece sem avisar — alguém troca o UA,
acrescenta um `-ua` configurável, refatora o arquivo, e o catálogo continua
dizendo o que era verdade no mês passado.

O modo de falhar é o pior possível: **a regra entregue ao cliente procura uma
cadeia que a ferramenta não manda mais, não alerta nunca, e o silêncio é lido
como "não houve ataque"**. Um pacote que falha assim é pior que não entregar
nada, porque transfere confiança para onde não há cobertura.

Então toda afirmação carrega o `arquivo:linha` de onde saiu, e `-conferir` volta
ao fonte para checar:

```
$ deteccao -conferir ..
catálogo de detecção: 51 assinatura(s), 30 afirmação(ões) conferida(s) contra o fonte
  tudo casa.
```

Ele exige que a cadeia esteja **dentro de um literal de string Go**. Sem essa
exigência a conferência passava por acidente: procurar `authzprobe` no arquivo
do authzprobe casa com o comentário de cabeçalho — e um catálogo que se valida
contra o próprio nome do arquivo não valida nada.

**A primeira versão deste catálogo foi reprovada pelo próprio `-conferir`,** e o
caso merece registro porque é o modo de falhar que o comando existe para pegar:
havia uma marca `{{1234*5678}}` para o `sstiprobe`, "a conta cujo resultado
`7006652` prova que o template avaliou". A conta está lá no fonte — **num
comentário**. O `sstiprobe` sorteia dois fatores de quatro dígitos a cada corrida
([`../sstiprobe/main.go:183`](../sstiprobe/main.go)), justamente para o produto
não coincidir com preço ou id de pedido na página. A regra entregue procuraria um
número que nunca passa na rede. Hoje a assinatura é o **delimitador de template
em volta de uma conta de quatro por quatro dígitos**, expressa como padrão — e
o que a conferência valida é o molde (`{{%s}}`), que é literal.

## O que ele não faz — de propósito

**Não promete cobertura.** As regras detectam *este* arsenal. Quem troca o
User-Agent passa pela regra de UA — por isso há também as de payload (que não
dependem de quem enviou) e as de volume (que pegam o fuzzer disfarçado). Ainda
assim, um atacante com outras ferramentas e outro ritmo não aparece. Isso está
escrito **dentro de cada arquivo gerado**, e não só aqui: um pacote que se anuncie
como detecção genérica vira a desculpa para não comprar a detecção que faltava.

**Não bloqueia.** Suricata sai como `alert`, nunca `drop`; os indicadores saem
com `to_ids: false`, exceto os payloads de prova, que são maliciosos em qualquer
contexto. Transformar a entrega de um relatório numa mudança de política de rede
não é decisão de quem escreveu o relatório — e a próxima janela contratada
quebraria sozinha.

**Não inventa limiar medido.** Os números das regras de volume são padrões
defensáveis (100 respostas 404 em 5 minutos; 15 falhas de autenticação em 2
minutos). O volume **real** da corrida vai no relatório, em separado, somando as
entradas das wordlists que ela usou. Misturar os dois faria o palpite parecer
medição — e wordlist que não está legível na máquina que gera o pacote é contada
como *não medida*, nunca estimada.

**Não afirma técnica de ATT&CK que não se sustente.** Score 100 é mapeamento que
se defende numa reunião; 50 é mapeamento a revisar, e o `comment` de cada técnica
diz por quê. Ferramenta sem mapeamento aparece em `cobertura.json` como **não
coberta, com o nome**. Técnica errada num relatório de entrega é pior que técnica
ausente: a ausência quem lê percebe, o erro ele cita numa reunião.

**Não entrega regra de família que a corrida não exerceu.** Regra de brute force
numa corrida sem brute force enche o SIEM do cliente de coisa que ninguém pediu
e dilui as que importam.

## Os identificadores são derivados do conteúdo

O `id` de uma regra Sigma é um UUID e o `sid` de uma Suricata é um número, e o
pacote é **regerado a cada corrida**. Com identificador aleatório, o mesmo
conteúdo chegaria ao SIEM do cliente como uma regra NOVA a cada entrega: ele
perderia a customização, o histórico de alerta e a supressão que tinha feito.

Aqui o UUID é v5 (SHA-1, RFC 4122) sobre o nome da regra, e o SID é derivado do
conteúdo dela, na faixa local 1700000+. Conteúdo igual, identificador igual, para
sempre.

## O indicador que falta, e o pacote diz que falta

O IP de onde o teste saiu é o filtro com que o defensor responde à primeira
pergunta dele (*"o que mais veio dessa origem?"*), e nenhuma corrida sabe o
próprio IP de saída de forma confiável — ela sai por VPN, por rodízio de proxy
([`../revezador/`](../revezador/)), por NAT.

Por isso ele é a flag `-origem`, e a ausência dele é **dita** no README gerado em
vez de silenciada: um pacote que não avisa faz o defensor caçar por User-Agent
num tráfego que já foi rotado.

## Ferramentas no catálogo

51 assinaturas, agrupadas por família (`fuzz-conteudo`, `brute-force`,
`injecao`, `enumeracao-de-rede`, `coleta-de-segredo`, `shell-reversa`,
`pos-exploracao`…). Acrescentar uma é escrever uma entrada em
[`catalogo.go`](catalogo.go) com o `Fonte` de cada afirmação — e rodar
`-conferir` antes de confiar nela.

A sonda interna do motor (`(embutido) http-probe`) é atribuída ao `ctfmotor`:
quem fez a requisição foi o próprio motor, com o User-Agent dele
(`Mozilla/5.0 (compatible; ctfmotor)`). Ela é a requisição que **mais** aparece
no log do alvo, porque visita toda base web descoberta.

## Saídas

| código | o que aconteceu |
|---|---|
| 0 | pacote gerado, ou `-conferir` sem divergência |
| 1 | não deu para gerar, ou `-conferir` achou divergência |
| 2 | argumentos inválidos |
