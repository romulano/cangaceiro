# lfiprobe — leitura de arquivo (LFI / path traversal), nos pontos que você marcar

Substitui a sequência manual de "colar `../../etc/passwd` no parâmetro, olhar a
resposta, tentar `....//`, tentar url-encoded, tentar dois níveis a mais…".
Você diz **onde** testar; ela monta as variações, manda e reporta **só o que
tiver prova**.

Para injeção de **comando**, a ferramenta é o [`rceprobe`](../rceprobe/) — ver
*Por que são duas*, abaixo.

```bash
# 1. onde dá para injetar nesta requisição?
lfiprobe -u "http://alvo.lab/index.php?page=home&id=2" -listar

# 2. LFI no parâmetro que cheira a caminho de arquivo
lfiprobe -u "http://alvo.lab/index.php?page=home" -inj query:page

# 3. com as wordlists de caminhos do seclists, respeitando 5 req/s
lfiprobe -u "http://alvo.lab/index.php?page=home" -inj query:page -rate 5 \
         -w seclists/Fuzzing/LFI/LFI-gracefulsecurity-linux.txt
```

## Por que são duas ferramentas

O antigo `injprobe` testava LFI e RCE na mesma corrida, com `-mode ambos` de
padrão. Separar não foi arrumação — as duas classes têm **custo e risco
diferentes**, e misturá-las cobrava o preço das duas em toda execução:

| | LFI | RCE |
|---|---|---|
| o que prova | leitura de arquivo | execução de comando |
| tamanho da varredura | 6 arquivos × 6 travessias × 6 níveis, mais 881–930 caminhos com `-w` | 12 separadores |
| requisições | centenas a milhares | dezenas |
| o que cada requisição faz no alvo | pede um arquivo | **roda um comando** |

Quem está enumerando um `?page=` quer a varredura larga e **não** quer mandar
`;id` de carona. Quem já viu um `?host=` quer os 12 separadores e não quer
esperar cinco mil travessias. O `-mode` existia para resolver isso e era
escolhido errado o tempo todo, porque o padrão era `ambos`.

O que continua igual nas duas: o parser de requisição, a lista de pontos
(`-listar` / `-inj`), o contrato de eventos e a regra de que **nada vira achado
sem prova**.

## O que é prova, e o que não é

A diferença entre esta ferramenta e "mandar `../` e ver se quebrou" está no
detector. Erro 500, stack trace e *failed to open stream* mostram que o
parâmetro é processado — **não** provam leitura, e tratá-los como achado enche o
relatório de suspeita que ninguém confirma depois.

| payload | o que confirma |
|---|---|
| travessia até `etc/passwd`, `etc/hosts`, `proc/self/environ`, `win.ini` | a assinatura do arquivo na resposta (`root:x:`, `for 16-bit app support`) |
| `proc/self/cmdline` | corpo com bytes NUL e o nome de um interpretador (`php`, `python`, `node`…) |
| `php://filter/convert.base64-encode/resource=…` | a resposta **decodifica** em base64 e contém `<?php` — é assim que se lê o `config.php` que o `include` normal executaria |

## Wordlists de caminhos (`-w`)

A lista embutida cobre o caso comum: seis arquivos (`etc/passwd`, `etc/hosts`,
`proc/self/environ`, `win.ini`…) × seis formas de travessia. O que ela não cobre
é o resto — `/etc/shadow`, `/root/.ssh/id_rsa`, `/var/www/html/config.php`, os
logs do Apache. Isso é wordlist, e wordlist se escolhe:

```bash
-w seclists/Fuzzing/LFI/LFI-gracefulsecurity-linux.txt   # 881: O QUE ler
-w seclists/Fuzzing/LFI/LFI-Jhaddix.txt                  # 930: COMO escapar do filtro
```

As duas do padrão do painel se completam, e é por isso que são duas: a
*gracefulsecurity* é uma lista de **caminhos** (o que vale a pena ler num Linux);
a *Jhaddix* é uma lista de **bypasses** (codificação, byte nulo, `....//`,
prefixo absoluto). Ficam de fora as `huge` (9.550 e 8.315 entradas): multiplicam
as requisições por dez para achar arquivo de pacote que quase nunca decide uma
máquina — estão a um clique no autocompletar, para quando o alvo pedir.

Cada entrada vira um payload literal; caminho **absoluto** ganha uma segunda
variante com `../` na profundidade pedida (o mesmo arquivo, saindo do diretório
da aplicação). Duas variantes, e não uma por nível: 881 caminhos × 6 níveis
seriam 5 mil requisições por ponto, e quem precisa de travessia costuma precisar
dela funda.

### Confirmada × candidata

Para `/etc/passwd` existe assinatura (`root:x:`). Para `/etc/anacrontab` não
existe — e sem tratar isso a wordlist inteira sairia como "nada confirmado".

Antes da varredura, a ferramenta mede uma **base**: pede um caminho que não
existe e guarda status, tamanho e amostra. É o "404 falso" do
[`dirfuzz`](../dirfuzz/) aplicado a LFI. Depois:

| resultado | quando | severidade |
|---|---|---|
| `lfi-confirmada` | a assinatura do arquivo apareceu na resposta | `high` |
| `lfi-candidata` | sem assinatura, mas a resposta **destoa da base** (status diferente, ou tamanho fora de uma margem de 5%) | `med` |

A candidata sai com os números que a sustentam (*"369 bytes contra 62 da base"*)
e com as primeiras linhas do que voltou — e diz, em letras: **não é prova de
leitura**. Destoar prova que o parâmetro mudou o comportamento, não que um
arquivo foi lido. Chamar isso de confirmado seria exatamente o falso positivo
que esta ferramenta existe para não produzir.

## Ritmo: `-t` e `-rate` respondem perguntas diferentes

`-t` limita quantas requisições estão **voando** ao mesmo tempo. Não limita
quantas **saem por segundo**: com `-t 6` contra um alvo que responde em 20 ms,
saem ~300 req/s — e é assim que uma varredura com wordlist de 881 caminhos
derruba a aplicação do escopo, ou queima a conta num programa de bug bounty
antes de o primeiro achado sair.

```bash
-rate 5      # teto de 5 requisições por segundo
-rate 0.5    # uma a cada dois segundos
-rate 0      # sem teto (padrão — num CTF o alvo é seu)
```

O teto é **declarado por você**, porque o programa de bug bounty escreveu
"max 5 req/s" na página de escopo e isso é um compromisso, não uma sugestão.
Antes de começar, a ferramenta diz quanto o teto vai custar
(*"= 1.762 requisições, a no máximo 5 req/s (~5m52s)"*): descobrir isso no meio
da corrida é descobrir tarde demais.

O freio que o **alvo** pede é automático e não tem flag para desligar:

- `429` ou `503` dobram o intervalo, com teto de 10 s;
- `Retry-After` manda mais que a heurística — é o próprio alvo dizendo quando
  volta;
- o `end` do NDJSON leva `rate_limited` e `intervalo_final_ms`, e a saída de
  texto diz, ao concluir "nada confirmado", quantas respostas vieram sob freio.

Esse último ponto é o que importa para o relatório: **429 não é "não
vulnerável", é "não testei"**. Uma varredura que apanhou de rate limit e saiu
com "nada confirmado" descreveria uma cobertura que não teve.

O teto respeita o Ctrl-C: cancelar durante uma espera de 2 s sai na hora, em vez
de parecer travado.

## Onde testar: `-inj`

O ponto é **declarado**, não adivinhado:

| forma | onde entra |
|---|---|
| `query:page` | parâmetro da URL |
| `body:file` | campo do corpo — form urlencoded **ou JSON** |
| `cookie:sess` | um cookie |
| `header:X-Forwarded-For` | um cabeçalho (aceita header que ainda não existe) |
| `path` | o caminho da URL |
| `auto` | todos os detectados |

Varrer tudo por padrão multiplicaria o barulho sem melhorar a chance: quem olhou
a aplicação já sabe qual parâmetro cheira a caminho de arquivo (`?page=`,
`?file=`, `?template=`).

Duas decisões que evitam concluir sobre um teste que não aconteceu:

- **Ponto que não existe na requisição é erro**, com a lista do que existe. Sem
  isso a varredura rodaria inteira contra um parâmetro ausente e terminaria em
  "nada encontrado". Exceção: `header:` e `cookie:` novos são legítimos — a
  aplicação lê `X-Forwarded-For` sem que o navegador o mande.
- **O valor é substituído, não concatenado.** `home../../etc/passwd` falha em
  qualquer alvo que valide o começo do valor, e quando não falha produz um
  caminho que ninguém reproduz à mão depois.

Corpo JSON é decodificado e recodificado, nunca editado por busca-e-troca: um
caminho de Windows tem `\`, e enfiar isso num JSON por texto produz um corpo
inválido que o alvo rejeita com 400 — o teste concluiria "não é vulnerável" sem
ter chegado à aplicação.

## Colheita (`-loot`): a LFI dirigida pelo que ela mesma já leu

Confirmar a travessia é metade do trabalho. A outra metade é descobrir **qual
arquivo ler** — e é aí que a wordlist acaba, porque wordlist nenhuma sabe o nome
do usuário do alvo.

Um desafio de CTF de LFI é o caso limpo: o enunciado
dizia *"você precisa identificar o nome do arquivo da flag e ler o seu
conteúdo"*. A travessia caía de primeira; a flag estava em
`/home/masteruser/flag.txt`, e nenhuma das listas do seclists traz esse caminho,
porque ele depende de um usuário chamado `masteruser` que só existe naquela
máquina. Quem entregou o nome foi o próprio alvo:

```
$ curl 'http://alvo/img/index.php?id=../../../../home/masteruser/.bash_history'
cat /home/masteruser/flag.txt
```

Com `-loot`, isso vira o ciclo padrão da ferramenta:

```
/etc/passwd  ──▶  usuários e homes REAIS
                    │
                    ▼
           <home>/.bash_history, .ssh/id_rsa, .my.cnf, .env, flag.txt, ...
                    │  (mineração dos caminhos que esses arquivos CITAM)
                    ▼
           os arquivos nomeados por eles  ──▶  flag, credencial, chave
```

```bash
lfiprobe -u "http://alvo.lab/img/index.php?id=1.png" -inj query:id -loot
```

Contra o alvo real, 77 requisições depois da confirmação:

```
  /etc/passwd → 2 conta(s) com home real: root(0) /root, masteruser(1000) /home/masteruser
    LIDO /home/masteruser/.bash_history (30 bytes)
    LIDO /home/masteruser/flag.txt (25 bytes)
    >>> lfi-flag: flag lida por LFI em /home/masteruser/flag.txt
```

Regras da fase:

- **só encadeia a partir de CONFIRMADA.** Candidata não serve: destoar da base
  prova que o parâmetro mudou de comportamento, não que um arquivo foi lido, e
  encadear a partir dela seria a varredura às cegas que a fase veio substituir;
- **herda a travessia que funcionou** (o prefixo `../../../../`, a codificação,
  o `php://filter`) em vez de redescobri-la a cada arquivo;
- **continua sendo leitura.** Nada é escrito, apagado ou executado;
- **teto de 400 requisições**, e a ferramenta diz quando o teto cortou a fase —
  "cortada" e "esgotada" são coisas diferentes no relatório;
- `crit`/`high` só para o que tem forma inconfundível: flag, cabeçalho PEM de
  chave privada, linha de `senha=`. O resto sai como `loot` e quem lê decide.

No motor, o par de regras `lfi-param` → `lfi-loot` faz isso sozinho: a primeira
extrai do HTML da base os parâmetros que recebem nome de arquivo
(`img/index.php?id=1.png`), a segunda chama esta ferramenta com `-loot`.

## O que ela não faz

- **Não apaga, não escreve, não executa.** O que ela prova é leitura. Para
  execução, [`rceprobe`](../rceprobe/).
- **Não decide onde testar** — ver `-inj` acima.
- **Não conclui que o parâmetro é seguro.** Quando nada passa, ela diz
  exatamente isso: *estas variações não passaram*.
- **Não varre a aplicação atrás de parâmetros.** Quem acha a superfície é o
  [`dirfuzz`](../dirfuzz/); quem lê o front-end e aponta endpoints é o
  `web-loot` do [`ctfmotor`](../ctfmotor/).

## No painel

O [`visual-web`](../visual-web/) traz o **Teste de LFI**: cole o "Copy as cURL"
da requisição, clique em *Preencher campos* e a tela lista os pontos de injeção
com **caixas de seleção** — você marca onde testar, escolhe o teto de req/s,
confere o comando literal e dispara. Detalhes no README de lá.

## Eventos (`-json`)

Segue o [`../EVENTOS.md`](../EVENTOS.md): `begin`, `ponto` (um por ponto no
`-listar`), `finding` (`lfi-confirmada` / `lfi-candidata`, com `cmds`), `loot`
(o conteúdo lido) e `end` — este último com `rate_limited` quando o alvo freou.

## Verificação

`go test` cobre, sem rede: a descoberta de pontos (query, corpo form, corpo
JSON, cookie, header, path), a recusa de ponto inexistente, a substituição sem
tocar no resto da requisição, a preservação do JSON válido com payload cheio de
contrabarra, o detector recusando erro de include, o `php://filter`
decodificado, a leitura de wordlist (comentário, duplicata, arquivo ausente,
lista vazia), as duas variantes por entrada, o oráculo de base (ruído de
timestamp não vira candidata; status diferente vira) e dois fluxos ponta a ponta
contra um `httptest` — um alvo com LFI (tem de achar) e um sem nada (não pode
ter falso positivo).

Do rate limit: que o teto serializa as vagas entre goroutines (5 vagas a
50 req/s levam ≥ 60 ms), que `-rate 0` não paga espera, que 429/503 freiam e o
`Retry-After` manda, que o freio não passa do teto de 10 s, que 200 não conta
como freada, que o teto vale nas requisições de verdade contra um `httptest`, e
que o cancelamento sai na hora em vez de esperar o intervalo inteiro.

Também: a flag repetível **não** separa por vírgula (`Accept: text/html,application/xhtml+xml`
é um header só) e **nenhum payload de LFI contém separador de comando** — é o
teste que garante que a separação do `injprobe` não se desfaça sozinha.
