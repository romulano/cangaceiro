# rceprobe — injeção de comando (RCE), nos pontos que você marcar

Substitui a sequência manual de "colar `;id` no parâmetro, olhar a resposta,
tentar `` `id` ``, tentar `$(id)`, tentar fechar a aspas antes…". Você diz
**onde** testar; ela monta os separadores, manda e reporta **só o que tiver
prova**.

Para leitura de arquivo, a ferramenta é o [`lfiprobe`](../lfiprobe/) — ver
*Por que são duas*, abaixo.

```bash
# 1. onde dá para injetar nesta requisição?
rceprobe -u "http://alvo.lab/ping.php?host=127.0.0.1" -listar

# 2. injeção no parâmetro que cheira a comando, com o comando de leitura depois
rceprobe -u "http://alvo.lab/ping.php?host=127.0.0.1" -inj query:host -cmd id

# 3. campo JSON de uma API, a 2 req/s
rceprobe -u http://alvo.lab/api/ping -d '{"host":"127.0.0.1"}' \
         -H "Content-Type: application/json" -inj body:host -rate 2

# 4. cego: sem eco na resposta, a prova é o atraso
rceprobe -u "http://alvo.lab/v?f=1" -inj query:f -tempo
```

## Por que são duas ferramentas

O antigo `injprobe` testava LFI e RCE na mesma corrida, com `-mode ambos` de
padrão. Separar não foi arrumação — as duas classes têm **custo e risco
diferentes**, e misturá-las cobrava o preço das duas em toda execução:

| | LFI | RCE |
|---|---|---|
| o que prova | leitura de arquivo | execução de comando |
| tamanho da varredura | centenas a milhares de travessias | 12 separadores |
| o que cada requisição faz no alvo | pede um arquivo | **roda um comando** |

Quem já viu um `?host=` quer os 12 separadores e não quer esperar cinco mil
travessias. Quem está enumerando um `?page=` quer a varredura larga e **não**
quer mandar `;id` de carona — em produção, num programa de bug bounty, cada
`;sleep` que sai de carona é uma execução de comando não pedida numa aplicação
de terceiro.

## A prova é uma conta, não um eco

Mandar `echo marcador` e achar "marcador" na resposta **não prova nada**: o alvo
pode estar apenas devolvendo o que recebeu. `481` não estava no que foi enviado
— ele só existe se um shell avaliou `13*37`. (É a mesma razão pela qual a sonda
do [`privesc`](../privesc/) parte o marcador ao meio.)

| classe | payload | o que confirma |
|---|---|---|
| **RCE** | `;echo <marcador>$((13*37))` e 11 variações de separador | a resposta traz **`<marcador>481`** |
| **RCE (Windows)** | `&echo <marcador>%CD%` | o `%CD%` expandido — `$(( ))` não existe no `cmd.exe` |
| **RCE cego** (`-tempo`) | `;sleep 5`, `$(sleep 5)`, `` `sleep 5` ``, `ping -n` | o atraso, **reproduzido duas vezes**, contra uma base medida antes |

Erro 500, stack trace e *sh: 1: Syntax error* mostram que o parâmetro é
processado — **não** provam execução, e tratá-los como achado enche o relatório
de suspeita que ninguém confirma depois.

No RCE cego, uma medição só é indistinguível de um pico de latência — por isso a
confirmação exige o atraso **duas vezes**. Achado que não se reproduz custa mais
caro que achado que não existe.

## `-cmd`: depois de confirmado, e só

Confirmado o RCE, `-cmd` roda o comando **que você escreveu**, pelo separador que
acabou de funcionar, e recorta a saída de dentro do HTML por marcadores. Não há
lista de comandos "úteis" nem tentativa de escalar sozinho: quem decide o que
rodar é quem opera.

```
RCE CONFIRMADO em query:host
  payload : `echo z7gdgr7h6$((13*37))`
  como    : injeção de comando por crase
  prova   : <pre>pinging z7gdgr7h6481 </pre>
  repetir : rceprobe -u 'http://alvo/ping?host=127.0.0.1' -inj query:host
  -cmd    : id
    uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

Cada achado sai com a linha `repetir` — o comando literal que reproduz aquele
resultado. Achado que não se reproduz vira "confia em mim".

## Ritmo: `-t` e `-rate` respondem perguntas diferentes

`-t` limita quantas requisições estão **voando** ao mesmo tempo. Não limita
quantas **saem por segundo**: com `-t 6` contra um alvo que responde em 20 ms,
saem ~300 req/s.

```bash
-rate 2      # teto de 2 requisições por segundo
-rate 0.5    # uma a cada dois segundos
-rate 0      # sem teto (padrão — num CTF o alvo é seu)
```

O teto é **declarado por você**, porque o programa de bug bounty escreveu
"max N req/s" na página de escopo e isso é um compromisso, não uma sugestão.
Aqui ele pesa menos que no `lfiprobe` (são 12 payloads por ponto, não 5 mil) e
pesa mais em outra coisa: cada requisição desta ferramenta tenta **executar
comando**, e uma rajada delas contra um endpoint de produção é indistinguível de
um ataque para quem está do outro lado do WAF.

O freio que o **alvo** pede é automático e não tem flag para desligar: `429` ou
`503` dobram o intervalo (teto de 10 s), `Retry-After` manda mais que a
heurística, e o `end` do NDJSON leva `rate_limited`. Isso importa para o
relatório: **429 não é "não vulnerável", é "não testei"** — e a saída de texto
diz isso ao concluir "nada confirmado".

**O `-tempo` não passa pelo teto, de propósito.** Ele mede atraso, e enfileirar
as medições atrás do limitador somaria a espera do teto ao atraso medido: a
conta `d1 - base` deixaria de significar o que ela diz significar. São poucas
requisições (uma base + até 8) e já sequenciais por construção.

## Onde testar: `-inj`

O ponto é **declarado**, não adivinhado:

| forma | onde entra |
|---|---|
| `query:host` | parâmetro da URL |
| `body:host` | campo do corpo — form urlencoded **ou JSON** |
| `cookie:sess` | um cookie |
| `header:X-Forwarded-For` | um cabeçalho (aceita header que ainda não existe) |
| `path` | o caminho da URL |
| `auto` | todos os detectados |

Varrer tudo por padrão multiplicaria o barulho sem melhorar a chance: quem olhou
a aplicação já sabe qual parâmetro cheira a comando (`?host=`, `?cmd=`,
`?target=`, `?ip=`).

Duas decisões que evitam concluir sobre um teste que não aconteceu:

- **Ponto que não existe na requisição é erro**, com a lista do que existe.
  Exceção: `header:` e `cookie:` novos são legítimos — a aplicação lê
  `X-Forwarded-For` sem que o navegador o mande.
- **O valor é substituído, não concatenado.**

Corpo JSON é decodificado e recodificado, nunca editado por busca-e-troca: um
payload de RCE tem aspas, `$` e crase, e enfiar isso num JSON por texto produz um
corpo inválido que o alvo rejeita com 400 — o teste concluiria "não é
vulnerável" sem ter chegado à aplicação.

## O que ela não faz

- **Não apaga, não escreve, não abre shell.** A prova é o eco de uma conta. O
  que passa disso é o `-cmd`, escrito por você.
- **Não decide onde testar** — ver `-inj` acima.
- **Não conclui que o parâmetro é seguro.** Quando nada passa, ela diz
  exatamente isso: *estas variações não passaram* — e lembra que sem eco na
  resposta o RCE só aparece com `-tempo`.
- **Não lê arquivo.** Isso é [`lfiprobe`](../lfiprobe/).

## No painel

O [`visual-web`](../visual-web/) traz o **Teste de RCE**: cole o "Copy as cURL"
da requisição, clique em *Preencher campos* e a tela lista os pontos de injeção
com **caixas de seleção** — você marca onde testar, escolhe o teto de req/s,
confere o comando literal e dispara. Detalhes no README de lá.

## Eventos (`-json`)

Segue o [`../EVENTOS.md`](../EVENTOS.md): `begin`, `ponto` (um por ponto no
`-listar`), `finding` (`rce-confirmada`, com `cmds`), `loot` (a saída do `-cmd`)
e `end` — este último com `rate_limited` quando o alvo freou.

## Verificação

`go test` cobre, sem rede: a descoberta de pontos (query, corpo form, cookie,
header, path), a recusa de ponto inexistente, a preservação do JSON válido com
payload cheio de aspas e crase, o detector recusando **eco do payload** como
execução, o detector recusando erro de shell, o recorte da saída do `-cmd` por
marcadores (inclusive a resposta sem marcador), e que **todo payload de eco traz
molde** — sem ele o `-cmd` não teria por onde rodar depois.

Do rate limit: que o teto serializa as vagas entre goroutines, que `-rate 0` não
paga espera, que 429/503 freiam e o `Retry-After` manda, que o freio não passa do
teto de 10 s, que 200 não conta como freada, que o teto vale nas requisições de
verdade contra um `httptest`, e que o cancelamento sai na hora.

Ponta a ponta contra um `httptest`: um alvo que concatena o parâmetro numa linha
de shell (tem de achar, com a conta na evidência) e um alvo que **devolve o
payload inteiro de volta** — o pior caso para o detector, e ele não pode acusar.
