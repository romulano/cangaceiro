# blindsqli — extração por SQL injection cega (oráculo booleano)

Substitui `sqlmap` no caso específico em que ele é caro demais: alvo de produção,
onde não se pode deixar a ferramenta decidir sozinha quantas requisições mandar
nem quais vetores testar. Aqui o oráculo é **declarado** (ou descoberto em 10
requisições com `-detect`) e o resto é busca binária paralela — 7 requisições por
caractere, com verificação do resultado.

Escrito na app4 (2026-07-28), onde a recuperação de senha do `/unite/`
concatenava o e-mail na query e devolvia mensagens diferentes conforme a
condição injetada fosse verdadeira ou falsa.

## Por que não sqlmap

`sqlmap` está instalado no host e continua sendo a escolha certa quando o alvo é
descartável. Contra produção, três coisas pesam:

1. **Volume imprevisível** — o `--level`/`--risk` padrão dispara centenas de
   requisições de teste antes da primeira extração. Aqui `-detect` gasta 10.
2. **Efeito colateral** — sqlmap testa payloads de escrita (stacked queries,
   `INTO OUTFILE`) por padrão em níveis mais altos. Esta ferramenta **só lê**:
   não existe caminho de código que escreva no banco.
3. **Auditabilidade** — cada string extraída volta com uma requisição de
   verificação (`(expr) = 'valor'`). Extração cega sem isso é resultado que
   ninguém pode conferir: um oráculo instável devolve texto plausível e errado.

## Uso

```bash
# 1. descobrir se há injeção e qual é o oráculo (10 requisições)
./blindsqli -u "https://alvo/unite/?email=FUZZ" -detect

# 2. fingerprint do banco
./blindsqli -u "https://alvo/unite/?email=FUZZ" -payload "x' OR ({C})-- -" \
            -true "recipient" -fp

# 3. dump de linhas, 10 simultâneas
./blindsqli -u "https://alvo/unite/?email=FUZZ" -payload "x' OR ({C})-- -" \
            -true "recipient" -c 10 -n 20 \
            -rows "SELECT CONCAT_WS(':',login,email) FROM usuario LIMIT {i},1"

# 4. contagem (busca binária, ~20 requisições para qualquer inteiro)
./blindsqli ... -count "SELECT COUNT(*) FROM information_schema.tables"

# 5. dump completo: detecta e extrai a base atual inteira
./blindsqli -u "https://alvo/unite/?email=FUZZ" -detect -dump -out dumps/
```

## Dump

`-dump` faz o que se espera de um sqlmap: descobre esquema → tabelas → colunas →
linhas e grava o resultado.

| flag | efeito |
|---|---|
| `-dump` | todas as tabelas da base atual (`DATABASE()`) |
| `-dump-db <nome>` | todas as tabelas de um esquema (repetível) |
| `-dump-table <t>` | uma tabela; aceita `base.tabela` (repetível) |
| `-dump-all` | todos os esquemas, menos `mysql`, `information_schema`, `performance_schema`, `sys` |
| `-out <caminho>` | arquivo (uma tabela) ou **pasta** (várias) |
| `-max-rows <n>` | teto por tabela, padrão **200**; `0` remove o teto |
| `-no-order` | dispensa o `ORDER BY 1` (mais rápido, ordem não garantida entre requisições) |

**Uma tabela vira um arquivo; várias viram uma pasta** com um `.dump` por tabela
mais um `00-INDICE.md` listando o que saiu de onde.

O formato é `INSERT` com identificadores em crase e valores escapados — dá para
reimportar num banco de teste e dá para fazer diff entre duas coletas:

```sql
-- blindsqli dump
-- origem:   https://alvo/unite/?email=FUZZ
-- tabela:   unite.usuario
-- colunas:  12
-- linhas:   5 extraída(s) de 5
--
-- user_id                      int
-- login                        varchar
INSERT INTO `unite`.`usuario` (`user_id`,`login`,…) VALUES ('1','unite.admin',…);
```

Quatro cuidados que o formato exige e que não são cosméticos:

1. **`NULL` não é string vazia.** `CONCAT_WS` pula `NULL` sem avisar, o que
   desalinharia todas as colunas seguintes da linha. Cada coluna entra
   embrulhada em `IFNULL(...)` com uma marca própria, e a marca vira `NULL` no
   arquivo.
2. **Coluna binária sai em `HEX()`.** Extrair `blob` byte a byte pela faixa ASCII
   devolveria lixo silencioso; hexadecimal é reversível.
3. **`GROUP_CONCAT` trunca em 1024 bytes** por padrão, e não dá para mudar isso
   por injeção booleana. Quando a lista de tabelas ou colunas chega perto do
   teto, a ferramenta **cai sozinha para enumeração item a item** — um dump com
   colunas faltando é pior que um dump que falhou, porque parece completo.
4. **`ORDER BY 1` por padrão.** Cada linha é uma requisição diferente com
   `LIMIT i,1`; sem ordem determinística o servidor pode devolver a mesma linha
   duas vezes e pular outra.

### Custo, e por que existe teto

Dump cego custa ~7 requisições por caractere. Uma linha de 60 caracteres são
~430 requisições; uma tabela de 200 linhas, ~86 mil. Por isso:

- `-max-rows` vale 200 por padrão — quem quer tudo pede `-max-rows 0`, de
  propósito e por escrito;
- `-maxreq` fecha um orçamento para a sessão inteira e a ferramenta para quando
  o atinge, em vez de varrer indefinidamente;
- `-c` limita as requisições em voo **no ponto do envio**, então a busca de
  comprimento de cada linha e a verificação final também respeitam o limite.

Quando o motor dispara o dump sozinho (regra `sqli-dump`), ele usa
`-max-rows 5 -maxreq 40000`: o objetivo automático é **provar leitura de dado**
com amostra, não exfiltrar a base. Extração completa é decisão de quem opera.

`-h` lista todas as flags. Com `-json`, emite NDJSON conforme `../EVENTOS.md`
(`finding` do tipo `sqli-boolean` com `cmds` pronto, `loot` por valor extraído).

## O detector não dá falso positivo por eco

O erro clássico de detecção booleana é marcar como vulnerável qualquer página que
**ecoe o parâmetro de volta**: `1=1` e `1=2` são textualmente diferentes, então o
corpo muda e a comparação ingênua comemora.

Aqui cada lado é confirmado com uma segunda condição de mesmo valor lógico e
mesmo comprimento:

| condição | esperado |
|---|---|
| `1=1` e `2>1` | corpos **idênticos** entre si |
| `1=2` e `2<1` | corpos **idênticos** entre si |
| verdadeiro × falso | corpos **diferentes** |

Se o parâmetro é ecoado, `1=1` e `2>1` produzem corpos diferentes e a sonda é
descartada com a mensagem explícita ("eco do parâmetro, não injeção"). Validado
na app4: positivo em `/unite/`, negativo em `/app/`, `/rs/` e `/ccp/`, que têm o
mesmo formulário e não são injetáveis.

## Desempenho

Busca binária em todas as posições ao mesmo tempo, com pool limitado por `-c`:

- comprimento: ~8 requisições (busca binária em [0, `-maxlen`])
- cada caractere: 7 requisições (busca binária em [0, `-charmax`])
- verificação final: 1 requisição

Medido na app4: `-fp` (4 valores, 38 caracteres) em **325 requisições / 1,7 s**;
lista de 48 bases de dados (2 strings longas) em **6.678 requisições / 18 s**,
com 0 falhas de rede.

Limites deliberados: `-maxreq` corta em orçamento fixo, `-delay` espaça por
worker, `-timeout` e `context` garantem que nada fica pendurado, e Ctrl+C
encerra pelo `signal.NotifyContext`.

## Integração com o motor

Duas regras, em cadeia, ambas de fase **exploit** — mandar `' OR 1=1` é executar
SQL de quem ataca, e o rail do `-mode enum` só é honesto se essa distinção for
respeitada:

| regra | acorda com | roda |
|---|---|---|
| `sqli-oraculo` | achado `http-form` de método GET | `blindsqli -u <url>?<campo>=FUZZ -detect -json` |
| `sqli-dump` | achado `sqli-boolean` | `blindsqli -u <url> -detect -dump -out <out>/loot/dump-<host> -max-rows 5 -maxreq 40000 -c 8 -json` |

A separação em duas regras é de propósito: quem roda o motor pode parar depois da
detecção. `sqli-boolean` sem `sqli-dump` no relatório significa, corretamente,
que a leitura de dado não foi demonstrada.

## Correções e limitações aprendidas em campo

### Cabeçalho `Host` (corrigido — ctf-03)

O `net/http` do Go **ignora** `Request.Header["Host"]`: o Host efetivo vem de
`Request.Host`. Até a ctf-03 o `blindsqli` setava só o header, então `-H "Host: alvo.lab"`
era silenciosamente descartado e a requisição saía com o Host do IP. Contra um nginx com
`server_name` isso devolve um **301 de redirect**, e o oráculo booleano media a página de
redirect (constante) em vez da aplicação — o `-detect` concluía "nenhuma injeção" com o SQLi
ali, ao lado. Corrigido: `-H "Host: ..."` agora vai para `req.Host`. Sempre que o alvo é
acessado por IP com vhost (o caso comum quando o `ctf-host` não sincronizou), passe
`-H "Host: <vhost>"`.

### `-detect` assume que pode substituir o valor inteiro (limitação — ctf-03)

As sondas do `-detect` trocam o valor por `x' OR 1=1-- -`. Quando a coluna injetável só
dispara com um **prefixo válido** (ex.: `destination=DXB'…`, onde `x'` já casa zero linhas e
o baseline vira vazio), o oráculo automático não separa verdadeiro de falso. Nesses casos,
meça o oráculo à mão e passe `-payload "DXB' AND ({C}) AND '1'='1" -true "<substr>"`.
Melhoria pendente: um `-prefix <valor>` que o `-detect` preserve antes da injeção.

### Só leitura (nota — ctf-03)

O `blindsqli` extrai; não escreve. Na ctf-03 o SQLi read-only virou **escrita arbitrária**
porque a conexão mysql2 aceitava **stacked queries** (`'; UPDATE ...-- -`) — e foi a escrita
que armou o sink de desserialização. Melhoria pendente: um `-stacked`/`-write` que teste a
capacidade de múltiplas instruções e ofereça um `UPDATE` guiado.
