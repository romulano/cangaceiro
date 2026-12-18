# gitdump — `.git` exposto no docroot vira código-fonte

Publicaram o site com `git clone` e o `.git/` foi junto. A partir daí o servidor
web entrega, como arquivo estático, **a árvore, o histórico, os autores e o
segredo que alguém apagou no commit seguinte** — que é justamente o que HEAD não
tem e por isso ninguém vê olhando o site.

Sem `git` instalado, sem smart HTTP, sem dependência externa. A ferramenta lê
`.git/index`, `refs/`+`packed-refs`+`HEAD` e o reflog de `logs/HEAD`, faz BFS
commit → árvore → blob, resolve objeto solto (zlib) e objeto empacotado
(`.idx` v2 + `.pack` com `OFS_DELTA`/`REF_DELTA`, por `Range`), e varre todo blob
de toda revisão atrás de credencial.

```bash
# o básico: árvore de HEAD em disco
gitdump -u http://alvo.lab/.git/ -o loot/git-alvo/

# o que interessa: TODO o histórico, incluindo o que nenhum ref alcança
gitdump -u https://app.exemplo.com -hist -rate 20 -max 5000 -o loot/git/

# para o motor consumir (NDJSON conforme EVENTOS.md)
gitdump -u https://app.exemplo.com -hist -json > git.ndjson

# repositório empacotado e sem objects/info/packs: dê o nome do pack
gitdump -u http://10.10.10.5/backup/.git/ -hist -pack pack-3d26c981f6d90f289744990692625d46f2b61649.pack

# só mineração de segredo, nada em disco, com sessão autenticada
gitdump -u https://portal.exemplo.com -seg -hist -H 'Cookie: PHPSESSID=8f2c…' -rate 10

# os metafiles vizinhos (cobertura parcial, declarada)
gitdump -u http://alvo.lab/ -dsstore -svn
```

## A prova

O nome de um objeto Git **É** o SHA-1 de `"<tipo> <tamanho>\0<conteúdo>"`. Nada é
emitido sem esse dígito bater com o endereço de onde o objeto veio:

```
prova    : objeto fa01e12e inflou em zlib, cabeçalho "<tipo> <tam>\0" válido e SHA-1 igual ao endereço
```

Isso é o que um alvo **não fabrica sozinho**. Uma página de erro devolvida com
200, um `index.html` de fallback de SPA ou um arquivo qualquer não inflam em
zlib; e, se inflassem, não teriam por acidente um SHA-1 igual ao próprio
endereço em que foram pedidos. **Status 200 não é prova.** Objeto que não
confere vira erro e entra na contagem de faltantes — nunca vira achado.

A prova fecha em cima: o resultado do dump é lido pelo `git` de verdade.

```console
$ git --git-dir=/tmp/loot-vuln show ce34ef23
commit ce34ef2307b6a2ad3b6e986472e3c9b9470d7a1f
Author: Bruno Sales <bruno@painel.interno>
Date:   Tue Mar 12 18:20:00 2024 -0300

    wip: chave de deploy

diff --git a/deploy/id_rsa b/deploy/id_rsa
new file mode 100644
--- /dev/null
+++ b/deploy/id_rsa
@@ -0,0 +1,5 @@
+-----BEGIN OPENSSH PRIVATE KEY-----
```

Esse commit não é apontado por ref nenhum: ele veio do reflog.

## Os três controles, todos antes do primeiro objeto

Sem controle, a ferramenta **para** e diz por quê — não "avisa e segue".

| controle | o que mede | falhou → |
|---|---|---|
| nonce de superfície | dois caminhos aleatórios que não podem existir (16 hex na raiz, `objects/xx/38 hex`) | qualquer 2xx = catch-all/SPA: PARA com `dotfile-superficie-nao-confiavel`, `oraculo:invalido` |
| forma dos metadados | `HEAD` tem de ser `ref: refs/…` ou 40 hex; `config` tem de ter `repositoryformatversion` | HTML aqui é o `index.html` da SPA: PARA |
| prova de zlib | o primeiro objeto tem de inflar, casar o cabeçalho e o SHA-1 | não confere: o objeto é recusado e contado como faltante |

E os dois desfechos negativos são **fatos diferentes**, com cobertura diferente:

- `HEAD` 404 **com o nonce também em 404** → o servidor não está mentindo, o
  arquivo é que não está lá. Cobertura `oraculo:valido`, `testados:1`.
- alvo que não respondeu (DNS, recusa, timeout) → `oraculo:cego`, `testados:0`.
  Nada foi medido, e "não achei" seria invenção.

## O que a saída diz

```
segredos (3)
  CRÍTICO app/config.php@8c3cca7e  atribuicao/database
          db_password = S3nh••••••2019   (linha 5)
          entrou por ana@painel.interno em 2024-03-11
          REMOVIDO em fa01e12e — HEAD está limpo, e por isso só o histórico entrega isto
```

Três coisas nessa tela importam:

- **`CRÍTICO` é o que sumiu de HEAD.** Segredo que ainda está em HEAD sai como
  `high`; o que foi removido depois sai como `crit`, porque é exatamente o que
  ninguém mais vê e todo mundo acha que resolveu.
- **quem introduziu e quando** vêm do commit, não de chute.
- **o valor sai mascarado no terminal** e íntegro só no `-o` e no `-json`:
  terminal vira captura de tela, e captura de tela vira segredo de terceiro num
  canal que não é o do programa.

Todo evento `cred` sai com `valid:false`. A ferramenta **nunca** autentica com o
que achou.

## De onde saem as sementes

| fonte | o que entrega | quando salva a máquina |
|---|---|---|
| `.git/index` (DIRC v2/v3/v4) | SHA-1 de todo arquivo rastreado + árvores da extensão `TREE` | `refs/` bloqueado e o índice aberto |
| `HEAD`, `refs/*`, `packed-refs`, `info/refs` | o que o repositório admite ter | sempre |
| `logs/HEAD` e `logs/refs/heads/*` | **commit não referenciado** — o que sobra de um `--amend` ou de um `reset --hard` | é onde mora o segredo apagado |
| `.idx` do packfile | todo SHA-1 dentro do pack, de graça | commit que sobreviveu ao `gc` |

Um commit que só o reflog alcança vira achado próprio
(`git-commit-nao-referenciado`, `med`). Commit que está no histórico de HEAD
**não** vira: já é alcançável por um ref, e marcá-lo seria falso positivo.

## Packfile

`objects/xx/…` respondendo 404 para tudo **não** quer dizer repositório vazio:
quer dizer empacotado. A ferramenta lê o `.idx` v2, resolve `OFS_DELTA` e
`REF_DELTA` com pilha (sem reinflar a base a cada nível), confere o CRC32 que o
próprio `.idx` guarda e usa `Range` para baixar só as faixas necessárias.

```
packfiles (1)
  pack-3d26c981f6d90f289744990692625d46f2b61649  15 objetos · CRC32 do .idx confere em 16/16 · 1 requisições ao .pack
```

Quando não há `objects/info/packs` e o nome do pack não foi descoberto, o
resultado não é silêncio: sai `git-repo-empacotado` dizendo *"0 de N objetos
soltos responderam; o índice e o packed-refs estão íntegros; o repositório
EXISTE e está EMPACOTADO"*, com os comandos para achar o nome e repetir com
`-pack`.

## O modo `-svn` é parcial, e o limite é declarado

Do Subversion 1.7 em diante os metadados moram em `.svn/wc.db`, que é SQLite —
e aqui não há dependência externa nem leitor de árvore-B. Então:

- o **conteúdo** é provado: `.svn/pristine/xx/<sha1>.svn-base` é endereçado por
  conteúdo, e só entra o que tem SHA-1 igual ao nome do arquivo;
- o **nome** não é afirmado. Medido contra um `wc.db` real, `local_relpath`,
  `parent_relpath` e `repos_path` saem colados no mesmo registro:
  `trunk/legado/README.txttrunk/legadotrunk/legado/README.txt`. Qualquer corte
  aí é chute, e **nome errado é pior que nome nenhum** — então sai o trecho cru,
  rotulado como trecho, e a cobertura ganha uma linha de `nao_testado`;
- no layout antigo (≤ 1.6) o `.svn/entries` é texto: dele saem nome **e** MD5, o
  `.svn/text-base/<nome>.svn-base` é conferido contra esse MD5, e aí o par
  nome↔conteúdo é provado.

## Eventos emitidos (`-json`)

| kind / ftype | sev | quando |
|---|---|---|
| `git-exposed` | `high` | `.git/` servido como estático e o controle passou |
| `git-segredo-historico` | `crit`/`high` | `crit` quando o segredo NÃO está em HEAD |
| `git-commit-nao-referenciado` | `med` | commit alcançado só por reflog/pack |
| `git-fonte-reconstruida` | `high` | árvore materializada em `-o` |
| `git-repo-empacotado` | `info` | índice íntegro, objeto solto em 404, pack sem nome |
| `git-dump-parcial` | `info` | nem todo objeto citado veio |
| `svn-exposto` / `svn-segredo` | `high` | `.svn/` com conteúdo provado |
| `dsstore-exposto` | `med` | `.DS_Store` decodificado |
| `dotfile-superficie-nao-confiavel` | `info` | o alvo responde 2xx para o nonce |
| `commit`, `user`, `cred`, `loot`, `http` | — | o dump em si; `cred` sempre `valid:false` |
| `cobertura` | — | `{alvo, testados, nao_testados, cegos[], motivo, oraculo}` |

`git-exposed` era um slug reservado no `EVENTOS.md` sem ninguém que o emitisse, e
o `ctfmotor/dotfiles.go` mandava *"baixe a árvore inteira"* sem ferramenta que
baixasse. Esta fecha os dois.

## Como isto foi validado

Laboratório em `labs/lab-prog-gitdump/`: **o mesmo repositório** (um `git init`
de verdade, com `git`) servido em quatro estados por um servidor estático de 91
linhas. Todos os números abaixo foram medidos nas execuções, não estimados.

| alvo | o que aconteceu | medido |
|---|---|---|
| `:13120` vulnerável | achou os 3 segredos, 2 deles ausentes de HEAD | 15/15 objetos (100%), 3 commits, 19 arquivos materializados, 60 requisições, 23,0 KB, 20,3 req/s, exit 0 |
| `:13123` mesmo repo depois do `git gc` | leu o packfile **do git**, com delta real, por `Range` | 15 objetos, 0 soltos, CRC32 do `.idx` confere em 16/16, **1** requisição ao `.pack` de 1740 bytes, 44 requisições no total, 7,8 KB |
| `:13121` **corrigido** (`location ~ /\.` → 404) | **nenhum** achado, nenhum `cred`, nada em disco | 3 requisições, `cobertura oraculo:valido testados:1`, exit 1 |
| `:13122` mentiroso (SPA devolve 200 para tudo) | PAROU no primeiro nonce | 2 requisições, 1 finding `info`, `oraculo:invalido`, nada baixado, exit 1 |
| host inexistente | `end` com `ok:false` + `err` | `oraculo:cego`, `testados:0`, exit 1 |
| `-max 4` | parou o BFS e disse isso | `NÃO TESTADO: -max 4 atingido`, `oraculo:cego` |
| `-seg` | mineração sem tocar o disco | 56 requisições, nenhum arquivo criado |
| `git --git-dir=<saida> …` | o `git` de verdade lê a reconstrução | `log --all` mostra os 2 commits referenciados; `show ce34ef23` abre o órfão — que, por definição, ref nenhum alcança |

Testes: **33 casos, `go test -race`, 2,5 s**, com servidor de mentira em
`httptest` — sem depender do binário `git`. Cobrem, entre outros:

| teste | o que ele impede |
|---|---|
| alvo corrigido → 0 findings | **falso positivo**, o pior defeito da casa |
| alvo que responde 200 para tudo → PARA | dump de mil `index.html` |
| objeto com SHA-1 errado / que não infla | 200 virando achado |
| corpus de 18 linhas que *parecem* credencial | `getenv("DB_PASSWORD")`, `process.env.API_KEY`, `vault:secret/…`, `your-password-here`, `.env.example` inteiro |
| índice v2 **e** v4 do mesmo conteúdo | a v4 comprime o caminho contra o anterior; um parser de v2 produz caminhos *quase* certos |
| pack com `OFS_DELTA` + `REF_DELTA` + CRC | delta aplicado errado que "quase" funciona |
| `.pack` corrompido em 1 byte | pack devolvendo lixo como objeto |
| single-flight do `Range` | o pool pedindo o mesmo pedaço N vezes ao alvo |
| três 429 seguidos | insistir contra quem pediu para parar |

Dois defeitos foram encontrados **pelos próprios testes e pelo laboratório**, e
corrigidos: o detector marcava `$db_password = getenv("DB_PASSWORD");` como
credencial (o valor era lido até a primeira aspa e virava `getenv(`), e o modo
`Range` pedia o mesmo pedaço do `.pack` uma vez por goroutine — 8 requisições
para um pack de 1740 bytes viraram 1.

## O que a ferramenta NÃO faz

- **Não descobre onde o `.git` está.** Ela testa o prefixo que você deu. Um
  `/app/.git/`, `/old/.git/` ou `/backup/.git/` continua de pé — quem procura
  isso é o `dirfuzz`. Toda parada por controle termina dizendo isso.
- **Não usa `git`** e não fala smart HTTP. Quando o alvo oferece
  `info/refs?service=git-upload-pack`, ela avisa e manda usar `git clone`: mil
  requisições contra terceiro para reconstruir o que um clone traz completo é
  gasto de banda alheia.
- **Não segue `alternates` nem submódulo.** Os dois são listados e declarados;
  seguir sairia do prefixo autorizado por conta própria.
- **Não decifra** blob de `git-crypt`/PGP nem baixa objeto de Git LFS: declara
  que são cifrados / que são ponteiros. O arquivo real do LFS não está no
  repositório.
- **Não afirma o caminho de arquivo do `.svn` moderno** (seção acima).
- **Não autentica** com nenhuma credencial encontrada. `valid:false` sempre.
- **Não inventa objeto faltante.** Pai citado e não obtido vira
  `parent:<sha>` na lista de cegos e uma frase dizendo que a mineração é
  incompleta sobre um intervalo desconhecido do histórico.
- **O detector de segredo não é um cofre de regras.** Ele não filtra linha
  comentada — `#DB_PASS=senha-real` num `.env` é vazamento de verdade, e
  filtrar comentário perderia o achado; a contrapartida é que uma senha de
  exemplo dentro de comentário pode aparecer. E "nenhum segredo" sai escrito
  como *"as regras deste detector não casaram nos N blobs varridos"*, que é o
  que de fato foi medido.
- **`-dsstore` não foi validado contra um `.DS_Store` real.** O decodificador do
  allocator Buddy está escrito e é exercitado só pelo caminho de erro (arquivo
  ausente/ilegível); não há macOS neste laboratório para produzir o arquivo. Use
  com desconfiança e confira os nomes na mão.
- **`.svn/entries` só foi validado contra um arquivo sintético** montado no
  teste, não contra uma working copy 1.6 de verdade. O `wc.db`, esse sim, é um
  SQLite real gerado no laboratório.

## Freio e cuidado de escopo

Um dump de `.git` são **milhares de requisições** contra servidor de terceiro.

- `-rate` nasce em 20 req/s e 20 é **teto**, recusado na linha de comando.
  Medido: 20,3 req/s em 60 requisições (a primeira não espera a vaga; em corrida
  longa converge para 20).
- Só `GET` e `HEAD`. Qualquer outro método é recusado no cliente.
- Três respostas `429`/`503` seguidas **encerram** a corrida, e isso vira linha
  de cobertura: *rate limit é ausência de teste, não ausência de vulnerabilidade*.
  `Retry-After` é obedecido.
- `-max` limita objetos baixados por execução (padrão 5000); o modo `-svn` tem
  teto próprio de 200 pristines.
- Redirecionar para outro host não é seguido: sair do escopo autorizado por
  conta própria não é decisão da ferramenta.
- `Ctrl-C` cancela e relata o que já veio e o que ficou por testar.

### Certificado que não valida não para a corrida

`-k` continua existindo para quem já sabe que vai precisar, mas não é mais
obrigatório: quando o handshake falha **por certificado**, a ferramenta refaz a
requisição sem validar e **anuncia** — no stderr, num evento `log` do NDJSON e
na linha `tls :` do relatório.

O caso que criou a regra, em 2026-08-27: `https://200.19.221.154/uploadfile/.git/`
respondia `200` no `HEAD`, com o repositório inteiro no docroot, e a corrida
morria em *"CONTROLE FALHOU: o alvo não respondeu ao nonce de calibração"*. O
alvo tinha respondido; o certificado é um Let's Encrypt legítimo para
`sc.hml.mobile.egsys.com.br` e o acesso era pelo IP, que não está nas SANs.
Erro de certificado é detalhe do **nosso** transporte e não pode virar veredito
sobre o alvo — nem, pior, um veredito que culpa o alvo.

Só erro de certificado derruba a validação. Recusa de conexão, DNS e timeout
continuam sendo "o alvo não respondeu", e a segunda tentativa espera vaga no
mesmo limitador: a queda não gera requisição fora do teto de `-rate`.

## O laboratório

```bash
docker compose -f labs/lab-prog-gitdump/docker-compose.yml up -d --build

gitdump -u http://127.0.0.1:13120/ -hist -svn -o /tmp/loot-vuln   # acha
gitdump -u http://127.0.0.1:13123/ -hist                          # o mesmo repo empacotado
gitdump -u http://127.0.0.1:13121/ -hist                          # corrigido: não acha
gitdump -u http://127.0.0.1:13122/ -hist                          # mentiroso: PARA

docker compose -f labs/lab-prog-gitdump/docker-compose.yml down
```

Marca, pessoas e dados são fictícios; a chave privada é texto de mentira. A
vulnerabilidade e a exploração são reais: o repositório é construído com `git`
de verdade, o segredo entra num commit e sai no seguinte, e o `reset --hard`
deixa para trás um commit que só o reflog alcança.
