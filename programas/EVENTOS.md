# EVENTOS.md — contrato NDJSON entre as ferramentas e o motor

Este arquivo é o **contrato de dados** do repositório. As ferramentas de `programas/`
o implementam; o motor (`programas/ctfmotor/`) o consome. Alterar este arquivo obriga a
revisar as duas pontas.

## Regra de ouro

`-json` **acrescenta**, nunca substitui. Sem a flag, cada ferramenta imprime exatamente o
que sempre imprimiu — a saída de texto é a interface humana e continua sendo o padrão.
Com `-json`, a saída legível some do **stdout** (para o stream ficar parseável) e o
progresso continua indo para o **stderr**. As flags de arquivo já existentes (`-o`, `-oJ`,
`-oG`, `-oA`) não são afetadas.

Consequência prática: toda ferramenta é usável sozinha, do jeito de sempre, e o motor não
precisa de parser de texto frágil.

## Formato

**NDJSON**: um objeto JSON por linha em `stdout`, terminado em `\n`, sem indentação, escrito
**à medida que o resultado aparece** (streaming, não acumulado no fim). O motor consome
incrementalmente, então uma varredura longa já entrega fatos antes de terminar, e um
processo morto por timeout ainda deixa aproveitável tudo que emitiu.

Cada linha tem um campo discriminador `kind`. Campos desconhecidos pelo consumidor são
ignorados — dá para acrescentar campo novo sem quebrar o motor.

```
{"kind":"begin","tool":"portscan","v":1,"argv":["-p-","172.20.11.138"],"start":"2026-07-26T18:40:00Z"}
{"kind":"port","tool":"portscan","host":"172.20.11.138","port":80,"proto":"tcp","state":"open","service":"http"}
{"kind":"port","tool":"portscan","host":"172.20.11.138","port":445,"proto":"tcp","state":"open","service":"microsoft-ds"}
{"kind":"end","tool":"portscan","ok":true,"count":2,"dur_ms":41230}
```

Obrigatório em toda linha: `kind` e `tool`. A primeira linha é sempre `begin`; a última é
sempre `end`, inclusive quando houve erro (`"ok":false` + `"err"`). O `end` é o que permite
ao motor distinguir *"a ferramenta terminou e não achou nada"* de *"a ferramenta morreu no
meio"* — a distinção importa, porque a primeira é um fato e a segunda é uma pendência.

Erro fatal antes do trabalho começar: emita `begin`, depois `end` com `ok:false` e `err`, e
saia com status ≠ 0. `-h` e erro de uso continuam em texto puro no stderr, sem NDJSON.

## Vocabulário de eventos

Campos marcados com `?` são opcionais. Omita o que não souber — **nunca invente valor**, e
nunca preencha com `""`/`0` para "não sei": o motor trata ausência como desconhecido e um
zero falso vira fato errado propagado.

### Controle

| kind | campos | quem emite |
|---|---|---|
| `begin` | `tool`, `v` (=1), `argv` []string, `start` RFC3339 | todas |
| `end` | `tool`, `ok` bool, `count` int, `dur_ms` int, `err`? | todas |
| `log` | `msg`, `lvl`? (`info`\|`warn`\|`error`) | todas (opcional) |

`count` é quantos eventos de resultado (não-controle) foram emitidos.

### Rede e host

| kind | campos |
|---|---|
| `port` | `host`, `port` int, `proto` (`tcp`\|`udp`), `state` (`open`\|`filtered`\|`closed`), `service`?, `banner`? |
| `host` | `ip`, `name`?, `domain`?, `os`?, `netbios`?, `signing`? bool, `dc`? bool, `source` |
| `dns` | `name`, `type` (`A`\|`AAAA`\|`CNAME`\|`NS`\|`MX`\|`TXT`\|`SRV`\|`PTR`\|`SOA`), `value`, `ttl`? int |
| `share` | `host`, `name`, `perms`?, `comment`? |

### HTTP

| kind | campos |
|---|---|
| `http` | `url`, `status` int, `len` int, `words`? int, `lines`? int, `method`?, `redirect`?, `ctype`?, `title`?, `sim`?, `ms`? int |
| `vhost` | `ip`, `vhost`, `status` int, `len` int, `words`? int, `lines`? int, `title`?, `server`?, `sim`?, `ms`? int |

**`title`, `sim` e `ms` são o que permite separar achado de ruído**, e por isso toda
ferramenta de fuzz deve emiti-los:

- `title`: o `<title>` da resposta, com espaços normalizados, vazio quando não há
  HTML. **É o critério primário da triagem**, à frente do `sim`, e a razão é
  medida. Numa página curta o gabarito compartilhado (nav, cabeçalho, rodapé)
  domina a impressão digital e o conteúdo próprio quase não move os bits: contra
  o `labs/lab-a-web`, a página real `/sobre` ficou a **4 bits** da resposta de
  erro — exatamente a distância que duas respostas de erro têm entre si. Nenhum
  raio separa as duas coisas, porque o sinal não está no SimHash. O título, sim:
  é literal, idêntico em toda resposta de erro e diferente em cada página real.
  Omitir `title` faz o motor cair no critério mais fraco e **descartar achado
  real** — foram 3 de 5 na primeira passada do lab A.
- `sim`: SimHash de 64 bits do corpo, 16 dígitos hexadecimais em caixa baixa
  (ex. `"3f2a91c40b7e5d08"`). Diferente de sha1/md5, ele **muda pouco quando o
  conteúdo muda pouco** — é o que identifica um 404 falso que ecoa o caminho
  pedido e por isso tem tamanho diferente a cada requisição. O algoritmo é o de
  `ctfmotor/simhash.go`, copiado idêntico em cada ferramenta; as cópias precisam
  produzir o mesmo valor, senão o agrupamento do motor cala.
- `ms`: duração da requisição em milissegundos. Latência fora da distribuição
  costuma marcar o caminho que bate em banco ou back-end, em vez do erro estático.

### Identidade e segredo

| kind | campos |
|---|---|
| `user` | `user`, `domain`?, `source`, `valid`? bool, `state`? (`enabled`\|`disabled`\|`asrep`\|`expired`) |
| `entry` | `dn`, `attrs` objeto `string -> []string` (LDAP e afins) |
| `cred` | `user`, `secret`, `type` (`password`\|`nthash`\|`lmhash`\|`ticket`\|`key`), `domain`?, `service`?, `target`?, `valid` bool, `admin`? bool |
| `hash` | `value`, `type`?, `user`?, `source` |
| `cracked` | `value` (o hash), `plain`, `type`?, `user`? |

`cred` só sai com `valid:true` quando a autenticação foi **efetivamente aceita** pelo alvo.
Tentativa que falhou não vira evento — vira ruído.

### Achado e coleta

| kind | campos |
|---|---|
| `finding` | `ftype` (slug estável, ex `redis-unauth`), `sev` (`info`\|`low`\|`med`\|`high`\|`crit`), `title`, `detail`?, `url`?, `host`?, `port`? int, `cmds`? []string, `alvo`?, `valor`? |
| `loot` | `path`? , `key`?, `preview`?, `bytes`? int |
| `session` | `id`, `remote`, `local`?, `log`? (caminho do log da sessão) |

### Canal do motor (`-eventos`)

Este é o único stream que o **motor** publica sobre si mesmo, e ele existe
independentemente de IA: um consumidor que hoje lê o stdout do `ctfmotor` com
expressão regular (é o caso do `visual-web`) passa a ter contrato.

Arquivo NDJSON append-only em `<out>/eventos.ndjson`, com `seq` incremental e
`schema`. O `seq` é o que permite retomar (`analista observar -desde 12`) —
transporte que não deixa retomar perde a corrida inteira quando o consumidor
cai. O `-eventos-webhook` espelha cada linha por POST, mas o arquivo continua
sendo a verdade: o espelho pode falhar sem consequência.

| kind | campos |
|---|---|
| `inicio` | `versao`, `modo`, `alvos`, `saida`, `orcamento`, `ia`, `ia_executar`, `ia_observar`, `ia_instrucao` |
| `acao.despachada` | `onda`, `regra`, `solicitante` (`CTFMOTOR`\|`IA`), `fase`, `ferramenta`, `alvo`, `cmd`, `argv`, `porque`, `espera`, `ordem`, `sig` |
| `acao.terminada` | `onda`, `regra`, `solicitante`, `ferramenta`, `cmd`, `sig`, `status`, `detalhe`, `fatos`, `eventos`, `dur_ms`, `log`, `linhas`, `ndjson`, `mudo` |
| `achado` | `ftype`, `sev`, `title`, `detail`, `url`, `host`, `port`, `regra`, `alvo`, `cmds` |
| `onda` | `onda`, `execucoes`, `fatos`, `base` |
| `orcamento` | `gasto_pct`, `gasto`, `restante`, `extensoes` |
| `orcamento.estendido` | `por`, `novo_total`, `extensao`, `porque` |
| `orcamento.recusado` | `pedido`, `motivo` |
| `pontofixo` | `onda`, `dormentes` |
| `emperrou` | `execucoes_sem_fato` |
| `ia.fila` | `lidas`, `aceitas`, `vetos` |
| `ia.veto` | `alvo`, `regra`, `ferramenta`, `porque` |
| `acao.vetada` | `regra`, `ferramenta`, `alvo`, `cmd`, `porque`, `solicitante` |
| `fim` | `ok`, `motivo`, `base` |

`mudo` (em `acao.terminada`) é `true` quando `linhas > 0` e `ndjson == 0`: a
ferramenta rodou, escreveu e não virou fato. Esse texto é descartado hoje, e é o
insumo mais barato que o canal oferece a quem observa.

`orcamento` sai UMA vez por marca (50%, 80%) e vem de um relógio próprio, não do
laço de despacho — o laço só gira quando uma ação termina, e o aviso precisa
sair justamente quando a corrida está parada esperando.

### Fila de entrada (`-ia-fila`)

O caminho de volta: NDJSON append-only que o motor lê **no replanejamento** e
mescla na fila normal — mesmo `Guard`, mesmo dedup por assinatura, mesma
ordenação. Uma ação por linha:

```json
{"origem":"ia","ferramenta":"authzprobe","args":["-u","..."],"alvo":"...",
 "porque":"o achado 3 sugere IDOR","espera":"...","ttl":"10m"}
{"origem":"ia","orcamento":"15m","porque":"o dirfuzz não terminou e é o que fecha a prova"}
{"origem":"ia","vetar":{"alvo":"104.21.92.81","porque":"borda da Cloudflare: portscan aqui mede o CDN"}}
```

A ação da IA entra **na frente** das ações das regras, e o teto de `-max-rounds`
não a descarta: o teto existe contra regra girando em falso, e a IA pedindo
trabalho novo não é isso. O prazo (`-budget`) continua valendo para todos.

A linha com `vetar` é uma ordem de **parada**: o motor deixa de despachar tudo
que casar com o alcance, inclusive o que uma regra dele decidiu. Os campos
`alvo`, `regra` e `ferramenta` combinam por E, ao menos um é obrigatório, e o
alvo casa por conteúdo (em `alvo` ou dentro dos argumentos). `porque` é
obrigatório e vai para a trilha. Veto não passa pelo `Guard` — não há o que
conferir em NÃO fazer algo — e vale mesmo sem `-ia-executar`, que é o gate de
agir sobre o alvo. Cada ação derrubada vira um `acao.vetada`.

A linha com `orcamento` é o pedido de mais tempo, e ela é lida pelo RELÓGIO, não
pelo laço, pelo mesmo motivo do evento de orçamento: ela chega quando a corrida
está parada, e atendê-la tarde é o mesmo que negá-la — depois do prazo o
contexto já morreu, e estender não ressuscita as ações em voo.

A fila só é lida com `-ia-executar`. Sem esse gate o motor publica os eventos e
ignora a fila: o observador continua opinando na trilha, e nada roda.

### Modo IA (`analista`)

Estes `kind` vêm de uma IA, não de uma medição — e o consumidor precisa
saber a diferença. Um `finding` afirma o que a ferramenta observou; um `veredito`
afirma o que um modelo achou do que a ferramenta observou. O motor os grava na
trilha marcados como tal (`ia-veredito`, `ia-recusa`, `ia-teste`), e nunca os
converte em `finding`: promover opinião a fato é exatamente o que este contrato
existe para impedir.

| kind | campos |
|---|---|
| `veredito` | `status` (`confirmado`\|`provavel`\|`duvidoso`\|`falso-positivo`), `confianca` 0–1, `porque`, `impacto`?, `sev`?, `cwe`?, `cvss`?, `faltam`? []string, `controle_negativo`?, `proximos`? [], `segredo`? {`onde`,`o_que_abre`,`validado`}, `backend`, `modelo`?, `dur_ms` |
| `sugestao` | `ferramenta`, `args` []string, `alvo`?, `porque`, `espera`?, `prioridade`? int, `backend`, `modelo`? |
| `teste` | `titulo`, `hipotese`, `classe`, `como`, `cmd`? []string, `manual`?, `confirma_se`, `controle_negativo`?, `risco`, `recusado`?, `backend` |
| `veto` | `alvo`?, `regra`?, `ferramenta`?, `porque`, `backend`, `modelo`? — ordem de PARADA; ao menos um dos três primeiros vem preenchido |
| `recusa` | `ferramenta`, `args` []string, `motivo` |

O `segredo` do `veredito` só aparece quando o achado julgado É um segredo — token
em arquivo JS, chave de API, par usuário+senha — e ele carrega a medição, não a
string: `onde` (a URL ou o arquivo COM a linha ou o trecho), `o_que_abre` (qual
serviço, qual escopo, que dado) e `validado`, que é fechado em
`validado` | `nao-validado` | `nao-verificavel`.

Ele existe porque a maior parte dos tokens de um bundle de front-end é pública
por projeto e está ali de propósito — a anon key do Supabase, a `pk_` do Stripe,
o DSN do Sentry — e chamá-los de críticos é o relatório que o triador desmente em
trinta segundos, levando junto a credibilidade dos outros achados. O inverso é
igualmente verdadeiro: a MESMA anon key entrega a base inteira sem Row Level
Security. A chave não tem severidade; quem tem é o que ela abre. Por isso o
analista rebaixa sozinho o que não estiver medido — sem `validado: "validado"`, o
`sev` não passa de `low` e o `status` não chega a `confirmado`, com o
rebaixamento dito em `porque`.

`recusa` é o mais importante dos quatro: é o registro de que a IA pediu algo que
os trilhos não deixaram passar — ferramenta fora da lista branca, comando
destrutivo, alvo fora do escopo. Sem ele, uma proposta barrada some, e o
relatório deixa de registrar que o modelo tentou sair do trilho. Taxa acima do
teto NÃO gera `recusa`: ela é baixada ao teto e a ação segue, porque a proposta
continua boa, só rápida demais.

O motor GUARDA o `cmds` e o republica: os comandos aparecem numa seção *Comandos
prontos* da trilha de decisão e no `motor-fatos.json`. Quem emite deve escrever a
linha COMPLETA, com chave, token e caminho por extenso — placeholder do tipo
`$KEY` obriga quem lê a garimpar o valor em outro arquivo, que é exatamente o
passo manual que o campo existe para eliminar.

`valor` é o SEGREDO por extenso quando o achado é de segredo (`ghdork`, `web-loot`), em
campo próprio e não só dentro do `detail`. A diferença não é de conveniência: o analista
decide se a credencial é secreta por formato olhando **só campo estrutural**, porque
`detail`, `title` e `url` carregam texto que veio do ALVO — uma marca de segredo escrita
num comentário de bundle não pode valer como prova. Segredo que só existe na frase não é
lido por máquina nenhuma.

O `path` do `loot` é o arquivo local quando a ferramenta grava o que leu (o
`-out` do supaprobe); nesse caso a origem remota vai em `url`. Sem gravação, o
`path` continua sendo a URL.

`cmds` e `alvo` existem para o achado ser ACIONÁVEL por máquina, não só legível.
O `privesc` já mandava o comando de escalada dentro do `detail` ("comando(s): …"),
e isso basta para um humano ler o relatório — mas obrigaria quem quisesse
executá-lo a fazer parser de texto sobre a saída da própria ferramenta, que é
frágil por construção. `cmds` é a mesma informação estruturada; `alvo` é o objeto
concreto do achado (o caminho do binário, o arquivo, o nome do grupo), que é
sobre o que uma ação automática precisa agir. O `detail` continua trazendo os
comandos em texto: nenhum consumidor antigo quebra.

`ftype` é o que o motor casa em regra; `title` é para humano. Slug novo é livre, mas
mantenha o já usado (`redis-unauth`, `ldap-anon`, `smb-null`, `axfr`, `ssrf-internal-port`,
`dirlisting`, `git-exposed`).

Slugs da cadeia web de injeção (probe e blindsqli), acrescentados em 2026-07-28:

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `http-form` | `info` | http-probe | nome do campo de texto candidato | acorda a sondagem de injeção; `detail` traz `metodo=GET action=… campos=a,b` |
| `sqli-boolean` | `crit` | blindsqli | o template de payload que funcionou | injeção cega confirmada por oráculo; `cmds` traz a linha pronta de extração |
| `sqli-dump` | `crit` | blindsqli | o caminho do dump (arquivo ou pasta) | dado efetivamente extraído; cada tabela também emite um `loot` com `path` e `bytes` |
| `source-exposed` | `high` | http-probe | a extensão predominante | listagem de diretório servindo **código/SQL/documentação**, não só estáticos |

`http-form` é `info` de propósito: formulário é superfície, não defeito. Quem
promove a severidade é o `sqli-boolean` que vier depois dele. A separação
importa porque o motor precisa da superfície mesmo quando a sondagem dá
negativo — um formulário testado e limpo é fato, e fato negativo evita que a
próxima onda o teste de novo.

`sqli-dump` é separado de `sqli-boolean` pelo mesmo motivo que separa achado de
prova: o primeiro diz que a injeção existe, o segundo diz o que ela alcançou. Um
relatório com `sqli-boolean` e sem `sqli-dump` está dizendo, corretamente, que a
leitura de dado não foi demonstrada.

`source-exposed` existe separado de `dirlisting` porque a ação que cada um pede
é diferente: listagem de estáticos se anota, listagem de `.php`/`.sql`/`.md` se
**baixa inteira** antes que o alvo suma. Na app4 o mesmo diretório aberto trazia
`bootstrap.php`, sete migrations e a documentação interna do produto — tratar
isso como `dirlisting low` foi o que fez o motor passar reto pelo achado mais
grave da máquina.

Slugs acrescentados pela **trainer-03** (Pharmacy), em 2026-07-28:

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `rest-id-exposto` | `med`/`high` | motor:rest-id | o substantivo do recurso (`users`, `api/users`) | rota `/recurso/1` que devolve objeto JSON sem autenticação; `high` quando o corpo traz campo sensível (senha, hash, `otp_secret`, token) |
| `privesc-sudo-curinga` | `high`/`crit` | privesc | o script alcançado pela regra | regra de sudo com argumento fixo e `*` no fim: argv sob controle do usuário entrando em programa que roda como root. `Var` carrega o interpretador |
| `privesc-sudo-argfixo` | `med` | privesc | o script ou o binário | mesma forma, **sem** curinga: nada é controlado, mas o alvo pode ser gravável |
| `privesc-sudo-curinga-sem-sink` | `med` | privesc | o script | curinga confirmado e nenhum sink do catálogo casou — o script precisa de leitura humana |
| `privesc-sudo-curinga-ilegivel` | `med` | privesc | o script | curinga confirmado e o script não pôde ser lido |
| `privesc-gitpython-multioptions` | `crit` | privesc | o script | argv chega a `Repo.clone_from(multi_options=…)`; `detail` traz a mitigação da 3.1.30+ e o bypass por `--template` |
| `privesc-git-clone-argv` | `high` | privesc | o script | mesmo mecanismo sem GitPython: `git clone` montado com opção vinda do argv |
| `privesc-script-shell-argv` | `crit` | privesc | o script | `os.system`/`shell=True` concatenando argv |
| `privesc-script-eval-argv` | `crit` | privesc | o script | `eval`/`exec` sobre argv |
| `privesc-script-desserializacao` | `crit` | privesc | o script | `pickle.loads`/`yaml.load` sobre arquivo escolhido pelo argv |
| `privesc-script-extracao` | `high` | privesc | o script | `extractall`/`unpack_archive` sobre arquivo do argv (traversal de tar/zip) |

`rest-id-exposto` tem duas severidades porque o vazamento e a **consequência** do
vazamento são coisas distintas: `/products/1` devolvendo um produto é superfície;
`/users/1` devolvendo `otp_secret` é a máquina inteira. O que decide é o campo, e
por isso a checagem é sobre as CHAVES do corpo, não sobre o status.

O `detail` do `rest-id-exposto` sempre diz se a **coleção** (`/users`) respondeu
404. Essa diferença é o que explica por que o `dirfuzz` não acha a rota, e sem
ela o achado parece uma falha da wordlist em vez de um limite estrutural dela.

Os `privesc-*` desta leva compartilham uma regra de leitura: o `Var` do achado carrega o
**interpretador** e o `Alvo` carrega o **script**. Concatenar os dois é o que produz a
invocação que o sudoers aceita (`sudo /usr/bin/python3 /opt/deploy.py`). Consumidor que
usar só o `Alvo` monta um comando que o sudo recusa — foi exatamente esse o defeito que o
lab-pharmacy pegou na primeira versão do vetor.

O `log` no `session` (emitido pelo revlistener) é o caminho do arquivo onde a saída da
shell é gravada. É o que deixa o motor **colher** o que rodou na sessão: ao receber uma
shell, ele lê esse arquivo atrás do NDJSON de um `privesc` entregue automaticamente.

Slugs acrescentados pela **trainer-04** (Discovery), em 2026-07-28:

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `config-exposto` | `high`/`crit` | motor:dotfile | o caminho relativo (`.env.internal`, `.git/config`) | arquivo de configuração servido sem autenticação; `crit` quando o corpo traz chave sensível em texto puro. As credenciais pareadas saem ao lado como eventos `cred` |
| `dotfile-superficie-nao-confiavel` | `info` | motor:dotfile | — | o alvo respondeu 200 ao caminho de calibração: a sonda se suspende em vez de despejar falso positivo |
| `mongo-auth-exigida` | `med` | mongoprobe | — | a porta 27017 está alcançável e o handshake completa, mas todo comando exige credencial. **Não** é `mongo-unauth` |

`mongo-auth-exigida` nasceu de um falso positivo: o `mongoprobe` emitia
`mongo-unauth sev=high` logo depois do handshake, e o Mongo **com** autenticação
também completa o handshake — só recusa no primeiro comando. Todo Mongo
autenticado do mundo virava achado grave. O oráculo agora é o comando
administrativo ter FUNCIONADO sem credencial; quando ele é recusado, o fato é
outro e tem slug próprio. A distinção importa para quem lê o relatório: um pede
dump imediato, o outro pede procurar a credencial em `config-exposto`.

`config-exposto` existe separado de `git-exposed` porque a ação é diferente: um
`.git/` pede clonar a árvore e ler o histórico; um `.env` pede **usar a
credencial agora**, e é por isso que o evento vem acompanhado de `cred` já
pareado (`MONGO_PRIV_USER` + `MONGO_PRIV_PASS` → um par utilizável). Sem o
pareamento o achado morre no relatório: o `replay-mongo` casa em credencial, não
em texto de `detail`.

O par `crit`/`info` é o mesmo desenho da triagem estatística: quando não há
oráculo negativo, o correto é dizer que não há, não inventar achado. Na 340 e no
`labs/lab-a-web` um alvo que responde 200 a tudo transformaria os vinte caminhos
da lista em vinte vazamentos imaginários.

Slugs de escalada e enriquecimento (privesc e cvecheck): `privesc-sudo`, `privesc-suid`,
`privesc-suid-custom`, `privesc-cap`, `privesc-group`, `privesc-writable`, `privesc-cron`,
`privesc-path`, `privesc-sshkey`, `privesc-shadow`, `privesc-kernel`, `privesc-sudo-env`,
`privesc-sudo-escrevivel`, `privesc-sudo-dir-escrevivel`; `cve-kev` (CVE de
exploração confirmada no CISA KEV), `cve-nvd` (candidato do NVD, sem confirmação); `shell`
(reverse shell capturada).

Do veredito de CVE (`cveexploit`): `cve-confirmada` (`crit`) e `cve-indicio` (`med`), com
`alvo` = o identificador da CVE. Os dois existem porque `cve-kev` é **suspeita**: o KEV não
carrega faixa de versão, e um banner `Apache/2.4.58` casa com uma CVE de 2.4.48. O slug só
muda quando a resposta do ALVO sustenta a exploração — `cve-confirmada` traz a evidência
literal no `detail`, os `cmds` para reproduzir e o conteúdo lido em eventos `loot` ao lado.
`cve-indicio` é o meio-termo honesto: a resposta mudou de um jeito compatível, e o `detail`
diz o que falta para provar. Checagem que não sustenta nada **não** emite achado — sai como
`log`, porque descartar uma suspeita é resultado e não achado.

`privesc-sudo-env` é o único achado com DOIS objetos: `alvo` é o comando que o
sudo permite e `var` é a variável de ambiente que ele preserva (`LD_PRELOAD`,
`BASH_ENV`, `PYTHONPATH`…). Os dois em campos separados, e não concatenados no
`alvo`, porque quem age precisa de cada um por si.

Da escalada executada (`privesc -escalar`): `privesc-root` e `privesc-auto-falhou`.

`privesc-root` é o único slug que afirma um resultado, e não uma possibilidade —
por isso ele só sai depois de verificação independente no alvo (arquivo setuid,
dono uid 0, e `id -u` devolvendo 0). Quem consumir esse evento pode tratá-lo como
fato consumado; `privesc-sudo` e afins continuam sendo hipóteses ranqueadas. O
`detail` traz o vetor usado, o comando literal e o caminho da shell SUID que
ficou no alvo, com o `rm` de limpeza — escalada que não diz o que deixou para
trás vira sujeira que ninguém sabe remover.

Slugs da capability de DAC (`privesc`), acrescentados em 2026-07-28:

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `privesc-leitura-root` | `high` | privesc | o binário com a capability | leitura arbitrária de arquivo por `cap_dac_override`/`cap_dac_read_search` num interpretador. **Não é root**: o uid não muda, e o `detail` diz isso |
| `loot-root` | `crit` | privesc | o caminho lido | conteúdo que só root leria (`/root/*.txt`, `/etc/shadow`), obtido pela capability |

A separação existe porque as duas coisas são diferentes e o relatório precisa
distinguir: `privesc-root` afirma **uid 0**; `privesc-leitura-root` afirma
**acesso ao arquivo**. Confundir as duas foi o erro que a Lab-A expôs — lá não
havia caminho para uid 0, e a flag estava em `/root` a um `gdb` de distância.

Slugs do acesso por credencial de SSH (`sshcred`), acrescentados em 2026-07-28:

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `ssh-acesso` | `crit` | sshcred | o usuário que autenticou | o par usuário+senha foi ACEITO pela porta 22; `cmds` traz a linha de `ssh` para repetir à mão |
| `flag` | `crit` | sshcred | a flag literal | `flag{…}` lido no alvo (user.txt ou saída de `-cmd`) |

O `cred` do `sshcred` sai com `service: "ssh"`, `valid: true` e `admin` quando o
`id` devolve uid 0. É o `service` que fecha o ciclo: uma senha achada no loot ao
lado de `ssh user@host` (o web-loot reconhece `sshpass -p '…' ssh user@host`) já
nasce com `service: "ssh"`, e é isso que autoriza a regra `ssh-cred` do motor a
agir sobre a porta 22 — que é negada para todas as outras ações.

Tentativa recusada **não** emite `cred`, por regra geral deste contrato: sai
`end` com `ok:false`. A ausência do fato é o fato.

## Implementação nas ferramentas

As 12 ferramentas fazem parsing de argumentos à mão (não usam o pacote `flag`), então
`-json` entra no mesmo `switch`/laço de parsing que as outras flags de cada uma.

Padrão sugerido — um emissor único por ferramenta, com mutex, porque as goroutines do worker
pool escrevem concorrentemente:

```go
type ev map[string]any

var (
	jsonOut bool
	jsonMu  sync.Mutex
	jsonEnc *json.Encoder
	jsonN   int
)

func emit(kind string, fields ev) {
	if !jsonOut {
		return
	}
	fields["kind"] = kind
	fields["tool"] = toolName
	jsonMu.Lock()
	defer jsonMu.Unlock()
	if kind != "begin" && kind != "end" && kind != "log" {
		jsonN++
	}
	jsonEnc.Encode(fields) // Encoder já escreve o \n
}
```

`jsonEnc` sobre um `bufio.Writer` com `Flush()` a cada emissão (ou `os.Stdout` direto): o
motor lê linha a linha, então **buffer sem flush trava a alimentação de fatos**.

Nos pontos onde hoje há `fmt.Printf` de resultado, envolva o texto em `if !jsonOut { ... }` e
chame `emit(...)` ao lado. Não remova a saída de texto.

## Slugs e tipos acrescentados pela **ctf-09** (Overlooked), em 2026-07-29

Esta máquina abriu uma superfície que o contrato não cobria: **UDP**. Duas ferramentas
novas (`snmpenum` e `timeroast`) emitem os eventos abaixo. As duas usam `kind` e o par
`begin`/`end` como qualquer outra — a primeira versão delas emitia um campo `event` em vez
de `kind` e o motor **descartava a linha inteira em silêncio** (`ParseEvent` devolve
`ok=false` sem `kind`). Bug corrigido nas duas; fica registrado porque é o modo de falha
mais barato de cometer e o mais caro de perceber.

### `port` com `proto:"udp"`

Já estava no vocabulário e nunca havia sido emitido por ninguém: o `portscan` é TCP-only.
O `snmpenum` e o `timeroast` emitem `port` com `proto:"udp"` para a porta que respondeu
(161 e 123). É esse fato que acorda as regras de UDP no motor.

### Novos `ftype` de `finding`

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `snmp-community-default` | `high` | snmpenum | a community aceita (`public`) | agente SNMP v1/v2c respondendo com community de catálogo. `detail` traz o `sysDescr`, que identifica SO e build sem tocar em TCP |
| `snmp-secret-em-mib` | `crit` | snmpenum | o OID onde o segredo apareceu | **credencial em campo de texto do SNMP**. Foi o vetor da 327: `sysContact = "Admin: jsmith / M0c0t0#12345"`. A heurística procura `senha/password/pwd/pass/user/login/cred/admin:` e o padrão `<algo> / <algo>` nos campos livres (`sysContact`, `sysLocation`, `sysDescr`, `sysName`) |
| `snmp-inventario` | `info` | snmpenum | a subárvore | contas locais, shares, processos com **linha de comando**, software instalado. `info` porque é superfície, não defeito — mas é a subárvore onde credencial de serviço aparece em ambiente real (`1.3.6.1.2.1.25.4.2.1.5`) |
| `sntp-roastable` | `high` | timeroast | o RID que respondeu | o DC assina resposta NTP com `MD5(NThash(senha) ‖ resposta[0:48])` para o RID pedido, **sem autenticação**. Cada RID que responde é um hash offline-crackável de conta de máquina/trust |

`snmp-secret-em-mib` é `crit` e `snmp-community-default` é `high` pelo mesmo motivo que
separa `http-form` de `sqli-boolean`: a community fraca é a porta, o segredo no campo é a
consequência. Uma máquina pode ter a primeira sem a segunda, e o motor precisa registrar a
porta aberta mesmo quando não há nada atrás dela.

### `hash` com `type:"sntp-ms"` e o `user` que é um RID

O `timeroast` emite `hash` com `type:"sntp-ms"`, `value` no formato do
`hashcat -m 31300` (`$sntp-ms$<mac>$<salt>`) e **`user` com o RID em decimal**, porque
nesse momento o nome da conta é desconhecido — o MS-SNTP responde por RID, não por nome.

> **Isto é a lição de ordem de operações da 327, embutida no contrato.** Quem consumir o
> `hash` e tentar quebrá-lo imediatamente vai gastar bilhões de candidatas: senha de conta
> de máquina quase sempre **deriva do nome da máquina**, e o nome só aparece no LDAP
> autenticado. O campo `user` traz o RID justamente para deixar explícito que falta a
> identidade — a regra que quebra o hash deve esperar por um `entry`/`user` que case o RID
> com um `sAMAccountName`.

O `-old` (senha anterior) emite o mesmo `kind` com `source:"timeroast-old"`, para que os
dois hashes do mesmo RID não sejam confundidos com duplicata.

### `cred` de conta de máquina

Quebrado o hash, o `timeroast crack` emite `cracked` (com `plain`) **e** `cred` com
`type:"password"`, `valid:false` e `service:"machine-account"`. `valid:false` é
deliberado: o crack é offline, nada foi autenticado contra o alvo ainda. Quem promove para
`valid:true` é a regra de replay que usar a credencial.

## Sondas de aplicação web (2026-07-30)

O `injprobe` foi separado em [`lfiprobe`](lfiprobe/) e [`rceprobe`](rceprobe/), e
entraram [`xssprobe`](xssprobe/), [`sstiprobe`](sstiprobe/),
[`authzprobe`](authzprobe/) e [`jwtprobe`](jwtprobe/). Os `ftype` de LFI e RCE
**não mudaram** — quem consumia `lfi-confirmada` continua consumindo.

### Novos `ftype` de `finding`

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `xss-refletida` | `med` | xssprobe | o ponto (`query:q`) | o valor volta em contexto executável com os metacaracteres daquele contexto vivos. `detail` traz o contexto, o que sobreviveu e um PoC literal — que **não** foi disparado |
| `xss-armazenada` | `high` | xssprobe | o ponto | o mesmo, mas o eco apareceu na página de `-verificar`, não na resposta do POST. `high` porque atinge quem só visitou a página, e persiste |
| `xss-dom-candidata` | `med` | xssprobe | o arquivo:linha do JS | par fonte→sink na mesma linha (`location.hash` → `innerHTML`). **Candidata sempre**: sem navegador não há execução, e quem confirma é o `navcap` |
| `ssti-confirmada` | `high` | sstiprobe | o ponto | uma conta com fatores sorteados foi AVALIADA. `high` e não `crit`: o provado é a avaliação, e a escalada até RCE depende do motor e da sandbox |
| `idor-confirmada` | `high` | authzprobe | a URL do recurso | outra identidade leu recurso de terceiro — a resposta casa com um controle positivo e difere de um identificador inexistente |
| `idor-candidata` | `med` | authzprobe | a URL | difere de um inexistente, mas sem controle positivo (ou com corpo idêntico ao do próprio recurso: template genérico, não dado de terceiro) |
| `acesso-sem-autenticacao` | `crit` | authzprobe | a URL | recurso autenticado respondeu 2xx com corpo do mesmo porte sem credencial nenhuma |
| `id-enumeravel` | `low` | authzprobe | a URL | a resposta distingue identificador que existe do que não existe (403 × 404). **Não é IDOR**: é a metade do caminho |
| `token-ao-portador` | `low` | authzprobe | a URL | o token sozinho abre o recurso, sem sessão. Pode ser o desenho de um link assinado: o próximo passo é testar a revogação |
| `autorizacao-obsoleta` | `high` ou `med` | authzprobe | a URL | token emitido antes da revogação ainda dá acesso, com a emissão já recusando a mesma identidade. `high` se a resposta traz dado criado depois da revogação |
| `jwt-alg-none` | `crit` | jwtprobe | a URL | token sem assinatura aceito (`none`, `None`, `NONE`, `nOnE`) |
| `jwt-sem-verificacao` | `crit` | jwtprobe | a URL | assinatura adulterada ou vazia aceita: a aplicação decodifica sem verificar |
| `jwt-confusao-algoritmo` | `crit` | jwtprobe | a URL | RS256→HS256 assinado com a chave **pública** foi aceito |
| `jwt-segredo-fraco` | `crit` | jwtprobe | — | o segredo HMAC estava numa wordlist. Offline: não toca no alvo |
| `jwt-sem-expiracao` | `low` | jwtprobe | — | o token não tem `exp` |
| `jwt-chave-remota` | `med` | jwtprobe | — | `jku`/`x5u` no cabeçalho: o servidor busca a chave numa URL que vem dentro do token |
| `jwt-kid-caminho` | `med` | jwtprobe | — | `kid` com cara de caminho de arquivo ou de consulta SQL |

A separação entre **confirmada** e **candidata** é a mesma de sempre e vale a
regra de leitura: candidata muda o que fazer a seguir, confirmada entra no
relatório. `id-enumeravel` é `low` de propósito — chamá-lo de IDOR seria a
inflação que faz um relatório inteiro perder peso.

### `end` com `rate_limited`

As sondas com `-rate` acrescentam ao `end`, quando o alvo devolveu 429/503:

```json
{"kind":"end","tool":"lfiprobe","ok":true,"count":0,"rate_limited":37,"intervalo_final_ms":2000}
```

`rate_limited` é o campo que impede a leitura errada mais cara desta família:
uma varredura que apanhou de rate limit e terminou com zero achados **não
testou** — e sem esse campo, `ok:true` com `count:0` se lê como "não é
vulnerável". Quem consumir o `end` deve tratar `rate_limited > 0` com `count:0`
como cobertura incompleta, não como resultado negativo.

Slugs acrescentados pelo **formbrute**, em 2026-07-30:

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `login-form` | `info` | formbrute | o tipo do ponto (`form`, `basic`, `api`) | ponto de autenticação encontrado: `detail` traz método, URL de envio, nomes dos campos, quantos `hidden`, se o token é dinâmico e o usuário já setado no HTML |
| `login-fraco` | `crit` | formbrute | o usuário | credencial adivinhada e **confirmada** (repetição + controle negativo); o `cred` correspondente sai no mesmo ponto |

`login-form` é `info` pela mesma razão que `http-form`: formulário é superfície,
não defeito — quem promove a severidade é o `login-fraco` que vier depois. Os
dois são separados porque o fato NEGATIVO importa: um formulário testado contra
rockyou e limpo é resultado, e é o que evita a próxima onda repetir o ataque.

`login-fraco` não existe sem confirmação. O evento só é emitido depois de o
acerto se repetir numa sessão limpa E de o mesmo usuário com senha aleatória
falhar. Candidato derrubado pelo controle negativo não vira evento — vira aviso
no stderr, porque a informação ali é sobre o ORÁCULO, não sobre o alvo.

O primeiro `cmds` do `login-form` é a linha do próprio formbrute, não a do
httpbrute: em alvo com token de CSRF dinâmico a linha do httpbrute precisa de um
token novo a cada tentativa, e um consumidor automático que pegasse a primeira
linha rodaria um ataque que falha 100% das vezes por token inválido. A linha do
httpbrute vem em seguida, marcada, porque continua sendo a referência de como o
corpo é montado.

Slugs acrescentados pela família de brutes de serviço (ftpbrute, telnetbrute,
smbbrute, mysqlbrute), em 2026-07-30:

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `ftp-servico` / `telnet-servico` / `mysql-servico` | `info` | cada brute | — | o serviço respondeu e foi identificado (banner, versão, plugin de autenticação). Superfície, não defeito |
| `ftp-anon` | `high` | ftpbrute | o usuário (`anonymous`) | FTP com acesso público; `cmds` traz o `wget -m` que baixa a árvore inteira |
| `telnet-sem-auth` | `crit` | telnetbrute | — | conectar já cai numa shell: não há credencial a adivinhar |
| `mysql-sem-senha` | `crit` | mysqlbrute | o usuário | o banco entra sem senha (instalação padrão) |
| `smb-null` | `med` | smbbrute | — | sessão nula aceita; mesmo slug que o smbinfo usa |
| `<servico>-credencial-fraca` | `crit` | cada brute | o usuário | credencial adivinhada e **confirmada** por repetição + controle negativo |
| `telnet-root` | `crit` | telnetbrute | o usuário | a credencial de telnet entra como uid 0 |
| `mysql-hashes-lidos` | `high` | mysqlbrute | o usuário usado | `mysql.user` foi lido; cada conta sai como `user` e cada hash como `hash`, prontos para o hashcrack |
| `auth-lockout` | `info` | qualquer um deles | — | o serviço sinalizou bloqueio (FTP 421, MySQL 1129/1130, `STATUS_ACCOUNT_LOCKED_OUT`) e o ataque foi INTERROMPIDO |

`auth-lockout` é `info` de propósito: não é vulnerabilidade do alvo, é um fato
sobre a varredura — ela **parou antes de terminar**. Quem consumir o `end` desses
brutes precisa ler os dois juntos, pela mesma razão do `rate_limited` das sondas
de injeção: `ok:true` com `count:0` e um `auth-lockout` no meio significa
cobertura incompleta, não "não há credencial fraca".

O `cred` desta família sempre traz `service` (`ftp`, `telnet`, `smb`, `mysql`) e
`target` no formato `host:porta`. É o que deixa o motor tentar a mesma credencial
nos outros serviços do mesmo host — que é o caminho lateral mais produtivo destas
máquinas, e o motivo de o `service` não poder faltar.

Uma diferença deliberada em relação ao formbrute: aqui `cred` pode sair com
`secret` VAZIO (`mysql-sem-senha`, FTP anônimo com senha em branco). Consumidor
que trate string vazia como "campo ausente" perde justamente o achado mais grave.

Eventos e slugs acrescentados pelo **desafio 06 (Sale)**, em 2026-07-31 — o
`wafprobe`:

| kind | campos |
|---|---|
| `wafcheck` | `token`, `class`, `payload`, `blocked` bool, `status` int, `len` int, `ms`? int |
| `wafblock` | `payload` (o original), `trigger` (o menor trecho que ainda dispara) |
| `wafbypass` | `transform`, `payload`, `status` int, `len` int, `ms`? int, `reached`? bool |

| ftype | sev | `alvo` | para que serve |
|---|---|---|---|
| `waf-presente` | `info` | — | existe filtro entre o cliente e a aplicação, e o `detail` diz **como ele se manifesta** (status ou marcador) |
| `waf-tokens-bloqueados` | `info` | lista de tokens, separados por vírgula | o vocabulário proibido: é o que explica por que uma sonda de injeção deu negativo |
| `waf-gatilho` | `info` | o trecho mínimo | reduz um payload bloqueado ao que de fato dispara o filtro |
| `waf-bypass` | `high` quando `reached`, senão `info` | o payload que passou | variação que atravessa o filtro; `high` só quando há prova de que ela chegou ao back-end |

O `reached` do `wafbypass` é a razão de a severidade ser dupla, e a distinção não
é cosmética: uma transformação pode passar pelo WAF **porque destruiu o payload**
— `url-encode-all` num alvo que não decodifica duas vezes vira texto literal, não
SQL. Sem um sinal do back-end (`-hit SQLSTATE`, o `49` de `{{7*7}}`), "passou"
significa apenas "não foi bloqueado", que é bem menos do que parece. Marcar tudo
que passa como `high` produziria o pior tipo de achado: um bypass que não injeta
nada.

`waf-tokens-bloqueados` é `info` porque WAF não é vulnerabilidade — é
**contexto**. O valor dele está em outro lugar: sem esse fato, um `sqli-oraculo`
que recebe 403 em todo payload registra "sem injeção" e o motor arquiva como
superfície limpa. Foi exatamente o desenho do desafio 06: a injeção estava lá,
verbosa, com o erro do PDO na resposta, e o filtro derrubava `or`, `and`, `||`,
`order by` e `group_concat` — mas deixava `union`, `select` e `--` passarem. Um
negativo produzido pelo filtro e um negativo produzido pela ausência de bug são
fatos opostos que se pareciam no relatório; agora não se parecem mais.

Eventos e slugs acrescentados pelo **desafio 07 (Pit)**, em 2026-07-31 — o
`cockpitcli`:

| ftype | sev | `alvo` | para que serve |
|---|---|---|---|
| `cockpit-login` | `high` | o usuário | o Cockpit (9090) aceitou a credencial, que por isso é um **usuário do sistema** (PAM). O `detail` traz a linha pronta de `sudo id`. Sobe para foothold assim que a credencial abre o terminal |

O `cockpitcli` também emite `cred` (`service:"cockpit"`, `valid:true`) e um
`loot` com a saída do comando quando `-c` é usado. A razão de o `cockpit-login`
ser `high` e não `crit` é a mesma do resto do catálogo: login não é root. O que
o eleva é o `sudo -l` que vem depois — e esse passo continua sendo do operador,
porque o Cockpit não entrega privilégio, entrega **sessão**. No Pit a senha
`admin:admin` dava terminal como uid 1000 e a flag estava em `/flag.txt` legível;
noutra máquina o mesmo login exigiria escalar, e o slug não deve prometer o que
não tem.

Slugs acrescentados pelo **desafio 08 (Red)**, em 2026-07-31 — regra
`nodered-detect` do motor:

| ftype | sev | `alvo` | para que serve |
|---|---|---|---|
| `nodered-unauth` | `crit` | a URL de `/flows` | Node-RED com a Admin API **aberta**: `GET /flows` responde 200 sem auth. `POST /flows` com um nó `exec` é RCE; o `cmds` traz a linha pronta que implanta o flow e executa |
| `nodered-detected` | `med` | a base | editor Node-RED exposto, mas `/flows` exige credencial — achar `adminAuth`/token e então o mesmo `POST /flows` |

A diferença entre os dois é a única que importa aqui: Node-RED exposto é comum e
inofensivo quando `adminAuth` está configurado; o que vira máquina é a Admin API
respondendo `/flows` sem credencial. Por isso o `crit` exige o 200 no `GET /flows`,
não só o título "Node-RED" na raiz — senão todo editor legítimo viraria um falso
RCE. É o mesmo desenho do `cockpit-detected`/`cockpit-login`: detectar é `med`,
provar o acesso é o que promove.

## Slugs e eventos do **botpwn**, acrescentados pelo desafio 8 (CSRF), em 2026-08-02

`botpwn` é ferramenta de JUÍZO (como o `oobcatch`): a entrada dela é a decisão do
operador de que o desafio tem um bot, não um fato derivável pelo motor. Não é
alimentada pelo `ctfmotor`; emite NDJSON só para deixar rastro no `logs/`.

| kind | campos | quando |
|---|---|---|
| `servidor` | `base` | subiu o servidor de payload; `base` é a URL que o bot vai buscar |
| `acionado` | `vitima`, `status`, `payload` | entregou a URL ao endpoint que alimenta o bot |
| `origem` | `origem`, `status`, `bytes`, `marca` | uma origem candidata testada (comando `origem`) |
| `achado` | `tipo`, `valor` | conclusão: `tipo=origem-da-sessao`, `valor=http://localhost` |
| `csrf` | `origem`, `acao`, `status`, `sucesso` | resultado do disparo da ação autenticada |
| `cookie` | `de`, `cookie`, `ua` | cookie do bot exfiltrado por XSS (session hijacking) |
| `eco` | `caminho`, `t`, `ua` | marcador temporizado que voltou (prova que o bot roda JS e por quanto) |

O achado que originou a ferramenta: num desafio de CSRF com bot **PhantomJS**, a
sessão do bot vivia em `http://localhost`, não no IP pelo qual o atacante falava com
o alvo. Todo payload apontado para o IP falhava em silêncio. O comando `origem`
testa cada origem candidata (o IP, `127.0.0.1`, `localhost`) com um marcador por
origem e diz qual está autenticada **antes** de disparar o CSRF — o passo que
transforma tentativa-no-escuro em experimento com resultado.

## Colheita encadeada da LFI (2026-08-03, desafio 09)

O `lfiprobe` ganhou `-loot`: depois de CONFIRMAR a travessia, ele passa a ler
dirigido pelo que já leu, em vez de por wordlist.

    /etc/passwd  →  usuários e homes reais (nenhuma wordlist sabe o nome do usuário do alvo)
                 →  <home>/.bash_history, .ssh/id_rsa, .my.cnf, .env, flag.txt, ...
                 →  os caminhos que ESSES arquivos citam  →  flag / credencial

O motor ganhou o par de regras `lfi-param` (embutida: extrai do HTML da base os
parâmetros que recebem nome de arquivo) e `lfi-loot` (chama o `lfiprobe -loot`
sobre o candidato). O `lfi-param` publica o par (`url` = a URL completa,
`alvo` = o NOME do parâmetro); sem os dois campos a regra seguinte não tem como
montar o `-inj` e fica dormente de propósito.

### Novos `ftype` de `finding`

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `lfi-param` | `info` | motor:lfi-param | o NOME do parâmetro | a página publica, nos próprios links, um parâmetro que recebe caminho de arquivo (`img/index.php?id=1.png`). **Não é LFI ainda**: é o ponto de injeção que wordlist de diretório não alcança, porque não é um caminho |
| `lfi-flag` | `crit` | lfiprobe (`-loot`) | — | o arquivo lido contém algo com forma de flag (`CS{…}`, `flag{…}`, `ctf{…}`) |
| `lfi-chave-privada` | `crit` | lfiprobe (`-loot`) | — | o arquivo lido começa com cabeçalho PEM de chave privada |
| `lfi-credencial` | `high` | lfiprobe (`-loot`) | — | linha de `senha=`/`password:`/`api_key=` num arquivo lido pela travessia |

Os `loot` da colheita usam `key` no formato `lfi:<caminho absoluto no alvo>`, um
por arquivo, com `preview` das 12 primeiras linhas e `bytes` do total.

### Novos `ftype` acrescentados pela **ctf-10 (Gantry)**, 2026-08-22

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `litellm-default-key` | `high` | motor:apiconfig (openapi com `info.title` LiteLLM) | a base do proxy | proxy LiteLLM exposto: sinaliza o passo mecânico de testar a master key default `sk-1234` em `/v1/models`. 200 = PROXY_ADMIN → RCE via `/guardrails/test_custom_code` e SSRF via `api_base` |
| `privesc-systemd-exec` | `crit` com `.timer` homônimo, senão `high` | `privesc`:checarSystemd | o executável/symlink do `ExecStart` | unidade systemd de root executa arquivo gravável ou symlink que o usuário possui; `NoNewPrivileges` é irrelevante (root roda o arquivo direto, sem setuid). Com `-escalar`: wrapper + espera do timer + restaura |

### `ftype` acrescentados pelo **corsprobe**, 2026-09-06

CORS mal configurado: a resposta autenticada de um alvo sendo lida por outra
origem. O oráculo tem duas metades e as duas dosam a severidade — a origem-isca
ALEATÓRIA foi refletida em `Access-Control-Allow-Origin` (reflexão), e veio
`Access-Control-Allow-Credentials: true` (credenciais). Sem credenciais o
navegador não anexa o cookie da vítima, então o achado cai para `low`.

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `cors-origem-refletida` | `high` (com creds) / `low` (sem) | corsprobe | a URL | reflete uma origem ARBITRÁRIA — qualquer site faz `fetch(..., {credentials:'include'})` e lê o corpo. `detail` traz o ACAO verbatim e um curl de repro |
| `cors-null-confiavel` | `high` (com creds) / `low` (sem) | corsprobe | a URL | reflete `Origin: null` — um `<iframe sandbox>` ou documento `data:` gera null e lê a resposta |
| `cors-bypass-parser` | `high` (com creds) / `low` (sem) | corsprobe | a URL | a checagem de origem existe mas é burlável: `startsWith`, `endsWith`, ponto não escapado no regex, ou downgrade de esquema. `detail` diz qual e o domínio que o atacante precisaria registrar |
| `cors-subdominio-confiavel` | `med` (com creds) / `info` (sem) | corsprobe | a URL | reflete qualquer subdomínio do domínio registrável. Pivô: exige um subdomínio controlável (XSS, subdomain takeover, app de terceiro) |
| `cors-curinga` | `info` | corsprobe | a URL | `Access-Control-Allow-Origin: *` — dado público legível cross-origin. Nunca sobe de `info`: o navegador recusa `*` com credenciais |

A origem-isca aleatória é o controle que separa "reflete qualquer coisa" (a
falha) de "reflete a própria origem do site" (o normal). Um alvo com allowlist
FIXA não reflete a isca e por isso não vira achado — o mesmo princípio de
controle positivo do `authzprobe`. O `corsprobe` só manda o método declarado
(padrão GET) e nunca guarda o corpo de terceiro: registra tamanho e resumo, e o
que prova é o CABEÇALHO. Sob 429/503 ele acrescenta `rate_limited` ao `end`, como
o resto da família.

### `ftype` acrescentados pelo **ncdetect**, 2026-11-12

Listener de nc (bind shell, `nc -lvnp 4444 -e /bin/sh`) achado **sem conexão**:
o `ncdetect` só manda SYN e responde RST ao SYN-ACK, então o `accept()` do alvo
nunca retorna e um nc que aceita uma conexão só continua esperando. O connect
scan do `portscan` consumiria esse nc. Sem conexão não há banner, por isso os dois
são suspeita e não prova. Cada porta aberta também sai como `port`
(`service` só quando a porta tem serviço conhecido).

| ftype | sev | quem emite | `alvo` | para que serve |
|---|---|---|---|---|
| `nc-listener-provavel` | `med` | ncdetect | `host:porta` | porta aberta numa porta clássica de listener (4444, 9001, 1337, 31337…). `cmds` traz `nc -nv host porta`, que CONSOME o listener: rodar só quando for usar a shell |
| `nc-listener-possivel` | `low` | ncdetect | `host:porta` | porta aberta sem serviço conhecido naquela porta. A faixa dinâmica do RPC do Windows (TTL de Windows, porta ≥ 49152) não vira achado |

## Checklist ao mexer numa ferramenta

1. `-json` documentado no `-h` e no `README.md` da ferramenta.
2. Sem a flag, a saída de texto é byte-a-byte a de antes.
3. `begin` primeiro, `end` por último, inclusive em erro e em Ctrl+C.
4. Streaming com flush; nada de acumular resultado para despejar no fim.
5. Campo desconhecido omitido, não zerado.
6. `go build ./...` e `go vet ./...` limpos; teste manual com `| jq -c .`.
