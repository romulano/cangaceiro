# programas — ferramentas de CTF em Go

Reimplementações em **Go puro** (só biblioteca padrão, **zero dependência externa**) das
ferramentas usadas nas máquinas de `ctf-*`. Existem para quando a ferramenta original não
está no host — jump box mínimo, container comprometido, DC sem impacket — onde ainda assim
é preciso continuar a técnica. Cada uma é um binário estático que se leva ao alvo com um
`scp`, alto desempenho e paralelismo onde faz sentido, com `-h` e exemplos.

Regra de convivência: código **reutilizável entre máquinas** vive aqui; exploit específico
de uma máquina fica em `ctf-<N>/exploits/`. Antes de escrever uma nova, veja se já existe.

## O motor

[**ctfmotor**](ctfmotor/) encadeia as doze por regras *guarda → ação → efeito*: mantém uma
base de fatos, decide o que faz sentido rodar, executa em paralelo, reinjeta o resultado como
fatos novos e repete até o ponto fixo. Cada ferramenta **continua funcionando sozinha** — o
motor as chama como subprocesso e lê o NDJSON do `-json` ([`EVENTOS.md`](EVENTOS.md)).

```bash
ctfmotor 172.20.2.67 -mode plan     # o que ele faria, e por quê
ctfmotor 172.20.2.67 -ctf 01       # recon + enumeração, documentando em ctf-01/
ctfmotor -check                     # o catálogo ainda casa com as ferramentas?
```

Ele automatiza o que é mecânico (porta → enumeração, credencial → replay lateral) e para no
que é julgamento (achar a vulnerabilidade intencional). Detalhes, catálogo e limites em
[`ctfmotor/README.md`](ctfmotor/README.md).

## O painel

[**visual-web**](visual-web/) é uma tela na porta 8787 para rodar qualquer ferramenta daqui
sem decorar flag: você digita o alvo, escolhe o que rodar, confere o comando literal na
prévia e acompanha a linha do tempo. O NDJSON do `-json` vira resultado legível; a saída cai
em `visual-web/dados/`, nunca em `ctf-<N>/`.

```bash
cd visual-web && docker compose up -d --build   # → http://localhost:8787
```

## A IA

[**analista**](analista/) é quem o motor consulta quando o catálogo de regras se esgota:
valida achado, escolhe o próximo passo, propõe o teste que nenhuma regra faria. Ele fala
HTTP+JSON com qualquer IA local — e, para falar com o **Claude Code**, que é um CLI e não
um servidor, existe a ponte [**hermes**](hermes/) na porta 8765.

```bash
cd hermes && ./hermes.py -m sonnet     # a ponte: analista → claude -p → analista
analista ping                          # a IA responde?
ctfmotor alvo.exemplo -ia -ia-executar # a corrida com a IA no ponto fixo
```

Sem a ponte no ar, `-ia` morre em `connection refused`. Com ela, a IA **opina** por padrão
e só **age** com `-ia-executar` — ligar a IA para ouvir e para agir são decisões diferentes.

## A VPN

O túnel do laboratório sobe por container, sem instalar openvpn na máquina:

```bash
../vpn.sh up          # conecta e espera ficar pronto
../vpn.sh status      # IP da tun, rotas, alcance
../vpn.sh down        # desconecta
```

A interface `tun` nasce na rede do **host**, e isso é o que faz tudo aqui
continuar funcionando: o `ipVPN()` do painel acha o endereço, o `revlistener`
recebe a shell no IP que o payload aponta, e o seu terminal alcança o alvo fora
do Docker. Para subir o painel **junto** com o túnel, esperando ele ficar
pronto:

```bash
cd visual-web && docker compose -f docker-compose.yml -f docker-compose.vpn.yml up -d
```

Ver [`../vpn/README.md`](../vpn/README.md).

## O supervisor

[**vigia**](vigia/) roda o motor e **o retoma quando a corrida morre**. O
`ctfmotor -retomar` já sabia continuar de onde parou — relê os logs, repõe os
fatos e as marcas de cobertura — e até aqui ninguém o chamava: corrida que
morria às três da manhã (instância expirada, OOM, VPN caindo) era noite perdida.

```bash
vigia -out ctf-01 -prazo 8h -- 172.20.2.67 -ia -ia-executar
```

Saída 0 do motor é *terminou* e não se relança; Ctrl+C não é crash; o prazo
**pede** que ele termine (e espera o relatório) em vez de matar. Toda decisão vai
para `<out>/vigia.ndjson`. Ele é ferramenta de terminal: o painel inicia o motor
direto e tem o próprio botão de parar, que competiria com um supervisor.

## O pacote de detecção

[**deteccao**](deteccao/) transforma a trilha da corrida no que o defensor
carrega: regras **Sigma** para o SIEM, **Suricata** para o sensor, camada do
**MITRE ATT&CK Navigator** e indicadores em **CSV/MISP**.

```bash
deteccao ctf-01/motor-resultado.json -cliente "egSYS Orion" -origem 203.0.113.7
deteccao -conferir .                  # o catálogo ainda casa com o arsenal?
```

A entrega deixa de responder só *"o que achamos"* e passa a responder **"é assim
que você detecta o que fizemos"** — e o passo que vale mais é repetir a corrida
com as regras carregadas e contar o que **não** alertou: ali falta telemetria,
não regra.

Toda assinatura do catálogo cita o `arquivo:linha` do arsenal de onde saiu, e
`-conferir` volta ao fonte para checar. Sem isso o catálogo envelhece em
silêncio, e o modo de falhar é o pior possível: regra entregue que procura uma
cadeia que a ferramenta não manda mais, nunca alerta, e o silêncio é lido como
*"não houve ataque"*.

## Build

```bash
./build.sh            # build nativo de todas
./build.sh static     # estáticos Linux/amd64 (CGO off, -s -w) p/ levar ao alvo
# ou individual:
cd portscan && go build -o portscan .
```

## O que falta

[`METODOLOGIA.md`](METODOLOGIA.md) mapeia este catálogo contra as doze categorias da
OWASP WSTG e contra o que os programas de bug bounty efetivamente recebem, e marca as
lacunas em aberto — TLS e cabeçalhos, CORS, CSRF, XXE, desserialização, GraphQL, race
condition. É onde escolher a próxima ferramenta.

## As ferramentas

| programa | substitui | o que faz |
|---|---|---|
| [portscan](portscan/) | `nmap -Pn -sT -p-` | scanner TCP connect paralelo; flags e saída do nmap; `--verify` re-scan lento |
| [dirfuzz](dirfuzz/) | `ffuf` (dir/arquivo/API) | fuzz de **conteúdo** HTTP; JSON idêntico ao ffuf; matchers/filtros, `-ac`, recursão |
| [gitdump](gitdump/) | `git-dumper`, `GitTools` | `.git` deixado no docroot vira **código-fonte**: árvore, histórico, reflog e o segredo apagado no commit seguinte. Nada é emitido sem o SHA-1 do objeto bater com o endereço; para e diz por quê quando a superfície não é confiável |
| [vhostfuzz](vhostfuzz/) | `ffuf -H "Host: FUZZ"` | fuzz de **vhost/subdomínio** (oráculo por baseline, não por status) |
| [dnsenum](dnsenum/) | `dig`, AXFR, brute DNS | consulta, transferência de zona em cada NS, brute de subdomínio, SRV de AD |
| [httpbrute](httpbrute/) | `hydra http-post-form`, `wp_*_brute.py` | brute/spray de login HTTP; presets WordPress; xmlrpc `multicall` |
| [formbrute](formbrute/) | ler o HTML e montar o `-d` do hydra na mão | brute force de login **a partir da URL**: acha o formulário (ou Basic, ou API de SPA), identifica os campos, reenvia o CSRF, usa o usuário setado na página ou os comuns (`admin`, `adm`, `suporte`…), rockyou por padrão. Calibra a falha e **confirma** cada acerto com controle negativo |
| [ftpbrute](ftpbrute/) | `hydra ftp://` | brute de **FTP**: testa anônimo antes da wordlist, detecta servidor que exige TLS, para no 421 e lista a raiz depois de entrar |
| [telnetbrute](telnetbrute/) | `hydra telnet://` | brute de **Telnet**: negocia IAC, detecta serviço sem auth e serviço que pede só senha, e **prova** o acesso por eco — prompt não é prova |
| [smbbrute](smbbrute/) | `nxc smb -u users -p senhas` | **spray** de SMB: spray por padrão e wordlist curta porque bloqueio de conta é real; `PASSWORD_EXPIRED`/`DISABLED` contam como acerto; para em `LOCKED_OUT` |
| [mysqlbrute](mysqlbrute/) | `hydra mysql://` | brute de **MySQL/MariaDB**: senha vazia antes da wordlist, `caching_sha2` do MySQL 8 com full auth RSA, e leitura de `mysql.user` (hashes → hashcrack) |
| [ssrfscan](ssrfscan/) | `ssrf_portscan.py` | varre a rede interna **através de um SSRF** (oráculo por diferença/tempo); ignora 429/503 do proxy (não são porta interna) e reporta a cobertura perdida |
| [wafprobe](wafprobe/) | `curl` na mão + intuição | mapeia o que um **WAF** bloqueia (dicionário de tokens), reduz um payload ao gatilho mínimo (`bisect`) e acha a transformação que passa (`bypass`); oráculo por status/marcador autodetectado |
| [redisprobe](redisprobe/) | `redis-cli`, `redis_cli.py` | cliente RESP2/3; `-recon`/`-dump`/`-monitor`; `-b64` para payload binário |
| [mongoprobe](mongoprobe/) | `mongosh`/`mongo`/`pymongo` | cliente MongoDB: anônimo × autenticado, bases/coleções, `-dump` por coleção; distingue **sem auth** de **auth exigida** |
| [supaprobe](supaprobe/) | `curl` + leitura manual do bundle | auditoria de Supabase: quais tabelas a chave **pública** lê (com contagem de linhas), buckets, Edge Functions sem JWT e cadastro aberto |
| [hashcrack](hashcrack/) | `john`/`hashcat`, `ntcrack.py` | quebra por dicionário: md5/sha*/NTLM + crypt `$1$/$5$/$6$`; regras; paralelo |
| [kerbrute](kerbrute/) | `kerbenum.py` + `kerbspray.py` | userenum e password spray via Kerberos AS-REQ (subcomandos) |
| [ldapenum](ldapenum/) | `ldapsearch`, `ldapq.py` | LDAP anônimo/simples/**pass-the-hash**; presets AD; paged results |
| [smbinfo](smbinfo/) | `nxc smb` (fingerprint/auth) | nome/domínio/OS/signing/Null-Auth e validação de credencial/NT hash (`Pwn3d!`) |
| [sshcred](sshcred/) | `sshpass` + `ssh` na mão | usa uma credencial de SSH **já conhecida** e mede o que ela abre: uma tentativa por execução, sem wordlist; senha também pelo envelope keyboard-interactive (PAM); autenticando, lê `id`, `sudo -n -l`, `getcap -r /` e a user flag |
| [cockpitcli](cockpitcli/) | — (WebSocket do Cockpit na mão) | roda comando num host via **Cockpit** (9090) só com a credencial de login: login PAM = usuário do sistema com terminal. Cliente WebSocket (RFC 6455) + protocolo de canais do Cockpit, zero dependência |
| [revlistener](revlistener/) | `nc -lvnp` | catcher de reverse shell **multi-sessão**, com log, upgrade de PTY e canal de controle (`-ctl`) |
| [tcprelay](tcprelay/) | `socat TCP-LISTEN,fork TCP:` | relay TCP bidirecional para **pivot** (ADB/container/jump box); binário estático, sem deps |
| [blindsqli](blindsqli/) | `sqlmap` (extração booleana) | SQL injection cega por oráculo declarado ou autodetectado (`-detect`); busca binária paralela com verificação de cada valor |
| [lfiprobe](lfiprobe/) | — (LFI na mão, uma requisição por vez) | prova **leitura de arquivo** nos pontos que você marcar (`query:`, `body:`, `cookie:`, `header:`, `path`), com wordlist de caminhos e oráculo de base. Só reporta com prova: a assinatura do arquivo na resposta — erro 500 não é achado |
| [rceprobe](rceprobe/) | — (injeção de comando na mão) | prova **execução de comando** nos mesmos pontos, por 12 separadores. A prova é o resultado de `13*37`, não o eco do payload; `-tempo` cobre o RCE cego com confirmação dupla |
| [xssprobe](xssprobe/) | — (colar `<script>alert(1)</script>` e torcer) | prova **XSS** pelo CONTEXTO da reflexão (corpo, atributo, string de JS, `href`) e pelos metacaracteres que voltaram vivos. Refletido, armazenado (`-verificar`), cego (`-oob`) e DOM (`-dom`, como candidata) |
| [sstiprobe](sstiprobe/) | — (`{{7*7}}` na mão, motor por motor) | prova **injeção de template** por uma conta com fatores sorteados em nove sintaxes, identifica o motor e **imprime** o caminho de escalada em vez de disparar |
| [authzprobe](authzprobe/) | — (Burp Repeater com dois cookies) | **IDOR/BOLA** e recurso autenticado sem autenticação: a mesma requisição com identidade diferente, comparada contra um controle positivo. Também testa recurso aberto por token de uso único (`-emitir`) e token que continua valendo depois da revogação (`-guardar`, `-apos-revogacao`). Sem payload nenhum — só lê (GET/HEAD/OPTIONS/POST) |
| [cvecheck](cvecheck/) | `searchsploit` (busca por banner) | casa banner de serviço contra o CISA KEV embutido (offline) e, com `-online`, contra o NVD; aponta a CVE e o link de busca de exploit — não baixa PoC |
| [cveexploit](cveexploit/) | `nuclei` (templates de CVE) | dá **veredito** à CVE que o `cvecheck` apontou: manda a requisição da falha e confirma com evidência, marca indício ou descarta. Prova por leitura/eco controlado — nada apaga, escreve ou abre shell; a 22 é recusada |
| [navcap](navcap/) | `puppeteer`/`playwright` (para uma captura só) | abre a página no **seu Chrome** pela extensão do bridge e grava o que só existe depois do JavaScript: DOM renderizado, respostas de XHR e bundles carregados em runtime. É a ponte que o `-loot-in` do motor lê |
| [navprobe](navprobe/) | — (DevTools na mão, um teste por vez) | o navcap **captura** a página; este faz **perguntas** a ela, por cenários em JSON: o login é validado no servidor ou só na tela? a API responde igual com e sem a credencial que o front manda? o JWT é conferido? Roda pela mesma ponte, e o motor o dispara com `-mcp` |

### Fora do catálogo do motor

Compilam pelo mesmo `build.sh` e seguem as mesmas convenções, mas o motor não as chama: o
insumo de cada uma é achado de julgamento (uma URL vazada, um cookie colhido, um payload já
disparado), não fato derivável de porta aberta.

| programa | substitui | o que faz |
|---|---|---|
| [h1pick](h1pick/) | escolher o programa "no olho" no catálogo do HackerOne | ranqueia programas de **bug bounty** pelos critérios do modo bounty: filtro duro (paga ≥ US$ 1 em Low, cadastro e uso gratuitos, sem convite, com superfície web) e nota que **premia pouca concorrência** — poucos relatórios em 90 dias, programa novo e tabela de bounty baixa. Não faz requisição: consome o JSON que o navegador MCP extraiu. Campo ausente vira pendência, nunca zero inventado |
| [oobcatch](oobcatch/) | `python3 -m http.server` | catcher de interação out-of-band: registra origem, headers e corpo de cada hit |
| [botpwn](botpwn/) | payload de CSRF/XSS montado à mão | explora desafio com **bot** (navegador headless): descobre a origem da sessão do bot, dispara CSRF na sessão dele e rouba cookie via XSS. Payloads em ES5 (PhantomJS 1.9.8). Achado que o criou (desafio 8): a sessão do bot vive em `http://localhost`, não no IP do alvo |
| [awssigcrack](awssigcrack/) | — (john/hashcat não têm modo SigV4) | quebra offline da secret de uma URL pré-assinada AWS SigV4 |
| [flasksigcrack](flasksigcrack/) | `flask-unsign --unsign` | quebra offline do `SECRET_KEY` de um cookie de sessão Flask |
| [jwtprobe](jwtprobe/) | `jwt.io` + montar base64/HMAC na unha | lê o token, quebra o segredo HMAC por wordlist (offline) e pergunta ao servidor quais forjas ele aceita — `alg=none`, assinatura adulterada, confusão RS256→HS256. Mede o oráculo antes: endpoint que responde igual com e sem sessão faz a varredura parar |

## Verificação

O que dá para provar sem o alvo foi provado (registrado em cada README):

- **hashcrack** — md5/sha* contra `hashlib`, NTLM contra vetores canônicos, `$1$/$5$/$6$`
  contra o `libcrypt` do sistema.
- **kerbrute** — `go test`: RC4-HMAC bit-a-bit igual ao impacket, NTLM canônico, AS-REQ
  validado com `openssl asn1parse`.
- **ldapenum** — bind/busca/filtros/paginação testados contra servidor LDAP real; NTLMv2
  conferido por `go test` (a troca SASL não foi testada contra DC ao vivo — está anotado).
- **smbinfo** — handshake + auth testados de ponta a ponta contra Samba real (`Pwn3d!` e
  rejeição de senha errada).
- **ftpbrute, telnetbrute, smbbrute, mysqlbrute** — `go test` com servidores de mentira
  que reproduzem as armadilhas de cada protocolo, e ponta a ponta contra serviço REAL em
  Docker: vsftpd (`backup:princess`), busybox telnetd (`operador:monkey`), Samba
  (`backup:princess`), MariaDB 11 e MySQL 8 com `caching_sha2` (`root:trustno1`). Os testes
  reais pegaram dois bugs que os sintéticos não pegariam: o eco do terminal virando falsa
  prova de shell, e o AV_PAIR de domínio do Samba com bytes nulos derrubando a senha certa.
- **formbrute** — `go test` (com `-race`): parser de formulário e oráculo; ponta a ponta
  contra seis alvos locais em `httptest`, incluindo CSRF por sessão, SPA com API JSON e
  dois alvos armadilha em que o esperado é NÃO achar credencial.
- **portscan, dirfuzz, vhostfuzz, dnsenum, httpbrute, ssrfscan, redisprobe, revlistener** —
  exercitados contra alvos locais/públicos (ver cada README).
- **portscan, dirfuzz, vhostfuzz, dnsenum, redisprobe, smbinfo, ldapenum e o motor inteiro** —
  validados de ponta a ponta contra os três laboratórios em Docker de [`../labs/`](../labs/),
  que existem por serem alvos que **não** participaram do projeto das regras.

O que ainda **não** foi provado também está dito: `awssigcrack` e `flasksigcrack` não têm
`go test`, e a troca SASL do `ldapenum` nunca foi exercitada contra um DC de verdade.

## Convenções comuns

- `-h`/`--help` com descrição, flags e ≥2 exemplos; argumento inválido também imprime a
  ajuda e sai com status ≠ 0.
- Resultado em **stdout** (greppable); progresso e erros em **stderr** — dá para pipar
  direto para `ctf-<N>/logs/`.
- **`-json`**: todas emitem NDJSON em stdout (um evento por linha, em streaming),
  conforme [`EVENTOS.md`](EVENTOS.md). Sem a flag, a saída de texto é a de sempre — `-json`
  acrescenta, nunca substitui. É por esse contrato que o motor as encadeia.
- Paralelismo por worker pool com concorrência ajustável, `context` cancelável no Ctrl+C.
