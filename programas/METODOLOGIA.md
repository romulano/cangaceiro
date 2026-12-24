# METODOLOGIA — o catálogo contra a OWASP WSTG e o que o HackerOne paga

Este arquivo existe para responder uma pergunta que o `README.md` não responde:
**o que ainda falta?** Ele mapeia as ferramentas de `programas/` contra as duas
réguas que valem para trabalho web — a metodologia da OWASP e o que os programas
de bug bounty efetivamente recebem — e marca as lacunas em aberto.

Não é um plano nem uma promessa. É um inventário com data: cada linha diz o que
existe hoje, e as que estão vazias dizem exatamente isso.

## As duas réguas

### OWASP WSTG — a metodologia

O [Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
é o roteiro de referência de teste web. A versão estável é a **4.2** (dez/2020);
a **5.0** está em desenvolvimento aberto no GitHub. São doze categorias, e cada
teste carrega um identificador que não muda entre revisões — é por ele que este
arquivo referencia.

O que importa aqui não é a lista: é a **ordem**. A WSTG é lida de cima para
baixo porque o resultado de cada categoria decide o que a seguinte pode testar —
não dá para testar autorização sem ter duas identidades, e não se consegue duas
identidades sem ter passado por gerenciamento de identidade.

| id | categoria | o que ela pergunta |
|---|---|---|
| `INFO` | Information Gathering | o que existe, e o que a aplicação diz de si |
| `CONF` | Configuration & Deployment | o que a infraestrutura entrega de graça |
| `IDNT` | Identity Management | quem pode virar usuário, e o que dá para descobrir sobre quem já é |
| `ATHN` | Authentication | como se prova quem é |
| `ATHZ` | Authorization | o que cada um pode fazer **depois** de provado |
| `SESS` | Session Management | como a prova é carregada entre requisições |
| `INPV` | Input Validation | o que a aplicação faz com o que recebe |
| `ERRH` | Error Handling | o que ela conta quando quebra |
| `CRYP` | Cryptography | o que ela protege, e como |
| `BUSL` | Business Logic | o que ela permite que não deveria fazer sentido |
| `CLNT` | Client-side | o que acontece no navegador |
| `APIT` | API Testing | REST, GraphQL e o que não tem tela |

### HackerOne — o que efetivamente aparece

A metodologia diz o que testar; os dados de plataforma dizem onde está o
resultado. Dos relatórios de 2025 (9.º HPSR), três leituras mudam prioridade:

1. **XSS continua sendo a classe nº 1 em bug bounty** (em pentest, o topo é
   configuração incorreta) — mas está **caindo** desde o pico de 2024.
2. **Controle de acesso quebrado, IDOR e configuração incorreta estão subindo.**
   É a virada que importa: são falhas que exigem entender como o sistema
   funciona, não como um payload quebra. Nenhuma delas se acha com uma lista de
   caracteres especiais.
3. **Achados de IA cresceram 210% em um ano, e injeção de prompt 540%**, com mais
   de 1.121 programas incluindo IA no escopo (+270%).

A consequência para este catálogo é direta: uma ferramenta que só sabe mandar
payload cobre a metade que está encolhendo. Foi por isso que o
[`authzprobe`](authzprobe/) nasceu sem nenhuma lista de payload — o que ele tem é
um método de comparação.

## Cobertura, hoje

Legenda: **✓** coberto · **~** parcial · **—** em aberto.

### INFO — reconhecimento

| teste | cobertura |
|---|---|
| fingerprint de servidor e app | ✓ [`ctfmotor`](ctfmotor/) (web-loot), [`cvecheck`](cvecheck/) |
| descoberta de conteúdo e arquivos | ✓ [`dirfuzz`](dirfuzz/) |
| vhosts e subdomínios | ✓ [`vhostfuzz`](vhostfuzz/), [`dnsenum`](dnsenum/) |
| portas e serviços | ✓ [`portscan`](portscan/), [`smbinfo`](smbinfo/), [`snmpenum`](snmpenum/) |
| segredo em bundle de front-end | ✓ [`viteleak`](viteleak/) |
| metafiles (`robots.txt`, `sitemap`, `.git`) | ~ o `dirfuzz` acha; não há leitor de `.git` exposto |
| **subdomain takeover** | — CNAME órfão apontando para serviço não reclamado |

### CONF — configuração

| teste | cobertura |
|---|---|
| CVE conhecida no banner | ✓ [`cvecheck`](cvecheck/) → [`cveexploit`](cveexploit/) |
| bucket e credencial de nuvem | ✓ [`s3cli`](s3cli/), [`awsreq`](awsreq/), [`awscall`](awscall/), [`ec2ic`](ec2ic/) |
| serviço de dados exposto | ✓ [`redisprobe`](redisprobe/), [`mongoprobe`](mongoprobe/), [`supaprobe`](supaprobe/), [`ldapenum`](ldapenum/) |
| **TLS e cabeçalhos de segurança** | — a classe nº 1 em pentest, e não há nada aqui |
| **métodos HTTP e verb tampering** | — |
| **CORS mal configurado** | ~ [`corsprobe`](corsprobe/) existe; ainda sem regra no motor (Fase 6 do IMPLEMENTACAO.md) |

### IDNT / ATHN — identidade e autenticação

| teste | cobertura |
|---|---|
| brute force e spray de login HTTP | ✓ [`httpbrute`](httpbrute/) |
| credencial de SSH e replay lateral | ✓ [`sshcred`](sshcred/) |
| Kerberos e AD | ✓ [`kerbrute`](kerbrute/), [`timeroast`](timeroast/) |
| WordPress | ✓ [`wpcrack`](wpcrack/) |
| hash offline | ✓ [`hashcrack`](hashcrack/) |
| **enumeração de usuário por resposta/tempo** | ~ o `httpbrute` calibra oráculo, mas não reporta a enumeração como achado |
| **reset de senha e MFA** | — fluxo de negócio, difícil de generalizar |

### ATHZ — autorização

| teste | cobertura |
|---|---|
| **IDOR / BOLA** | ✓ [`authzprobe`](authzprobe/) |
| **recurso autenticado sem autenticação** | ✓ [`authzprobe`](authzprobe/) |
| **token que sobrevive à revogação** (exportação, link assinado, convite) | ✓ [`authzprobe`](authzprobe/) `-guardar` / `-apos-revogacao`; quem revoga é você |
| path traversal | ✓ [`lfiprobe`](lfiprobe/) |
| escalada de privilégio no SO | ✓ [`privesc`](privesc/), [`pspy`](pspy/) |
| **escalada horizontal por papel** (usuário → admin no mesmo endpoint) | ~ o `authzprobe` compara identidades; não conhece "papel" |

### SESS — sessão

| teste | cobertura |
|---|---|
| **JWT** (`alg=none`, confusão, segredo fraco) | ✓ [`jwtprobe`](jwtprobe/) |
| cookie assinado do Flask | ✓ [`flasksigcrack`](flasksigcrack/) |
| assinatura AWS SigV4 | ✓ [`awssigcrack`](awssigcrack/) |
| **atributos de cookie** (`HttpOnly`, `SameSite`, `Secure`) | — |
| **CSRF** | — |
| **fixação de sessão e logout** | — |

### INPV — validação de entrada

| teste | cobertura |
|---|---|
| SQL injection (cega) | ✓ [`blindsqli`](blindsqli/) |
| NoSQL injection | ✓ [`nosqlienum`](nosqlienum/) |
| **XSS refletido, armazenado, cego e DOM** | ✓ [`xssprobe`](xssprobe/) |
| **SSTI** | ✓ [`sstiprobe`](sstiprobe/) |
| injeção de comando (RCE) | ✓ [`rceprobe`](rceprobe/) |
| LFI / path traversal | ✓ [`lfiprobe`](lfiprobe/) |
| SSRF | ✓ [`ssrfscan`](ssrfscan/), [`oobcatch`](oobcatch/) |
| upload malicioso | ✓ [`uploadprobe`](uploadprobe/) |
| **XXE** | — |
| **desserialização insegura** | — |
| **injeção em LDAP e em cabeçalho de e-mail** | — |
| **HTTP request smuggling** | ~ [`desync`](desync/) existe; sem regra no motor, e só com aprovação (afeta outros usuários) |

### ERRH / CRYP / BUSL / CLNT / APIT

| teste | cobertura |
|---|---|
| stack trace e mensagem de erro | ~ as sondas usam erro como sinal, mas nenhuma o reporta como achado |
| **padding oracle e cripto fraca** | — |
| **race condition / TOCTOU** | ~ [`racer`](racer/) existe; sem regra no motor, e só com aprovação |
| **lógica de negócio** (preço negativo, pular etapa) | — por natureza, não se generaliza |
| DOM XSS | ✓ [`xssprobe -dom`](xssprobe/) (candidata) + [`navcap`](navcap/) (confirma) |
| Autorização só no cliente | ✓ [`navprobe`](navprobe/) — login sintetizado dentro da página; a API comparada com e sem credencial |
| **postMessage, clickjacking, web storage** | — |
| **GraphQL** (introspecção, batching, profundidade) | ~ [`gqlprobe`](gqlprobe/) e [`gqlsuggest`](gqlsuggest/) existem; sem regra no motor |
| **prompt injection e superfície de IA** | ~ [`promptprobe`](promptprobe/) existe; sem regra no motor |

## As três regras que atravessam o catálogo

Toda ferramenta daqui segue as mesmas três, e elas explicam por que as novas
saíram do jeito que saíram.

**1. Achado precisa de prova, e prova é o que o alvo não produziria sozinho.**
`13*37 = 481` no [`rceprobe`](rceprobe/); os fatores sorteados do
[`sstiprobe`](sstiprobe/); a assinatura de `/etc/passwd` no
[`lfiprobe`](lfiprobe/); o corpo byte a byte idêntico no
[`authzprobe`](authzprobe/). Erro 500 e stack trace mostram que o parâmetro é
processado — não provam nada, e tratá-los como achado enche o relatório de
suspeita que ninguém confirma.

**2. Toda medição precisa de um controle, e sem controle a ferramenta para.**
O "404 falso" do [`dirfuzz`](dirfuzz/) virou a base do `lfiprobe`, o oráculo do
`jwtprobe` (*"este endpoint responde igual com e sem token — parando"*) e o
controle positivo do `authzprobe` (*"o `-seu` responde igual a um inexistente —
parando"*). Parar com um motivo é resultado; concluir sobre uma medição que não
distingue nada é como um relatório afirma cobertura que não teve.

**3. "Nada encontrado" nunca vira "é seguro".** Toda ferramenta encerra dizendo
o que **não** foi testado: as variações que não passaram, os pontos que não foram
marcados, as linhas minificadas que ficaram de fora, as respostas que vieram sob
`429`. **Rate limit não é ausência de vulnerabilidade — é ausência de teste.**

## Como escolher a próxima

A ordem que este arquivo sugere, e o porquê:

1. **TLS e cabeçalhos de segurança** — é a classe nº 1 em *pentest* segundo o
   HackerOne, é `WSTG-CONF`, e é a única lacuna cuja ferramenta é quase toda
   biblioteca padrão.
2. **CORS + atributos de cookie + CSRF** — três coisas pequenas que cabem numa
   ferramenta só ("o que a resposta diz sobre a política de origem e de sessão"),
   e que hoje ninguém aqui olha.
3. **GraphQL** — quando o alvo tem `/graphql`, a introspecção entrega o esquema
   inteiro e o `authzprobe` passa a ter uma lista de objetos para enumerar.
4. **Race condition** — a mais difícil das quatro (exige coordenar requisições
   simultâneas com precisão), e a que mais aparece nos relatórios pagos de 2025.

Antes de escrever qualquer uma delas: [`README.md`](README.md) para as
convenções, [`EVENTOS.md`](EVENTOS.md) para o contrato de saída, e o
[`visual-web/README.md`](visual-web/README.md) para o passo de registrar no
catálogo do painel.
