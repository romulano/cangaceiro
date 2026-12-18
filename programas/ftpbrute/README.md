# ftpbrute — brute force de login FTP

**Substitui:** `hydra -L users.txt -P rockyou.txt ftp://alvo`, e o `ftp` na mão para
conferir se o anônimo está aberto.

**Por que existe:** é o [formbrute](../formbrute/) para a porta 21. A mesma postura —
usuários comuns quando você não sabe quem existe, rockyou por padrão, senhas derivadas do
usuário na frente, todo acerto confirmado — mas com um oráculo que não precisa ser
aprendido: o FTP **diz** se aceitou (230) ou recusou (530).

> **Leia antes de usar:** o playbook põe brute force como **último recurso**
> (`ctf.md` §3, Fase 3). A ferramenta repete esse aviso quando termina sem achar nada.

## Build

```bash
cd programas/ftpbrute && go build -o ftpbrute .
```

## Uso

```bash
ftpbrute 172.20.11.5                      # anônimo + usuários comuns + rockyou
ftpbrute 172.20.11.5 -l backup -max 0     # usuário conhecido, wordlist inteira
ftpbrute alvo.lab:2121 -t 2 -rate 5        # serviço sensível a carga
ftpbrute 172.20.11.5 -tls                 # FTPS explícito (AUTH TLS)
```

Sai com 0 quando achou credencial, 1 quando não achou, 2 em erro de uso.

## O que ele decide sozinho

**Antes de qualquer wordlist, testa acesso ANÔNIMO** (`anonymous` e `ftp`). É grátis, não
gasta tentativa de conta real e é o achado que a wordlist nunca produziria — `anonymous`
não tem senha para adivinhar. Sai como `ftp-anon` (`high`), separado de credencial fraca,
porque a ação que ele pede é outra: anônimo se baixa inteiro agora (`wget -m`), credencial
se reusa nos outros serviços da máquina.

**Detecta servidor que exige TLS.** Um vsftpd com `force_local_ssl` responde 530 a tudo que
não seja anônimo — sem detectar isso, o brute inteiro sai negativo por um motivo que não é
a senha. A ferramenta avisa e manda repetir com `-tls`.

**Usuários** (nesta ordem): `-l`/`-L`, senão 23 comuns de FTP — `anonymous`, `ftp`, `admin`,
`upload`, `backup`, `www`, `webmaster`, `deploy`… Lista de conta de serviço e de deploy,
não de gente: é o que diferencia esta lista da do telnet ou da do SMB.

**Senhas:** rockyou do SecLists, localizada sozinha, as 5000 primeiras (`-max 0` para tudo).
Na frente vão as derivadas do usuário (`backup`, `backup123`, `Backup@123`) e 37 sementes
de CTF.

**Para sozinho no 421.** "Too many connections" e tarpit não são recusa de senha: são o
servidor fechando a porta. Continuar produz tentativa perdida e ruído no log do alvo.

**Depois de entrar** (`-recon`, ligado): `SYST`, `PWD` e a listagem da raiz via PASV. Só
leitura — nada é enviado, criado ou apagado.

## O ritmo é medido antes de começar

Contra um vsftpd real o ritmo foi **1,2 tentativa/s mesmo com 4 conexões**: o
`delay_failed_login` atrasa a resposta de falha de propósito. A fila padrão (23 usuários ×
5000 senhas) levaria **26 horas** — e sem medir isso, você descobre depois de deixar a
ferramenta rodando a noite toda. A ferramenta mede duas tentativas, calcula e diz:

```
[*] ritmo medido: 1.2 tentativa/s com -t 4 (3253 ms por tentativa)
[!] a fila inteira (116035 tentativas) levaria ~26h neste ritmo — o serviço atrasa login falho de propósito
[!] as senhas mais prováveis (derivadas + 37 sementes = 1035 tentativas) saem em ~14m; para o resto caber: -l <usuario>, -max 500, ou -t maior
```

Nada é cortado sozinho: o número e as saídas são ditos, a decisão é sua.

## Saída NDJSON (`-json`)

Contrato em [`../EVENTOS.md`](../EVENTOS.md). Eventos: `begin`, `finding ftp-servico`
(`info`, com o banner), `cred` + `finding ftp-anon` (`high`) no anônimo, `cred` +
`finding ftp-credencial-fraca` (`crit`) em cada credencial confirmada, `loot` com a
listagem, `finding auth-lockout` quando o alvo bloqueia, e `end`.

`ok` no `end` separa fato de pendência: terminar sem achar é `ok:true` com `count:0`;
`ok:false` + `err` é execução que não completou.

## Verificação

`go test ./...` sobe um servidor FTP de mentira com as armadilhas reais — banner
**multilinha** (o vsftpd com mensagem de boas-vindas), 331 antes da senha, 530 na recusa,
421 no limite de conexões — e cobre: acerto encontrado, recusa que **não** vira credencial,
parada no 421, anônimo reconhecido, uma tentativa por chamada (contador no servidor) e o
parse do 227 do PASV. Mais os testes do núcleo compartilhado: ordem da fila, spray e o
controle negativo derrubando um serviço que aceita qualquer credencial.

**Ponta a ponta contra vsftpd real** (`delfer/alpine-ftp-server` em Docker): achou
`backup : princess` (rockyou) e mediu o ritmo de 1,2 tentativa/s citado acima.

O que **não** foi provado: FTPS (`-tls`) não foi exercitado contra servidor real, só o
caminho de detecção; e não há tratamento de FTP sobre IPv6 com PASV estendido (EPSV).
