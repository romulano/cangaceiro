# telnetbrute — brute force de login Telnet

**Substitui:** `hydra -L users.txt -P rockyou.txt telnet://alvo` e o `telnet` na mão em
equipamento que ninguém sabe a senha.

**Por que existe:** é o [formbrute](../formbrute/) para a porta 23 — e, dos quatro brutes
desta família, o único que precisa mesmo de oráculo. FTP responde 230, MySQL responde OK,
SMB responde `STATUS_SUCCESS`; **telnet não responde nada**: é um terminal burro, e "entrei"
ou "não entrei" só existe no texto que o outro lado desenhou na tela.

> **Leia antes de usar:** brute force é último recurso (`ctf.md` §3, Fase 3).

## Build

```bash
cd programas/telnetbrute && go build -o telnetbrute .
```

## Uso

```bash
telnetbrute 172.20.11.5                    # usuários comuns + rockyou
telnetbrute 172.20.11.5 -l root -max 1000  # usuário conhecido
telnetbrute 10.0.0.1 -espera 8s -t 1       # equipamento lento, uma sessão por vez
```

Sai com 0 quando achou credencial, 1 quando não achou, 2 em erro de uso.

## A prova é o eco, não o prompt

Depois de mandar a senha, a ferramenta **executa** um eco com um valor combinado. Se o valor
volta, existe uma shell do outro lado. É a mesma ideia do `13*37` do [rceprobe](../rceprobe/)
e do `id -u` do [sshcred](../sshcred/): o resultado prova, o texto não.

E o valor vai **partido**: o comando enviado é `echo AAA""BBB` e a marca procurada é
`AAABBB`. O motivo é um falso positivo real, que só apareceu contra um `telnetd` de verdade:
**o terminal ecoa o que você digita**, inclusive no prompt de login. A primeira versão
procurava a marca no texto recebido, achava-a no próprio eco e reportou `root:root` como
válida num alvo cuja senha era `monkey`. Com a marca partida, o eco (que carrega as aspas)
não casa e só a saída da shell casa. Há teste de regressão para isso.

Quando há prompt de shell mas o eco não volta (CLI restrita de switch/DVR), a ferramenta
ainda reporta acerto — dizendo no detalhe que o eco não confirmou.

## O que ele detecta antes de qualquer wordlist

- **Serviço sem autenticação**: conectar já cai numa shell. Sai como `telnet-sem-auth`
  (`crit`) e a ferramenta encerra — não há o que adivinhar.
- **Serviço que pede só senha** (roteador, switch, DVR): a fila vira só de senhas, em vez de
  multiplicar por 26 usuários que não existem.
- **Recusa antes do prompt de senha** (conta bloqueada, `securetty` recusando root por
  telnet, conta inexistente): é recusa — e devolvê-la ali evita mandar a senha para o prompt
  de LOGIN, que desalinha a sessão e faz a tentativa seguinte responder por motivo errado.

## Negociação IAC

O servidor manda opções binárias (`IAC DO ECHO`, `IAC WILL SGA`) misturadas ao texto. Quem
não responde fica esperando um prompt que já passou; quem não filtra os bytes acaba
comparando lixo binário com `"login:"`. Aqui a resposta padrão é recusar tudo (`DONT`/`WONT`),
exceto SGA e ECHO do servidor, que é o mínimo para a linha de comando funcionar.

## Usuários e senhas

**Usuários:** `-l`/`-L`, senão 26 comuns de **equipamento** — `root`, `admin`, `ubnt`, `pi`,
`cisco`, `supervisor`, `installer`, `666666`, `888888`… Quem ainda fala telnet é roteador,
switch, DVR, câmera e appliance antigo, e a lista reflete isso.

**Senhas:** rockyou (as 5000 primeiras; `-max 0` para tudo), com 37 sementes e as derivadas
do usuário na frente.

**Depois de entrar** (`-recon`, ligado): `id; uname -a`, ou o que você passar em `-c`. Só
leitura. `uid=0` vira `finding telnet-root` (`crit`).

## Saída NDJSON (`-json`)

Contrato em [`../EVENTOS.md`](../EVENTOS.md). Eventos: `begin`, `finding telnet-servico`
(`info` — a credencial trafega em texto puro), `finding telnet-sem-auth` (`crit`), `cred` +
`finding telnet-credencial-fraca` (`crit`), `loot` com a saída do recon,
`finding telnet-root` (`crit`), `finding auth-lockout`, e `end`.

## Verificação

`go test ./...` sobe um telnetd de mentira com as armadilhas reais — negociação IAC no meio
do texto, **eco de tudo que o cliente digita** e recusa que vem antes da senha — e cobre:
acerto provado por eco, **senha errada não virando acerto mesmo com o terminal ecoando**
(a regressão do falso positivo), recusa antes da senha, serviço que pede só senha, serviço
sem autenticação, filtro de IAC e uma tentativa por chamada (contador no servidor).

**Ponta a ponta contra `busybox telnetd` real** (Alpine em Docker): achou
`operador : monkey`, provou por eco e o recon devolveu `uid=1000(operador)`.

Esse teste real produziu os dois consertos citados acima (o eco e a recusa antes da senha).

O que **não** foi provado: nada foi testado contra CLI de equipamento de verdade (Cisco IOS,
MikroTik) — o caminho "prompt de shell sem eco" existe, mas não foi exercitado; e telnet
sobre TLS (porta 992) não é suportado.
