# sshcred — a credencial de SSH que a máquina já entregou

Usa um par **usuário + senha** (ou uma chave privada) que outra etapa já
descobriu, autentica **uma vez** e mede o que aquele acesso abre.

Substitui: `sshpass -p '<senha>' ssh user@host` seguido do punhado de comandos
que todo mundo digita nos primeiros trinta segundos de uma sessão (`id`,
`sudo -l`, `getcap`, `cat user.txt`).

## Por que existe

A porta 22 era intocável no repertório deste repositório, e por um motivo bom: o
que o SSH oferece de graça é **adivinhação** — brute force e spray, barulhentos,
registrados no authlog do alvo e quase nunca o caminho pretendido.

Só que o caso da **Lab-A** não era esse. O dump de `access_logs`, legível com a
chave anon publicada no bundle, trazia:

```
sshpass -p 'Bkp@Server#2024' ssh rhbackup@172.20.4.115 -p 22 ./backup.sh
```

Usuário, senha e serviço — publicados pela própria aplicação. Recusar o login ali
não protegia ninguém: só transformava o passo final da máquina em trabalho
manual, depois de o motor ter feito todo o trabalho difícil de achar a
credencial.

A separação que esta ferramenta implementa é **usar × adivinhar**:

- **usar** o que já se sabe: uma tentativa, um método, um host;
- **adivinhar**: não existe aqui. Não há flag de wordlist, de lista de usuários
  nem de repetição — e não é omissão, é o desenho.

## Uso

```
sshcred <host> -u <usuário> -pw <senha> [opções]
sshcred <host> -u <usuário> -key <arquivo> [opções]
```

| opção | o que faz |
|---|---|
| `-u, -user <nome>` | usuário (obrigatório) |
| `-pw, -senha <s>` | senha em texto puro (exclusivo com `-key`) |
| `-key <arquivo>` | chave privada (exclusivo com `-pw`) |
| `-port <n>` | porta do SSH (padrão: 22) |
| `-recon` / `-no-recon` | leitura pós-login (padrão: ligada) |
| `-c, -cmd <comando>` | executa um comando extra e devolve a saída |
| `-timeout <s>` | timeout de conexão e de cada comando (padrão: 15) |
| `-json` | NDJSON no stdout, conforme [`../EVENTOS.md`](../EVENTOS.md) |

### O que o `-recon` lê

Tudo de leitura, nada de escrita: `id`, `hostname`, `uname -a`, `ls -la ~`,
`cat ~/user.txt` (e `/home/*/user.txt`), `sudo -n -l` e `getcap -r /`.

O `-n` do sudo é deliberado: sem ele, o sudo pede senha e a sessão trava
esperando um terminal que não existe. Com ele, a saída mostra exatamente o que o
usuário pode fazer **de graça**.

Aprofundar continua sendo trabalho do [`privesc`](../privesc/), que tem gate
próprio (`-escalar`) porque escreve no alvo.

### Capabilities: o que o GTFOBins não cobre

A seção `capabilities` do GTFOBins só documenta `cap_setuid`. Um binário com
`cap_dac_override` saía do enumerador sem comando nenhum — foi exatamente o caso
da Lab-A, onde o `gdb` tinha essa capability e o caminho era ler `/root`
direto, sem virar root:

```
gdb -nx -ex "set pagination off" -ex "python print(open('/root/r0Ot.txt').read())" -ex quit
```

O `sshcred` traduz a capability no que ela **dá** (`cap_dac_override` e
`cap_dac_read_search` = leitura arbitrária) e monta o comando para os
interpretadores embutidos: `gdb`, `python`, `perl`, `ruby`, `node`, `php`,
`tclsh`. Capability que não escala — `cap_net_raw` em `ping` e `mtr-packet`, que
está em toda instalação — não vira achado.

## Eventos (`-json`)

| kind | quando |
|---|---|
| `cred` | **só** quando o alvo aceitou: `valid:true`, `service:"ssh"`, `admin` se uid 0 |
| `session` | o login que se abriu (`id`, `remote`) |
| `finding` `ssh-acesso` | `crit`, com `cmds` para repetir o acesso à mão |
| `finding` `flag` | `flag{…}` lido no alvo |
| `finding` `privesc-cap` | capability perigosa, com o comando de leitura quando cabe |
| `finding` `privesc-sudo` / `privesc-sudo-all` | sudo sem senha |
| `loot` | o home listado e a saída do `-cmd` |

Tentativa **recusada não emite `cred`**: sai `end` com `ok:false` e status 1. A
ausência do fato é o fato.

O `argv` do evento `begin` vai **inteiro, com a senha**. Ele já saiu redigido
(`***`), e o resultado era um comando que não se reexecutava: reproduzir a etapa
a partir do log exigia lembrar a senha e digitá-la de volta. A credencial de uma
máquina de CTF é resultado — está no dump de fatos, na trilha e no writeup —, não
segredo a esconder de quem a obteve. Com `-key`, o campo `secret` leva o
**caminho** da chave, nunca o conteúdo (aí é arquivo, não valor).

## No motor

A regra `ssh-cred` do [`ctfmotor`](../ctfmotor/) propõe o login quando há
credencial usuário+senha conhecida e a 22 aberta. Ela é a única que marca a ação
como autorizada a tocar a porta 22 (`SSHOK`); qualquer outra continua recusada
pelo `Guard`.

- credencial com `service: ssh` (o web-loot reconhece `sshpass -p '…' ssh
  user@host`) autoriza a si mesma;
- credencial de domínio ou vinda de outro serviço exige `-ssh` explícito;
- hash (`nthash`) nunca entra — não autentica em SSH, e a tentativa só queimaria
  uma linha no authlog;
- teto de 4 tentativas por host, com o corte registrado na trilha.

## Testes

```
go test ./...
```

Os testes sobem um **servidor SSH em processo** que conta tentativas de
autenticação: é a verificação do trilho central — uma execução, uma tentativa. Se
a ferramenta algum dia ganhar retry ou fallback de método, o contador denuncia.

## Dependência

`golang.org/x/crypto/ssh`. É a única ferramenta do repositório que não é
stdlib-pura: falar SSH na mão não é razoável, e a alternativa (`exec` do `ssh` do
sistema com `sshpass`) exigiria um binário que nem sempre está instalado e daria
menos controle sobre "uma tentativa só".
