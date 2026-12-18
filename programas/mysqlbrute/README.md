# mysqlbrute — brute force de login MySQL/MariaDB

**Substitui:** `hydra -L users.txt -P rockyou.txt mysql://alvo` e o `mysql -h ... -u root -p`
tentado na mão até acertar.

**Por que existe:** é o [formbrute](../formbrute/) para a porta 3306 — e, depois de entrar,
faz o que o formbrute não teria como fazer: **lê `mysql.user`**. Os hashes de lá saem como
eventos `hash`, prontos para o [hashcrack](../hashcrack/), e a senha do root do banco
reaparece no SSH da mesma máquina mais vezes do que deveria.

> **Leia antes de usar:** o playbook põe brute force como **último recurso**
> (`ctf.md` §3, Fase 3). Num alvo com MySQL exposto, procure antes por `wp-config.php`,
> `.env` e backup `.sql` — a credencial costuma estar escrita em algum deles.

## Build

```bash
cd programas/mysqlbrute && go build -o mysqlbrute .
```

## Uso

```bash
mysqlbrute 172.20.11.5                    # senha vazia + usuários comuns + rockyou
mysqlbrute 172.20.11.5 -l root -max 0     # root, wordlist inteira
mysqlbrute alvo.lab -l wordpress -p 'senha-do-wp-config'   # confere credencial vazada
mysqlbrute 172.20.11.5 -json | tee ctf-01/logs/mysqlbrute.ndjson
```

Sai com 0 quando achou credencial, 1 quando não achou, 2 em erro de uso.

## O que ele decide sozinho

**Antes da wordlist, testa SENHA VAZIA em todos os usuários.** É a instalação padrão do
MariaDB em container de CTF, e nenhuma wordlist a contém — porque `""` não está em wordlist
nenhuma. Sai como `mysql-sem-senha` (`crit`), separado de credencial fraca: um banco que
entra sem senha não pede "reuse a senha", pede "dumpe agora".

**Fala os três plugins que aparecem na prática:**

| plugin | onde aparece | o que a ferramenta faz |
|---|---|---|
| `mysql_native_password` | MariaDB, MySQL 5.x | SHA1 encadeado |
| `caching_sha2_password` | **padrão do MySQL 8** | fast auth e, quando o cache está vazio, **full auth**: pede a chave pública RSA do servidor e manda a senha cifrada (OAEP) |
| `sha256_password` | instalação endurecida | mesmo caminho de chave pública |

O full auth não é detalhe: num MySQL 8 recém-subido o cache está vazio, e sem esse caminho
**toda** tentativa morreria sem veredito — senha certa e errada dariam o mesmo resultado.

**Usuários:** `-l`/`-L`, senão 30 comuns de banco — `root`, `mysql`, `admin`, `dbadmin`,
`wordpress`, `laravel`, `zabbix`, `grafana`, `jenkins`… **Senhas:** rockyou (as 5000
primeiras; `-max 0` para tudo), com sementes e derivadas do usuário na frente.

**Distingue recusa de bloqueio, e é o que decide continuar ou parar:**

| erro | significado | ação |
|---|---|---|
| 1045 | senha errada | continua a fila |
| 1044 | autenticou; só o banco foi negado | **acerto** |
| 1130 | este host não pode conectar com esse usuário | **para** |
| 1129 | host bloqueado por `max_connect_errors` | **para** |
| 1040 / 1226 | limite de conexões / da conta | **para** |
| 3159 | exige TLS | **para**, mandando repetir com `-tls` |

Martelar 1129 ou 1130 daria o mesmo erro pela wordlist inteira e só aprofundaria o bloqueio
do seu IP.

**Depois de entrar** (`-recon`, ligado; só `SELECT` e `SHOW`): versão, usuário atual,
hostname, datadir, bancos, `SHOW GRANTS` e `mysql.user` — cada conta vira evento `user` e
cada hash vira evento `hash`, com `finding mysql-hashes-lidos` (`high`) resumindo.

## Saída NDJSON (`-json`)

Contrato em [`../EVENTOS.md`](../EVENTOS.md). Eventos: `begin`, `finding mysql-servico`
(`info`), `cred` + `finding mysql-sem-senha` (`crit`) ou `mysql-credencial-fraca` (`crit`),
`loot` (bancos e versão), `user` e `hash` por conta de `mysql.user`,
`finding auth-lockout` quando o alvo bloqueia, e `end`.

## Verificação

`go test ./...`: determinismo e tamanho das respostas de autenticação (native e
caching_sha2), senha vazia mandando resposta **vazia** (e não o hash de `""`), parse do
handshake v10 com o salt em duas partes concatenadas, ERR no lugar do handshake virando
erro tipado (1129), a tabela inteira de classificação de erro e o `length-encoded`.

**Ponta a ponta contra bancos reais em Docker:**

- **MariaDB 11.8** — achou `root : princess` pela rockyou, leu 5 bancos, os grants e 6
  hashes de `mysql.user`;
- **MySQL 8.4** (`caching_sha2_password`, cache vazio, full auth com RSA) — achou
  `root : trustno1` na posição 1001 da rockyou e leu os hashes `$A$005$…`.

O que **não** foi provado: `-tls` não foi exercitado contra servidor com
`require_secure_transport`; e o `-recon` assume protocolo de texto no resultset (sem
`CLIENT_DEPRECATE_EOF`), que é o que MariaDB e MySQL 8 negociam aqui, mas não é universal.
