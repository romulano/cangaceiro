# mssqlprobe — a credencial é aceita pelo SQL Server?

**Substitui:** `mysqlbrute` apontado para a 1433, que fala outro protocolo e
devolve, com razão, `não respondeu como MySQL`.

```bash
cd programas/mssqlprobe && go build -o mssqlprobe .

mssqlprobe 172.20.15.9                               # versão e política de criptografia
mssqlprobe 172.20.15.9 -u sa -p 'Password123!'
mssqlprobe 172.20.15.9 -u sa -P senhas.txt -json
mssqlprobe 172.20.15.9 -U usuarios.txt -p 'Verao2026!' -pausa 1s
```

## Por que existe

O arsenal valida credencial em SMB ([`smbinfo`](../smbinfo/)), HTTP
([`httpbrute`](../httpbrute/)), FTP, MySQL, Telnet, LDAP e Kerberos — e não
tinha nada que falasse **TDS**. Num DC com a 1433 aberta, a ferramenta mais
próxima que existia era o `mysqlbrute`:

```
mysqlbrute: 172.20.15.9:1433 não respondeu como MySQL: i/o timeout
```

MSSQL exposto com `sa` de senha fraca é um dos caminhos mais curtos que existem
numa rede Windows, e ficava fora do alcance do motor.

## Uma pergunta, e parar nela

Ele responde **aceita/recusada** e para. Não executa consulta, não chama
`xp_cmdshell`, não enumera banco. Três razões, e a terceira manda:

1. é o passo que destrava os outros — com a credencial na mão, quem opera decide;
2. o que o motor precisa é do fato `cred valid:true`, que já é entrada das regras existentes;
3. **autenticar e executar são autorizações diferentes.** O arsenal separa ouvir
   de agir em todo lugar (`-ia` × `-ia-executar`, `-brute`, `-aprovar`), e uma
   ferramenta que autentica *e* executa junta as duas numa flag só.

## O protocolo, e por que não um driver

Um driver de banco quer **conectar**: negocia, autentica, abre sessão e espera
executar consulta. Aqui o objetivo para no passo anterior, e o que interessa de
uma recusa é o **número** do erro, que um driver embrulha em texto. Além disso o
repositório inteiro é stdlib — uma dependência externa entraria por causa de uma
ferramenta só.

O que foi implementado ([`tds.go`](tds.go)):

| | |
|---|---|
| `PRELOGIN` (0x12) | versão do servidor e política de criptografia |
| TLS dentro do TDS | o handshake vai **embrulhado** em pacotes TDS |
| `LOGIN7` (0x10) | o pacote de login, com a senha ofuscada como a norma manda |
| tokens da volta | `LOGINACK` (0xAD) = aceito; `ERROR` (0xAA) = recusado |

**O TLS dentro do TDS é a parte que não se adivinha.** Durante o handshake, cada
registro TLS viaja dentro de um pacote TDS do tipo PRELOGIN; depois do
handshake, é o TLS que carrega os pacotes TDS. O cliente anuncia
`ENCRYPTION=ON` de propósito mesmo podendo pedir OFF: assim a sessão inteira
fica cifrada e o código não precisa voltar para texto claro depois do login —
que é a parte mais fácil de errar, e errá-la produz um pacote ilegível que
*parece* senha errada.

**A ofuscação da senha não é criptografia.** O TDS troca os nibbles e aplica XOR
`0xA5`. Isso não protege nada — é justamente por isso que o SQL Server exige TLS
para o pacote de login.

**Os offsets do LOGIN7 são relativos ao início do pacote, não ao blob de dados.**
Errar essa origem faz o servidor ler lixo como nome de usuário e responder
"login failed" — indistinguível de senha errada. É o erro clássico do protocolo,
e por isso há um teste que decodifica o pacote montado campo a campo.

## O que a medição desmentiu

A primeira versão foi escrita supondo que o **State** do erro 18456 separaria
"usuário não existe" (2, 5) de "a conta existe e a senha está errada" (8, 56) —
o que tornaria isto um enumerador de contas de graça.

Contra um SQL Server 2022 real, 45 tentativas com usuários e senhas variados
devolveram todas:

```
erro 18456 state 1
```

State 1 é *"nenhuma informação"*. A Microsoft manda o estado detalhado **apenas
para o log de erros do servidor**; ao cliente remoto vai sempre 1.

Então: **este programa não enumera contas.** O `-U` existe para espalhar uma
senha por vários usuários, não para descobrir quem existe. A tradução dos
estados ficou no código porque vale ao ler o log do SQL Server, e o state 1 é
traduzido pelo que ele é — "o servidor não diz o motivo" — em vez de aparecer
cru, parecendo defeito da ferramenta.

## O freio do bloqueio de conta

Senha errada num login do SQL Server **não** bloqueia conta por padrão — mas
bloqueia quando a política de senha do Windows está aplicada ao login
(`CHECK_POLICY=ON`, padrão desde o SQL 2005).

Por isso o spray é **curto, sequencial e com pausa**, e a senha vai por **fora**
do laço: cada usuário leva no máximo uma tentativa por volta, que é o que mantém
o contador de falhas longe do limite. É a mesma ordem do
[`smbbrute`](../smbbrute/), pelo mesmo motivo: a senha errada custa à conta do
alvo, não a você. Conta bloqueada ou desabilitada **interrompe tudo na hora**.

## Saída

NDJSON pelo contrato de [`../EVENTOS.md`](../EVENTOS.md):

| kind | quando |
|---|---|
| `port` | sempre — com `banner` = versão do SQL Server |
| `cred` | credencial **aceita**, com `valid: true` |
| `finding` `mssql-login-fraco` (`crit`) | a mesma credencial, como achado |
| `finding` `mssql-usuario-existe` (`info`) | só onde o servidor vaza o state detalhado (raro) |

## Opções

| | |
|---|---|
| `-u` / `-U` | usuário / arquivo de usuários |
| `-p` / `-P` | senha / arquivo de senhas |
| `-d <banco>` | banco inicial (padrão `master`) |
| `-pausa <d>` | espera entre tentativas (padrão 300ms) |
| `-max <n>` | teto de tentativas (padrão 60) |
| `-timeout <d>` | timeout por conexão (padrão 8s) |
| `-json` | NDJSON no stdout |
| `-q` | só as linhas de resultado |

## Como o motor chama

Escrever a ferramenta é metade do trabalho; a outra é o motor saber que ela
existe. A 1433 saiu de `servicosSemFerramenta` e entrou em `sondasPorPorta`
([`../ctfmotor/servicos.go`](../ctfmotor/servicos.go)) — sem isso o motor
continuaria pagando chamada de IA e tentativa de forja por uma capacidade já
no disco.

A sonda do motor roda **sem credencial**:

```
mssqlprobe <host>:1433 -timeout 5s -json
```

Não é a mesma economia das outras sondas deste mapa. No MySQL ou no FTP a
tentativa única (`root` sem senha, `anonymous`) não custa nada a ninguém. No SQL
Server, senha errada conta para o bloqueio da conta quando o login tem
`CHECK_POLICY=ON`, e `sa` é a conta mais valiosa e mais vigiada do servidor:
bloqueá-la fecha o caminho para quem vier depois. O PRELOGIN já entrega versão e
política de criptografia, que é o fato de que as regras seguintes precisam.
Tentar senha é decisão de quem opera, com `-u`/`-p` explícito.

Não há card em `ctfmotor/json/`: a regra `sonda-servico` já está na esteira (o
card mora no arquivo do `mysqlbrute`) e despacha o mapa inteiro — a esteira
impõe uma etapa por regra, não por ferramenta. É o mesmo arranjo do `ftpbrute`
e do `telnetbrute`.
