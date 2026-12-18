# smbbrute — password spray de SMB

**Substitui:** `nxc smb <alvo> -u users.txt -p senhas.txt`, `hydra smb://`.

**Por que existe, e por que é diferente dos outros três:** o [smbinfo](../smbinfo/) valida
uma credencial que você **já tem**; aqui se procura a credencial. E, dos quatro brutes desta
família, este é o único em que errar a senha **custa à conta do outro**: um domínio Windows
bloqueia depois de N erros (padrão 10 no AD; 3 em muita política corporativa), e conta
bloqueada derruba o usuário legítimo, fecha o caminho lateral e queima a máquina.

> **Leia antes de usar:** brute force é último recurso (`ctf.md` §3, Fase 3). Em SMB isso
> vale em dobro. Se você já tem a credencial, use o `smbinfo` — ele não gasta tentativa.

## Build

```bash
cd programas/smbbrute && go build -o smbbrute .
```

## Uso

```bash
smbbrute 172.20.2.67                                    # fingerprint + spray curto
smbbrute 172.20.2.67 -L usuarios.txt -p 'Verao@2025'    # spray de UMA senha (o modo seguro)
smbbrute dc01.corp.lab -d CORP -L usuarios.txt -rate 0.5 -t 1
```

Sai com 0 quando achou credencial, 1 quando não achou, 2 em erro de uso.

## O que muda por causa do bloqueio

- **Spray é o padrão** e não se desliga por acidente: uma senha para TODOS os usuários,
  depois a próxima. É o que mantém baixa a contagem de erros **por conta** enquanto se
  cobre a lista inteira. `-por-usuario` existe, avisa e é desaconselhado.
- **A wordlist padrão é CURTA** — `-max 60`, não 5000. Spray com wordlist grande é sinônimo
  de conta bloqueada, não de credencial encontrada.
- **Antes de atacar, a ferramenta diz quantas tentativas cada conta vai receber** e alerta
  quando esse número passa do limite típico de política:

  ```
  [*] modo spray, 105 tentativa(s) por conta, 3 conexões em paralelo
  [!] ATENÇÃO: 105 tentativas por conta. Política de bloqueio típica é 3 a 10 — se este alvo
      tiver uma, contas vão travar. Para spray seguro: -p 'UmaSenhaSó' ou -max 3
  ```
- **`STATUS_ACCOUNT_LOCKED_OUT` para tudo na hora**, com `finding auth-lockout`.

## A tabela de status é a ferramenta

O oráculo é o NT_STATUS do SESSION_SETUP — nenhuma heurística no meio:

| status | veredito | por quê |
|---|---|---|
| `STATUS_SUCCESS` | **acerto** | autenticou |
| `STATUS_PASSWORD_EXPIRED` / `MUST_CHANGE` | **acerto** | a senha está CERTA; o logon foi recusado por política |
| `STATUS_ACCOUNT_DISABLED` / `RESTRICTION` / `INVALID_LOGON_HOURS` / `INVALID_WORKSTATION` / `ACCOUNT_EXPIRED` | **acerto** | idem — reportar como falha jogaria fora a única senha correta da varredura |
| `STATUS_LOGON_FAILURE` | recusa | a recusa normal |
| `STATUS_ACCOUNT_LOCKED_OUT` | **parar** | continuar trava contas de gente real |
| `STATUS_ACCESS_DENIED` / `NOT_SUPPORTED` / `NO_LOGON_SERVERS` | **parar** | o alvo recusa o logon independentemente da senha |
| qualquer outro | indefinido | o único veredito honesto para "não sei o que é isto" |

## Antes do spray

**Fingerprint anônimo** (o mesmo do smbinfo): dialeto, host, domínio, SO, signing e
**null-auth**. Sessão nula aceita vira `finding smb-null` (`med`) com o comando de
enumeração — enumerar é sempre melhor que gastar tentativa de conta.

**O domínio anunciado pelo alvo vira o padrão.** Autenticar com domínio errado devolve
`LOGON_FAILURE` para a senha **certa**, e a varredura inteira sai negativa por um motivo que
não é a senha. `-d` força outro.

## Saída NDJSON (`-json`)

Contrato em [`../EVENTOS.md`](../EVENTOS.md). Eventos: `begin`, `host` (fingerprint),
`finding smb-null` (`med`), `cred` + `finding smb-credencial-fraca` (`crit`) com o comando
do smbinfo pronto para medir o alcance, `finding auth-lockout`, e `end`.

## Verificação

`go test ./...`: a tabela de status inteira (incluindo os quatro "senha certa, logon
recusado"), status desconhecido virando indefinido, e o NTLM da senha vazia contra a
constante canônica `31d6cfe0…`.

**Ponta a ponta contra Samba real** (`dperson/samba` em Docker): fingerprint completo,
sessão nula detectada e `backup : princess` encontrado com `STATUS_SUCCESS`.

Esse teste real pegou um **bug que nenhum teste sintético pegaria**: fora de domínio, o
Samba manda o AV_PAIR de domínio com bytes nulos, que viravam a string `"\x00"`. Usada como
domínio NTLM, ela fazia a credencial **certa** dar `LOGON_FAILURE`. Hoje há sanitização e um
teste de regressão (`TestLimparNomeTiraLixoDoAVPair`).

O que **não** foi provado: não houve teste contra um DC Windows real — política de bloqueio,
`PASSWORD_MUST_CHANGE` e Kerberos exigiriam um. Enumeração de shares e RID brute continuam
fora de escopo (exigem DCE/RPC), como no smbinfo.
