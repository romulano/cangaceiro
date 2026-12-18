# mongoprobe — cliente MongoDB para enumeração em CTF

Substituto de `mongosh`/`mongo`/`pymongo`, em Go puro e sem dependência externa.

Existe porque nenhum dos três estava instalado no host e a **trainer-04**
dependia de ler uma coleção autenticada (`vault`) num Mongo publicado em
`0.0.0.0:27017`. O playbook manda o contrário de improvisar um one-liner:
ferramenta que falta vira programa em `programas/`, reutilizável na próxima
máquina.

## O que faz

- descobre se a porta aceita **conexão anônima** e, separadamente, se ela aceita
  **comando** sem credencial (não é a mesma pergunta — ver abaixo);
- valida credencial (SCRAM-SHA-1 e SCRAM-SHA-256);
- lista bases, coleções e contagem de documentos;
- despeja documentos (`-dump`), com limite por coleção e um `.json` por coleção
  em `-o <dir>`;
- emite NDJSON no contrato de [`../EVENTOS.md`](../EVENTOS.md) com `-json`.

## O que NÃO faz, de propósito

Escrita, agregação, índices, transações, descoberta de replica set e TLS. Cada um
é superfície que não se usa em CTF e código que precisaria de manutenção.

## Uso

```bash
go build -o mongoprobe .

# a base aceita conexão anônima? o que ela tem?
mongoprobe 172.20.13.194 -recon

# credencial achada num .env exposto: valida e despeja tudo em loot/
mongoprobe 172.20.13.194 -u marina -p 'senha' -authdb discoveryportal \
    -dump -o trainer-04/loot/mongo

# uma coleção só, em NDJSON, para o ctfmotor consumir
mongoprobe 172.20.13.194 -u marina -p 'senha' -db discoveryportal -c vault -dump -json
```

O alvo pode vir antes ou depois das flags. A porta padrão é 27017.

## "Aceita conexão anônima" ≠ "está sem autenticação"

A distinção custou um falso positivo e vale ser explícita: o MongoDB **com**
autenticação ligada completa o handshake normalmente e só recusa no primeiro
comando (`command listDatabases requires authentication`).

A primeira versão emitia `mongo-unauth sev=high` logo depois de conectar, o que
transformava todo Mongo autenticado do mundo em achado grave — inclusive o da
própria trainer-04, cujo `docker-compose.yml` declara
`MONGO_INITDB_ROOT_USERNAME`. Quem pegou foi o `labs/lab-discovery`: o `stderr`
dizia `requires authentication` três linhas abaixo do achado que afirmava o
contrário. No alvo real o defeito nunca apareceu, porque lá a ferramenta só foi
usada **com** credencial.

Hoje o oráculo é o comando administrativo ter **funcionado** sem credencial:

| situação | evento | severidade |
|---|---|---|
| `listDatabases` aceito sem credencial | `mongo-unauth` | `high` |
| `listDatabases` recusado por falta de credencial | `mongo-auth-exigida` | `med` |
| erro de rede, timeout, versão | nenhum achado | — |

O terceiro caso é deliberado: erro de transporte não é fato sobre a postura do
alvo, e tratá-lo como "exige autenticação" seria inventar.

O fallback "sem permissão para listar bases; seguindo com `-authdb`" só vale
**com** credencial — é o caso comum de conta de aplicação com acesso só à própria
base. Anônimo, a recusa é o fato e tem de subir.

## Eventos emitidos

`begin` · `end` (sempre, inclusive em erro, com `ok:false` e `err`) ·
`cred` (credencial validada) · `finding` (`mongo-unauth`, `mongo-auth-exigida`) ·
`loot` (uma por coleção contada e uma por documento despejado).
