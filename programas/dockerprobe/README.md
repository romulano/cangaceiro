# dockerprobe — API do Docker Engine exposta sem autenticação (2375/2376) = root no host

Um Docker Engine remoto aberto é comprometimento total do host: dá para subir um
contêiner privilegiado montando `/` do host. A ferramenta confirma a exposição e, como
prova do impacto, lista contêineres e imagens.

## Método

Consulta `/_ping`, `/version` e `/info`. Sem `-p`, testa `2375` (http) e `2376` (https).
**Só vira achado (`crit`)** quando a resposta é inequivocamente do Docker — JSON de
`/version` com `ApiVersion`, cabeçalho `Api-Version`, ou `/_ping` devolvendo `OK` com esse
cabeçalho. Depois coleta `/containers/json` e `/images/json` como `loot`.

## Uso

```
dockerprobe -t 172.16.10.10
dockerprobe -t 10.0.0.5 -p 2375
dockerprobe -t host -p 2376 -esquema https -k -json
```

## O que prova / não prova

- **Prova:** daemon Docker acessível sem auth → controle do daemon = root no host. O
  `finding` traz os comandos de impacto (`docker -H host:porta ps` e o `run --privileged`
  com `/` montado) para o operador validar.
- **Não prova:** exposição protegida por mTLS (2376 com cert de cliente) — aí `/version`
  não responde sem o certificado e a ferramenta não acusa.
- Não executa nada no alvo além de GETs de leitura; **não cria contêiner**.

`-json`: NDJSON em stdout (ver `../EVENTOS.md`). Emite `port`, `finding` `docker-api-exposed`
e `loot`.
