# lab/ — o laboratório mora em `labs/lab-prog-gitdump/`

Esta pasta ficou como marcador. O laboratório de verdade é o de sempre, em
Docker, e monta **um repositório Git real** (com o binário `git`) servido em
quatro estados pelo mesmo servidor estático:

```bash
docker compose -f ../../../labs/lab-prog-gitdump/docker-compose.yml up -d --build
```

| porta | estado |
|---|---|
| 13120 | vulnerável: `.git/` e `.svn/` no docroot |
| 13121 | corrigido: 404 para qualquer segmento começando em ponto |
| 13122 | mentiroso: fallback de SPA responde 200 para tudo |
| 13123 | o mesmo repositório depois do `git gc`: tudo dentro de um packfile |

Os números medidos contra cada um estão na tabela *Como isto foi validado* do
`README.md` desta ferramenta.
