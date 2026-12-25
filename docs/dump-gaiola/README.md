# Dumps da Gaiola (RAG) — versionados em PARTES

> Os dumps SQL são grandes (embeddings bge-m3, vector(1024)). Para não guardar um
> blob único de dezenas de MB no histórico git, cada `.sql` é fatiado em partes de
> ~8m (`*.sql.partNN`) e só as partes entram no git. O `.sql` inteiro fica no
> disco (gitignored) e é reconstruído concatenando as partes em ordem.

## Reassemblar e restaurar

```bash
# 1) remonta o .sql a partir das partes (a ordem partNN garante a sequência):
cat NOME.sql.part* > NOME.sql
# 2) confere a integridade (compare com o sha256 do manifesto abaixo):
sha256sum NOME.sql
# 3) restaura numa Gaiola compatível (Postgres 17 + pgvector). O cabeçalho de
#    cada dump traz o DELETE para remover as linhas antes, se já existirem:
docker exec -i -e PGPASSWORD="$GAIOLA_PG_SENHA" gaiola-postgres-1 \
  psql -h 127.0.0.1 -U gaiola -d gaiola -v ON_ERROR_STOP=1 -f - < NOME.sql
```

## Manifesto

| Dump | Cobre | Tamanho | Partes | sha256 (do .sql inteiro) |
|------|-------|--------:|-------:|--------------------------|
| `gaiola-conhecimento-novos-20261224-183708.sql` | origem=seed-arsenal-2026-12 (arsenal/pesquisa) — 852 docs | 14M | 2 | `fa68ca058e4423331223ce94549419b13b75cc98b858b238acc8bb4bdb72a2de` |
| `gaiola-conhecimento-novos-seed-topicos-20261224-235621.sql` | origem=seed-topicos-2026-12 (tópicos partes 7-21: wp, supabase, jwt, php, laravel, python, node, terraform, bancos, oauth, graphql, ci/cd, smuggling, cve-criticas) — 507 docs | 11M | 2 | `3987a65352d4dd8392f367f0283df50b81a4f256561916f29fdaddf4435a798c` |
| `gaiola-full-20261224-183708.sql` | snapshot COMPLETO da Gaiola (todas as coleções) | 45M | 6 | `9e4753d6406e872ed054fdc40b25cb9197e161495234edf27c860c00cff4f4df` |
