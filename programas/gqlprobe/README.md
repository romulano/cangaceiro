# gqlprobe — acha o endpoint GraphQL, faz introspecção e mapeia os campos atacáveis (argumentos String candidatos a injeção)

Existe porque um alvo GraphQL não tem "diretórios para fuzzar": a superfície
inteira está atrás de um POST único e só aparece via introspecção. Fuzzar
caminho num alvo desses é trabalho jogado fora — o que importa é a lista de
campos, quais deles recebem argumento String (candidato a injeção) e quais
devolvem objeto de usuário (candidato a exposição de dado).

O que ele NÃO faz: não explora. Ele imprime o mapa e os `cmds` prontos; a
decisão de injetar é humana.

Contrato NDJSON: ../EVENTOS.md (kind = http | finding | loot).
