# oobcatch — catcher de interações out-of-band (HTTP)

Sobe um servidor HTTP que aceita **qualquer método e qualquer caminho**, responde na hora e
registra a requisição inteira: origem, método, caminho, headers e corpo. Cada hit vira também
um arquivo em `-l`, para o writeup.

Existe porque `python3 -m http.server` não registra headers, corpo nem origem, e o
`revlistener` é TCP cru — um cliente HTTP fica pendurado esperando resposta que nunca vem.

## Quando usar

O denominador comum é **interação cega**: você provocou algo e precisa provar que aconteceu.

- **SSRF cega** — o alvo busca `http://<você>:8000/x` e some. O hit prova a busca e o
  `User-Agent` costuma entregar a stack do back-end.
- **Prompt injection num agente** — o agente "leu" a instrução e chamou a URL.
- **XSS com exfiltração** — o payload manda `document.cookie` no caminho ou no corpo.
- **Webhook que ninguém sabe se dispara.**
- **Segundo estágio** — com `-d`, serve o payload que o alvo vai buscar, no mesmo processo
  que registra a busca.

## Uso

```bash
oobcatch                                    # 0.0.0.0:8000, hits em ./oob-logs/
oobcatch -p 9001 -only /exfil               # só registra caminhos que contenham /exfil
oobcatch -d ./payloads -r ''                # serve arquivos; sem correspondência, corpo vazio
oobcatch -code 302 -rh "Location: http://alvo/admin"   # redireciona quem chegar
oobcatch -json | jq -c .                    # NDJSON, um evento por hit
```

| opção | o que faz |
|---|---|
| `-p`, `-b` | porta e endereço de bind (padrão `0.0.0.0:8000`) |
| `-l` | diretório onde cada hit vira arquivo (padrão `./oob-logs`) |
| `-d` | serve arquivos deste diretório (payload de segundo estágio) |
| `-only` | filtra por substring do caminho — silencia varredura de fundo |
| `-code`, `-ct`, `-r`, `-rh` | molda a resposta sintética (status, Content-Type, corpo, headers) |
| `-maxbody` | teto de corpo lido por requisição (padrão 1 MiB) |
| `-q` | só a linha de resumo por hit |
| `-json` | NDJSON em stdout, conforme [`../EVENTOS.md`](../EVENTOS.md) |

## Verificação

Exercitada em 4 máquinas (`ctf-13`, `330`, `336`, `339`) para confirmar SSRF cega e leitura
de link por bot. Emite NDJSON, mas **não está no catálogo do `ctfmotor`**: o motor decide o
que rodar contra o alvo, e um catcher precisa estar de pé *antes* do payload — quem decide
isso é você.

## Cuidado

O bind padrão é `0.0.0.0`. Numa rede de laboratório isso é o que se quer; em qualquer outra,
prefira `-b` com o endereço da interface da VPN.
