package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

func uso() {
	w := os.Stderr
	fmt.Fprint(w, `apisurf — a superfície de API que a wordlist não acha

Junta TRÊS fontes num corpus único de requisições reais:

  spec    OpenAPI 3.x / Swagger 2.0 / Postman v2.1 (JSON): caminho, método e o
          menor corpo válido, com $ref resolvido e ciclo detectado.
  HAR     as requisições que o navegador de fato fez — e, dentro das RESPOSTAS,
          os identificadores válidos (UUID, ULID, ObjectId, id, slug) indexados
          pelo caminho JSON onde apareceram. É o que preenche os {id} da spec.
  bundle  as rotas e as SERVER ACTIONS do Next.js escondidas nos chunks de
          /_next/static: 40 hex que não tem rota, não tem spec e NÃO é protegida
          pelo middleware.

Os três controles são medidos ANTES de qualquer invocação, e cada um tem a sua
parada:
  C1  dois Next-Action de 40 hex INVENTADOS têm que dar o mesmo "não".
      Falhou -> nenhuma ação é invocada.
  C2  dois argumentos inexistentes DIFERENTES na mesma ação.
      Digests diferentes -> o digest é REPROVADO como oráculo e nenhum achado
      pode sair de diferença de digest.
  C3  três caminhos impossíveis por prefixo (status, len, title e SimHash).
      Sem oráculo -> o prefixo inteiro para e as rotas dele saem NÃO TESTADAS.

500 com {"digest"} NUNCA é achado. Status sozinho não conclui nada.

USO
  apisurf -u <url> [-spec arq|url] [-har arq] [-nav dir] [-rotas a,b,c]
          [-acoes] [-invocar] [-como hdr|@arq] [-out dir] [-rate n] [-json]

FLAGS
  -u <url>          a raiz do alvo. Dela saem as rotas a visitar, os <script src>
                    a minerar e a base do "404 falso" por prefixo.
  -spec <arq|url>   OpenAPI 3.x, Swagger 2.0 ou Postman v2.1, EM JSON. YAML é
                    recusada com o motivo e status != 0 — não há parser na stdlib
                    e heurística de YAML produz spec meio lida.
  -har <arq>        HAR 1.2 do DevTools.
  -nav <dir>        diretório do navcap (rede.json + corpos/), que já traz os
                    bundles baixados.
  -rotas <a,b,c>    as rotas cujos chunks minerar (ou @arquivo). Padrão: só a de
                    -u. É a flag que fecha o falso negativo mais caro: o App
                    Router faz code-split por rota, e quem minerar só a raiz
                    extrai 3 de 14 ações — as outras 11 viram "não vulneráveis"
                    sem que ninguém tenha mandado uma requisição.
  -acoes            ligar a mineração (e, com -invocar, a execução) de Server
                    Action do Next.js.
  -invocar          MANDAR as requisições. DESLIGADA por padrão: sem ela o único
                    tráfego é o GET dos bundles, que é o que o navegador do
                    avaliador já faz.
  -como <hdr|@arq>  a identidade, mesma forma do authzprobe: "Cookie: …" ou
                    "Authorization: Bearer …". Sem ela tudo é anônimo, e o
                    encerramento diz isso.
  -perigo <nome>    libera UMA ação de nome destrutivo (delete/remove/cancel/
                    revoke/wipe/apagar/excluir…), uma por execução, com o nome
                    ecoado antes. NÃO libera a deny-list financeira: essa não tem
                    flag que a abra.
  -out <dir>        o corpus: uma requisição crua por arquivo (formato que
                    racer -f e authzprobe leem), a resposta ao lado e corpus.json.
  -rate <n>         teto de requisições por segundo. Padrão 10, MÁXIMO 20; valor
                    maior é RECUSADO com motivo, nunca rebaixado em silêncio.
  -c <n>            requisições simultâneas (padrão 4). O ritmo continua sendo -rate.
  -cve29927         uma requisição a mais por rota com x-middleware-subrequest
                    nos três formatos, comparada por CORPO contra a baseline.
  -max-chunks <n>   teto de chunks baixados (padrão 60).
  -timeout <dur>    timeout por requisição (padrão 15s).
  -v                cada chunk lido, cada regexp que casou, os valores dos controles.
  -json             NDJSON de EVENTOS.md em stdout (progresso vai para stderr).
  -h                esta ajuda.

EXEMPLOS
  # 1) só ler: spec + navcap + os chunks de três rotas, escrevendo o corpus.
  #    Nenhuma requisição de ataque sai; o corpus fica para leitura humana.
  apisurf -u https://alvo.lab -nav ctf-01/loot/browser -rotas /,/painel,/cobranca \
          -acoes -out corpus/

  # 2) spec + HAR: a spec dá o caminho, a HAR dá o {id} REAL, e aí sim invoca.
  apisurf -u https://api.alvo.lab -spec openapi.json -har sessao.har \
          -invocar -rate 10 -out corpus/ -json

  # 3) Server Action com identidade e o teste da CVE-2025-29927, verboso.
  apisurf -u https://alvo.lab -acoes -invocar -como @cookie.txt -cve29927 \
          -out corpus/ -v

O QUE ELA NÃO FAZ
  Não faz introspecção GraphQL (é o gqlprobe), não fuzza caminho por wordlist
  (é o dirfuzz, e é justamente a técnica que não acha /v2/orgs/{id}/members),
  não caça segredo em bundle (é o viteleak), não compara identidades para
  concluir IDOR (é o authzprobe), não lê YAML, não roda JavaScript, não conclui
  nada a partir de status, não invoca ação financeira nem com flag, não repete
  requisição (isso é o racer) e não escreve fora de -out.
`)
}

func jsonUnmarshalNum(s string, v any) error {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	return dec.Decode(v)
}
