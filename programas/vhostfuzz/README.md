# vhostfuzz — descoberta de virtual hosts / subdomínios pelo header Host

**Substitui:** `ffuf -u http://IP/ -H "Host: FUZZ.dominio" -w subdomains.txt -fs <baseline>`

**Por que é um programa separado do [`dirfuzz`](../dirfuzz):** o oráculo é outro. Em fuzz
de diretório o sinal é o **status** (404 x 200). Em fuzz de vhost o servidor devolve 200
para qualquer `Host` — o sinal é a resposta ser **diferente da baseline** do vhost padrão.
Um binário só com filtro compartilhado erra os dois casos; foi comparando com a baseline
que `studio.alvo-b.lab` apareceu na ctf-06.

## Build

```bash
cd programas/vhostfuzz && go build -o vhostfuzz .
```

## Oráculo (o que ele faz de diferente)

1. Dispara 3 `Host` impossíveis e guarda a assinatura da resposta
   (status, tamanho, palavras, linhas, SHA-1 do corpo **sem dígitos**).
2. Um candidato só é reportado se divergir da baseline.
3. Remover dígitos do corpo antes do hash neutraliza CSRF token / timestamp / contador —
   sem isso, página dinâmica faz *toda* palavra virar falso positivo.
4. Tolerância de 2% no tamanho quando status, palavras e linhas batem.

`-no-baseline` desliga tudo isso e devolve o comportamento cru do ffuf com `-fs` manual.

## Compatibilidade com o ffuf

`-u`, `-H`, `-w`, `-t`, `-timeout`, `-r`, `-s`, `-mc`, `-fc`, `-fs`, `-fw`, `-fl`, `-o`,
`-of` têm o mesmo significado. A forma registrada nos relatórios roda sem mudança:

```bash
vhostfuzz -u http://172.20.11.152/ -H "Host: FUZZ.alvo-b.lab" -w subs.txt -fs 4242
```

Extras que o ffuf não tem:

- `-ip <ip> -domain <dom>`: monta URL e header sozinho.
- `-ctf-host`: imprime a linha `ctf-host add <ip> <vhost1> <vhost2>` pronta para colar
  (regra obrigatória do playbook: nunca editar `/etc/hosts` na mão).
- `-json`: stdout em NDJSON para o motor (ver abaixo).
- Mostra o `<title>` de cada achado — triagem imediata do que vale abrir.

## Saída NDJSON (`-json`)

Contrato em [`../EVENTOS.md`](../EVENTOS.md). A flag **acrescenta** um modo: sem ela a
saída de texto é exatamente a de sempre. Com ela o stdout vira um objeto JSON por linha,
escrito no momento do achado (com flush), e o progresso continua no **stderr**.

```bash
vhostfuzz -ip 172.20.11.152 -domain alvo-b.lab -w subs.txt -json | jq -c .
```

```
{"argv":["-ip","172.20.11.152","-domain","alvo-b.lab","-w","subs.txt","-json"],"kind":"begin","start":"2026-07-26T21:48:10Z","tool":"vhostfuzz","v":1}
{"ip":"172.20.11.152","kind":"vhost","len":159,"lines":1,"ms":221,"server":"nginx","sim":"8eadaf4d0d1b1903","status":200,"title":"Studio","tool":"vhostfuzz","vhost":"studio.alvo-b.lab","words":11}
{"count":1,"dur_ms":288,"kind":"end","ok":true,"tool":"vhostfuzz"}
```

Detalhes que importam no consumo:

- Um evento `vhost` por achado: `ip`, `vhost`, `status`, `len`, `words`, `lines`, `sim`,
  `ms` e — só quando existem — `title` e `server`. Campo desconhecido é **omitido**,
  nunca zerado.
- `sim`: **SimHash de 64 bits do corpo**, 16 dígitos hex em caixa baixa. Diferente de
  sha1/md5, muda *pouco* quando o conteúdo muda pouco: duas páginas de erro que só
  diferem no `Host` ecoado ficam a 1–2 bits de distância (Hamming), enquanto o sha1
  das mesmas duas difere em ~76 bits de 160. É isso que deixa o motor agrupar o ruído
  e destacar o vhost real — que fica dezenas de bits longe do bloco de 404. O algoritmo
  é o de [`../ctfmotor/simhash.go`](../ctfmotor/simhash.go), copiado **idêntico** em
  `simhash.go`; as cópias precisam dar o mesmo valor, senão o agrupamento cala.
- `ms`: duração da requisição em **milissegundos** (o `duration_ns` do arquivo `-o` é o
  mesmo tempo em nanossegundos). Latência fora da distribuição costuma marcar o vhost
  que bate em banco ou back-end, em vez do erro estático.
- `sim` e `ms` só existem no NDJSON: o arquivo do `-o` e a saída de texto não mudaram.
- `begin` é sempre a primeira linha e `end` a última, inclusive em erro e em Ctrl+C.
  `end` sai com `ok:false` quando a varredura foi interrompida por sinal ou quando
  *todas* as requisições falharam — nesse caso "0 vhost" não é fato, é alvo mudo.
- Com `-json` o bloco de texto do `-ctf-host` não é impresso (poluiria o stream); os
  nomes já estão em cada evento `vhost`, prontos para `jq -r .vhost`.
- `-h` e erro de uso continuam em texto puro no stderr, sem NDJSON. `-o`/`-of` não mudam.

```bash
# registrar os vhosts achados usando o stream NDJSON
vhostfuzz -ip 172.20.11.152 -domain alvo-b.lab -w subs.txt -json 2>/dev/null \
  | jq -r 'select(.kind=="vhost") | .vhost' | xargs -r ctf-host add 172.20.11.152
```

## Uso

```bash
vhostfuzz -h

# atalho + comando do ctf-host pronto
vhostfuzz -ip 172.20.11.152 -domain alvo-b.lab \
          -w seclists/Discovery/DNS/subdomains-top1million-5000.txt -ctf-host

# HTTPS em porta alternativa, salvando em logs/
vhostfuzz -ip 172.20.2.87 -domain corp.lab -scheme https -port 8443 \
          -w subs.txt -o logs/09-vhost-fuzz.json

# registrar tudo que achou de uma vez
vhostfuzz -ip 172.20.11.152 -domain alvo-b.lab -w subs.txt -s | xargs -r ctf-host add 172.20.11.152

# NDJSON para o motor (ou para o jq)
vhostfuzz -ip 172.20.11.152 -domain alvo-b.lab -w subs.txt -json | jq -c .
```

## Observação

Só descobre vhost **servido pelo IP alvo**. Subdomínio que existe no DNS mas aponta para
outro host é trabalho do [`dnsenum`](../dnsenum) — os dois se complementam.
