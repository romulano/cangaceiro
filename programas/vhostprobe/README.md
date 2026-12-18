# vhostprobe — sondagem determinística de vhosts já conhecidos: bate no IP com cada Host e caracteriza o backend de cada nome

Por que existe e por que é SEPARADO do vhostfuzz: o vhostfuzz DESCOBRE vhosts
novos varrendo uma wordlist e filtrando pela baseline. O vhostprobe faz o
oposto — recebe os nomes que você JÁ conhece (os vhosts no escopo) e, para
CADA um, bate no IP base com o Host exato e caracteriza o backend daquele nome
SEPARADAMENTE, com um veredito determinístico:

  - distinct  → o nome é servido com conteúdo próprio (superfície real p/ atacar).
  - default   → indistinguível do catch-all (default_server). O Host FOI enviado
    certo; é um "sem superfície própria" PROVADO, não um palpite.
  - fallback  → 301/302 para OUTRO nome = caiu no default_server. INCONCLUSIVO
    (não refutado): o nome ainda pode ter backend próprio que este
    teste não revelou; o planejador deve tratar como "não provado".
  - error     → a requisição falhou (conexão/timeout). Também inconclusivo.

A regra que ele materializa (bugs #4/#5): NUNCA registrar "sem superfície /
301" para um vhost sem PROVAR que o Host foi enviado certo. Por construção ele
sempre conecta no IP base e manda o Host (e o SNI) exato do nome, e informa o
que recebeu — então "default" é um negativo provado e "fallback" é explícito.

Uso:

    vhostprobe -ip 10.0.0.5 -vhosts admin.alvo.lab,api.alvo.lab,www.alvo.lab
    vhostprobe -u https://10.0.0.5 -w vhosts.txt -k
    vhostprobe -ip 10.0.0.5 -domain alvo.lab -w nomes-curtos.txt -json
