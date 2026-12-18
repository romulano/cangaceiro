# revezador — N proxies, uma volta só, para todo o arsenal

**Substitui:** `-x http://proxy` repetido em cada ferramenta, que dá **um** proxy
para **uma** ferramenta.

## O problema

`programas/` são 75 módulos Go independentes, cada um rodando como processo
próprio. Dar a lista de proxies a cada ferramenta faria cada uma revezar a sua
volta — dez ferramentas dariam dez voltas paralelas, todas começando no proxy 1.
Isso é o oposto de *"cada request sai por um proxy diferente"*.

O rodízio só é global se existir **um lugar só** onde "o próximo" quer dizer
alguma coisa:

```
dirfuzz  ─┐
vhostfuzz ├─→  revezador  ─→  [proxy1 … proxyN]  ─→  alvo
portscan ─┘        │
                   └─ n++ % N
```

Duas portas, **um contador**: proxy HTTP (com `CONNECT`) para as ferramentas que
falam HTTP, e SOCKS5 para as que abrem TCP cru.

## Uso

```bash
cd programas/revezador && go build -o revezador .

revezador -proxies proxies.txt
revezador -proxies proxies.txt -addr 127.0.0.1:8899 -socks 127.0.0.1:8898 -v
```

`proxies.txt` — um por linha, `#` comenta, linha vazia ignora:

```
http://10.0.0.1:3128
http://usuario:senha@10.0.0.2:3128
10.0.0.3:8080                 # sem esquema vira http, como no curl -x
socks5://10.0.0.4:1080
```

Depois, aponte as ferramentas:

```bash
export http_proxy=http://127.0.0.1:8899
export https_proxy=$http_proxy
export all_proxy=socks5://127.0.0.1:8898
export no_proxy=127.0.0.1,localhost,::1
```

**Pelo motor não precisa de nada disso:** `ctfmotor -proxies proxies.txt` sobe o
revezador, escolhe portas livres e injeta o ambiente em toda ferramenta que
despachar. O painel edita e testa a lista em *Rodízio de proxies*.

## A garantia, e o seu limite

Com N proxies, N saídas consecutivas usam os N — cada um uma vez — e a
(N+1)-ésima volta ao primeiro. O contador é atômico: três programas pedindo ao
mesmo tempo recebem posições diferentes, sem repetir nem pular.

O que muda entre protocolos é **o que conta como uma saída**:

| tráfego | unidade do rodízio | por quê |
|---|---|---|
| HTTP em claro | **request** | o revezador lê cada request |
| HTTPS (`CONNECT`) | **conexão** | o túnel é cifrado; daqui não se vê request nenhuma |
| SOCKS5 / TCP cru | **conexão** | não existe "request" nesse nível |

Para forçar por-request também em HTTPS, quem tem de agir é o **cliente**, não
reaproveitando conexão. É o que `ctfmotor -proxy-por-request` faz: passa
`-por-request` ao revezador (que fecha o HTTP em claro a cada request) e liga
`REVEZADOR_POR_REQUEST=1` no ambiente, que as ferramentas leem para desligar o
keep-alive. Custa um handshake TLS por request — num fuzzer de 10 mil requests
isso é bem mais lento, e por isso não é o padrão.

## O que ele NÃO resolve

- **Proxy morto não sai da volta.** A saída dele falha, o log diz qual foi e a
  seguinte já é do próximo. Tirar da volta automaticamente esconderia o problema;
  quem decide é quem lê o `-v` ou o teste do painel.
- **DNS não passa por aqui.** `dnsenum` fala UDP com o resolvedor; o SOCKS5 deste
  programa implementa só `CONNECT` (TCP). Consulta de DNS continua saindo pelo
  resolvedor da máquina.
- **`portscan` por proxy mede pouco.** SYN scan não atravessa proxy nenhum; por
  SOCKS5 só dá connect-scan, mais lento e mais visível.
- **`racer` fica de fora.** Ele monta a conexão TLS na mão (`DialTLSContext`)
  porque o que ele testa É o comportamento da conexão. Use o `-x` dele.

## Testes

```bash
cd programas/revezador && go test ./...        # inclui o rodízio ponta a ponta
go test -race ./...                            # o contador sob concorrência
```
