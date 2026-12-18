# tcprelay — relay TCP para pivot

Escuta em `-listen` e, por conexão aceita, abre uma conexão a `-target` e faz o
encaminhamento bidirecional. Usado quando o alvo final só é alcançável de dentro de um host
intermediário (device Android sob `adb`, container, jump box): sobe-se o binário **estático**
nesse host, escuta-se numa porta local dele e, de fora, chega-se por `adb forward`/túnel SSH.

Por que Go e não `socat`/`nc`: o host intermediário frequentemente não tem `socat`, o
`toybox nc` do Android não faz relay bidirecional confiável, e um binário estático sem
dependências (CGO off) roda em Android x86_64/arm64 e em qualquer container.

## Uso
```
tcprelay -listen <ip:porta> -target <ip:porta> [-once] [-timeout d] [-q]
```

## Exemplo (ctf-01 Bonsai — pivot ADB → backend interno)
```bash
# no device Android (via adb shell, como root):
./tcprelay -listen 0.0.0.0:9000 -target 172.20.0.10:31337 &
# no host:
adb forward tcp:9000 tcp:9000
# agora 127.0.0.1:9000 fala com o backend interno 172.20.0.10:31337
```

## Build
```bash
cd tcprelay && go build -o tcprelay .                              # nativo
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w" -o tcprelay-linux-amd64 .   # estático p/ levar ao alvo
```

Origem: escrito na máquina ctf-01 (o `toybox nc` do redroid não relaya; precisava de um pivot
estável ADB → backend). Sem `-json` (não é ferramenta de enumeração; não entra no `ctfmotor`).
