# vdcaptcha2

Diagnóstico do captcha de login do SeaCMS. Use somente em sistemas para os quais você tem autorização.

## O que faz

1. Faz GET em `{base}/include/vdimgck.php`, guarda o cookie de sessão (PHPSESSID) e mostra o tamanho e o Content-Type da resposta.
2. Faz cinco POSTs em `{base}/login.php` com `admin/admin`, na mesma sessão, usando os códigos `1234`, `abcd`, `0000`, vazio e `test`.
3. Mostra status, header Location, os primeiros 400 bytes do corpo e os cookies após cada tentativa.

Os redirects não são seguidos. A ferramenta não decide se o login funcionou: compare as respostas.

## Compilar

    go build

## Flags

- `-base`: URL base do SeaCMS. Obrigatória, pois a ferramenta não embute alvo padrão.
- `-timeout`: timeout de cada requisição (padrão `10s`).
- `-json`: saída em NDJSON.
- `-h`, `--help`: ajuda.

## Exemplos

    ./vdcaptcha2 -base http://alvo.exemplo
    ./vdcaptcha2 -base http://alvo.exemplo/seacms -timeout 5s -json

## Formato do -json

Um objeto por linha. Primeiro um evento `captcha`, depois um `attempt` por código:

    {"type":"captcha","url":"http://alvo.exemplo/include/vdimgck.php","status":200,"content_type":"image/png","length":1234,"cookies":[{"name":"PHPSESSID","value":"abc"}]}
    {"type":"attempt","url":"http://alvo.exemplo/login.php","code":"1234","status":200,"location":"","length":321,"body":"...","cookies":[{"name":"PHPSESSID","value":"abc"}]}

Em caso de falha, o evento traz o campo `error`; `status` é omitido se não houve resposta. O campo `length` conta os bytes lidos, com limite de 2 MiB.

## Códigos de saída

- `0`: execução concluída, mesmo com erros de rede (informados na saída).
- `1`: falha interna de inicialização.
- `2`: erro de uso.

## Limitações

- Os códigos são palpites fixos; a imagem do captcha não é decodificada.
- O captcha é buscado uma única vez. Se o servidor invalidar o código após uma tentativa, as seguintes serão avaliadas nesse novo estado da sessão.
- Em algumas instalações do SeaCMS o login administrativo fica em outro diretório; nesse caso `/login.php` sob a base pode não ser o formulário de administração.
