# captcha-ocr-solver

Ferramenta de **teste autorizado** (pentest) para o fluxo de captcha/login do SeaCMS.
O foco **não** é acertar o OCR, e sim validar de forma estrutural/estatística duas hipóteses:

1. Rodar `N` tentativas de `GET captcha -> OCR heurístico -> POST login` numa mesma sessão.
2. Testar **reuso de código**: resolver uma vez e reenviar o MESMO código de validação 3 vezes
   na mesma sessão, sem novo GET da imagem, para ver se o servidor aceita reuso.

> Uso estritamente em alvos que você está **autorizado** a testar. O alvo vem por flag,
> nada é embutido. Nenhuma ação destrutiva é executada (apenas GET da imagem e POST de login).

## Compilação

```sh
go build -o captcha-ocr-solver .
```

Apenas biblioteca padrão (Go 1.23), sem dependências externas.

## Uso

```sh
captcha-ocr-solver -url http://ALVO -tries 30
captcha-ocr-solver -url http://ALVO -tries 30 -json
```

### Flags

| Flag       | Default | Descrição |
|------------|---------|-----------|
| `-url`     | (vazio) | URL base do alvo SeaCMS. **Obrigatório**. |
| `-user`    | `admin` | Usuário tentado no login. |
| `-pass`    | `admin` | Senha tentada no login. |
| `-tries`   | `30`    | Número de tentativas GET-captcha + POST-login. |
| `-timeout` | `15`    | Timeout HTTP por requisição, em segundos. |
| `-json`    | `false` | Emite NDJSON (um objeto JSON por linha). |
| `-h`       |         | Ajuda. |

## O que faz, por tentativa

1. Gera um `PHPSESSID` aleatório e cria um `http.Client` com `cookiejar` próprio
   (a mesma sessão é mantida entre o GET da imagem e o POST do login).
2. `GET /include/vdimgck.php` — baixa o JPEG do captcha.
3. Decodifica o JPEG, converte para escala de cinza e binariza por threshold.
4. Divide a largura em 4 colunas iguais e, por glyph, conta pixels escuros
   (densidade + assimetria vertical/horizontal) para produzir um **palpite** de 4
   caracteres alfanuméricos (`0-9A-Za-z`). Heurística simples, não precisa acertar.
5. `POST /login.php` com `dopost=login&userid=<user>&pwd=<pass>&validate=<palpite>`
   usando a MESMA sessão.
6. Reporta: palpite, status, se a resposta contém `验证码不正确` (captcha errado)
   ou não, os primeiros 500 bytes do corpo e os `Set-Cookie`.

Ao final, roda o **teste de reuso**: um GET+OCR, e então 3 POSTs com o mesmo código
na mesma sessão.

Se **qualquer** resposta não contiver a string de erro do captcha, imprime
`POSSIVEL_SUCESSO` (fase `POSSIVEL SUCESSO`) com o corpo completo e os cookies.

## Formato `-json` (NDJSON)

Cada linha é um objeto com, conforme o evento:

| Campo         | Significado |
|---------------|-------------|
| `try`         | número da tentativa (ou rodada no reuso) |
| `phase`       | `start`,`get-captcha`,`ocr`,`post-login`,`reuse-*`,`POSSIVEL_SUCESSO`,`done` |
| `phpsessid`   | PHPSESSID usado na sessão |
| `guess`       | palpite do OCR |
| `captcha_bad` | `true` se o corpo contém o erro de captcha; `false` se não |
| `status`      | HTTP status do POST |
| `set_cookie`  | cabeçalhos `Set-Cookie` recebidos |
| `body`        | corpo (truncado a 500 bytes, exceto em `POSSIVEL_SUCESSO`: completo) |
| `message`     | texto auxiliar |
| `error`       | erro, quando houver |

Exemplo:

```json
{"try":1,"phase":"ocr","phpsessid":"a1b2...","guess":"3Fh9"}
{"try":1,"phase":"post-login","phpsessid":"a1b2...","guess":"3Fh9","captcha_bad":true,"status":200,"body":"..."}
```

## Códigos de saída

- `0`: execução concluída (independe de ter achado sucesso).
- `2`: erro de uso (ex.: `-url` ausente/inválida, `-tries` < 1).
