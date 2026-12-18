# formbrute — acha o formulário de login da página e faz brute force nele

**Substitui:** a sequência manual *abrir a página → ler o HTML → copiar os names dos
campos → montar o `-d` do hydra/httpbrute → descobrir o oráculo na tentativa e erro*.

**Por que existe:** o [httpbrute](../httpbrute/) já ataca login HTTP, mas parte de um
comando que **você** montou: `-d "log=^USER^&pwd=^PASS^"`, o `-F` da mensagem de erro, o
token de CSRF resolvido na mão. Numa máquina de CTF o que se tem é uma URL. O formbrute
começa aí: lê a página, decide quem é o campo de usuário e quem é o de senha, reproduz os
demais campos como o navegador faria, escolhe os usuários e calibra o oráculo sozinho.

> **Leia antes de usar:** o playbook põe brute force como **último recurso**
> (`ctf.md` §3, Fase 3) e a heurística §6 diz "se o brute force está arrastando, o vetor
> é outro". A ferramenta repete esse aviso quando termina sem achar nada.

## Build

```bash
cd programas/formbrute && go build -o formbrute .
```

## Uso

```bash
formbrute -u http://alvo.lab/login          # o caso normal: só a URL
formbrute -u http://172.20.11.5/           # a raiz: ele procura a página de login
formbrute -u http://alvo.lab/admin -so-detectar   # o que ele detectou, sem disparar senha
formbrute -u http://alvo.lab/login -l magnus -max 0 -t 2 -rate 5   # alvo que bloqueia
```

Sai com 0 quando achou credencial, 1 quando não achou, 2 em erro de uso. Acertos vão para
stdout (`[+] VALIDO user : senha`); progresso e avisos, para stderr.

## O que ele decide sozinho

### 1. Onde é o login

A URL dada; se ela não tiver formulário, **26 caminhos comuns** (`/login`, `/admin/login`,
`/wp-login.php`, `/entrar`, `/painel`, …) em paralelo — `-descobrir=false` desliga. Também
reconhece **HTTP Basic** (401 + `WWW-Authenticate`) e, quando não há `<form>` nenhum
(SPA), procura o endpoint JSON de login no HTML e nos bundles de JavaScript referenciados
(`-api=false` desliga). Isso **não substitui o dirfuzz** — só evita ter de rodá-lo para
achar um `/login` óbvio.

### 2. Quais campos enviar

Senha é `type=password`; usuário é o campo de texto que casa `user|login|email|matricula|…`
e, no empate, **o que vem imediatamente antes da senha** — nenhum formulário de login põe a
senha primeiro. Tudo o mais que o navegador enviaria é reenviado: `hidden` (o token de
CSRF), checkbox marcado, o `name` do botão de submit. Sem isso, uma aplicação com CSRF
recusa **todas** as tentativas por token ausente e o brute roda inteiro sem testar senha
nenhuma. Se a detecção errar, `-campo-usuario` / `-campo-senha` forçam.

Quando os campos `hidden` **mudam entre dois carregamentos**, a ferramenta detecta e passa
a recarregar a página a cada tentativa, com sessão limpa (token de uso único costuma estar
amarrado ao cookie). Custa metade da velocidade e é o que torna o ataque possível.

### 3. Quais usuários

Nesta ordem de precedência:

| situação | usuários testados |
|---|---|
| `-l` / `-L` | o que você passou |
| o HTML já traz `value=` no campo de usuário | **só esse**, e a lista comum não é usada |
| formulário só de senha | nenhum (o campo não existe) |
| nada disso | **30 usuários comuns**: `admin`, `administrator`, `administrador`, `adm`, `root`, `user`, `usuario`, `suporte`, `support`, `test`, `teste`, `guest`, `demo`, `webmaster`, `sysadmin`, `operador`, `gerente`, `atendimento`, `financeiro`, … |

Quando o campo é declaradamente de e-mail (`type=email` ou nome com `mail`), a lista vira
e-mail: primeiro os **endereços que a própria página vaza**, depois os usuários comuns no
domínio do alvo (`admin@alvo.lab`), depois os puros. Usuário comum em campo de e-mail
costuma morrer na validação do servidor antes de chegar à senha.

### 4. Quais senhas

Padrão: **rockyou do SecLists**, localizada sozinha (`$SECLISTS`, `./seclists/` subindo a
árvore, `/usr/share/seclists`, `/usr/share/wordlists`). Como a rockyou está ordenada por
frequência, o padrão usa as **5000 primeiras** (`-max 0` para a lista inteira, `-P` para
outra wordlist — `-P rock` é atalho para a própria rockyou —, `-p` para uma senha só).

Vão **na frente** da wordlist, porque quando resolvem resolvem em segundos:

1. derivadas do próprio usuário — `admin`, `admin123`, `Admin@123`, `admin2025`…;
2. 37 sementes de CTF/app brasileira — `senha`, `senha123`, `mudar123`, `P@ssw0rd`…

Com mais de um usuário a ordem é **spray** (uma senha para todos antes de trocar de senha),
que é a certa quando há bloqueio por conta; `-por-usuario` inverte.

### 5. Se acertou — a parte que importa

Antes de qualquer tentativa, três credenciais impossíveis medem **como é uma falha** neste
alvo: status, redirect, cookies, se o formulário continua na tela, se as respostas de falha
são iguais entre si e qual mensagem de erro aparece em **todas** elas (catálogo em
português, inglês e espanhol). Um sinal qualquer contra essa assinatura levanta um
**candidato**:

- a mensagem de erro sumiu (critério primário quando existe);
- a resposta não traz mais campo de senha;
- redirect para um lugar onde a falha não ia;
- status diferente do da falha;
- cookie que a falha não setava;
- corpo distante da falha (SimHash, só quando as falhas são estáveis entre si).

Todo candidato é então **confirmado**: repete-se o acerto e re-testa-se o **mesmo usuário
com senha aleatória**. Se a senha aleatória também "acerta", o oráculo é que está errado —
a ferramenta descarta, avisa e, ao terceiro caso, aborta pedindo `-F`/`-S` em vez de
despejar a wordlist inteira como válida.

Status que **nunca** contam como acerto: 400, 401, 403, 405, 422, 429 e 5xx — bloqueio,
recusa de token e erro de servidor são a defesa respondendo, não credencial válida. Quando
um deles aparece e é diferente da falha, sai um aviso (uma vez por status) dizendo como
forçar com `-S`.

`-F <str>` e `-S <str>` desligam a calibração e mandam. `-v` imprime cada tentativa com
status, tamanho e redirect no stderr — é como se vê, a olho, por que o oráculo decidiu o
que decidiu.

## Saída NDJSON (`-json`)

`-json` **acrescenta** um modo (contrato em [`../EVENTOS.md`](../EVENTOS.md)): o stdout vira
NDJSON em streaming e o progresso continua no stderr.

```json
{"argv":["-u","http://alvo.lab/","-l","suporte","-json"],"kind":"begin","start":"2026-07-30T21:40:26Z","tool":"formbrute","v":1}
{"kind":"finding","ftype":"login-form","sev":"info","title":"formulário de autenticação","url":"http://alvo.lab/admin/login.php","alvo":"form","detail":"tipo=form metodo=POST envio=… usuario=usuario senha=senha hidden=1 dinamico=true usuario_setado=\"\"","cmds":["formbrute -u '…' -L usuarios.txt -P rockyou.txt","httpbrute -u '…' -m post-form -d '…' …"]}
{"kind":"cred","user":"suporte","secret":"princess","type":"password","target":"http://alvo.lab/admin/login.php","valid":true}
{"kind":"finding","ftype":"login-fraco","sev":"crit","title":"credencial de aplicação web adivinhada por brute force","url":"…","alvo":"suporte","cmds":["formbrute -u '…' -l 'suporte' -p 'princess'"]}
{"kind":"end","ok":true,"count":3,"dur_ms":19,"tool":"formbrute"}
```

- `login-form` (`info`) sai sempre que um ponto de autenticação é encontrado, inclusive com
  `-so-detectar`: formulário é **superfície**, não defeito.
- `login-fraco` (`crit`) só sai com credencial **confirmada**; o `cred` correspondente sai
  no mesmo ponto em que o modo texto imprime `[+] VALIDO`.
- `cmds` traz a linha pronta. Em alvo com **token dinâmico** o comando é o próprio
  formbrute, não um `curl`: um curl carrega um token de uso único que já morreu.
- `ok` no `end` separa fato de pendência: terminar sem achar credencial é `ok:true` com
  `count:0`; `ok:false` + `err` é execução que não completou (alvo inalcançável, erro
  fatal, Ctrl+C).

## Verificação

`go test ./...` (também com `-race`), sem alvo externo:

- **parser** — formulário com CSRF, checkbox e submit; `<form>` dentro de `<script>` e
  dentro de comentário HTML **não** viram campo; usuário escolhido por posição quando o
  nome não ajuda; formulário de busca não é login; inputs soltos de SPA;
- **corpo enviado** — igual ao que o navegador mandaria (hidden reenviado, checkbox só se
  marcado, `disabled` fora);
- **oráculo** — falha repetida não vira acerto; mensagem sumida e redirect novo viram;
  429/5xx não viram; base instável desliga o critério por impressão; `-F`/`-S` mandam;
- **ponta a ponta** contra servidores locais (`httptest`): formulário com **CSRF por
  sessão e token de uso único** (achou a credencial e detectou o token dinâmico), raiz sem
  formulário com login em `/admin/login` (descobriu o caminho e o usuário `suporte` da
  lista embutida), **HTTP Basic**, **SPA com `/api/login` JSON**, alvo de **resposta
  ruidosa** (não inventou credencial) e alvo que passa a **aceitar tudo** depois da
  calibração (o controle negativo derrubou).

Validação manual contra um alvo local com raiz sem formulário, `/admin/login.php` com token
de CSRF por sessão e mensagem de erro em português: descobriu o caminho, detectou o token
dinâmico, calibrou o oráculo pela frase `"usuário ou senha"` e achou `suporte : princess`
(rockyou) em 1366 tentativas.

O que **não** foi provado: nada foi exercitado contra WAF, captcha ou 2FA — a ferramenta
não os trata, e num alvo com captcha ela vai calibrar a página de captcha como "falha" e
rodar a wordlist inteira sem chance. Alvo com bloqueio por tentativa foi coberto só por
teste (429/5xx nunca contam como acerto), não contra um WAF real.

## Limites conhecidos

- **Captcha, WAF e 2FA** não são tratados. Com captcha, use `-so-detectar` para ver o
  formulário e resolva o vetor por outro caminho.
- **Login em duas etapas** (usuário numa tela, senha na seguinte) não é seguido.
- O modo `api` monta o corpo com um par de chaves do catálogo; corpo aninhado
  (`{"data":{"user":…}}`) precisa do httpbrute com `-m json -d`.
- A varredura de caminhos é curta e fixa: para descoberta de verdade, dirfuzz.
