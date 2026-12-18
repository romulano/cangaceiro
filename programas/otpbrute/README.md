# otpbrute — exaustão de código curto (OTP, PIN, código de recuperação) num endpoint HTTP, com calibração da falha e confirmação de cada acerto

Por que existe uma ferramenta só para isso, se já há httpbrute e formbrute:
o problema é outro. Brute de login é usuário × senha contra uma wordlist
enorme, e o playbook manda DESCARTAR quando o alvo limita a taxa — 2 req/s
contra rockyou são 81 dias. Código de recuperação é o caso oposto e o único
em que a exaustão é a resposta certa: o espaço é minúsculo (10^4 = 10.000),
declarado pelo próprio HTML (`maxlength=4 pattern="\d{4}"`), e a conta fecha
em segundos. A aritmética que reprova o brute de senha é a mesma que APROVA
este — por isso ela é feita aqui dentro, antes de disparar, e impressa.

O que a ferramenta cuida e a mão não cuida:

  - calibra a falha antes de começar (o que o servidor responde a um código
    errado) e confirma cada acerto com controle negativo, porque num fluxo de
    OTP o "acerto" costuma ser um 302 e um 302 também pode ser sessão expirada;
  - vigia a assinatura da falha durante a corrida: quando ela MUDA no meio
    (código invalidado após N tentativas, sessão derrubada, lockout), para e
    diz isso. Sem essa vigia, a varredura termina "sem achado" e se lê como
    "não é vulnerável", quando na verdade nada foi testado depois da tentativa 50;
  - reemite o código automaticamente (`-reissue-*`) quando o alvo invalida,
    que é o que transforma um fluxo "protegido por 5 tentativas" em brutável;
  - preserva o token quando o oráculo não é destrutivo, e avisa quando é.
