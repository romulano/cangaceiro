# nosqlienum — extrai dados por NoSQL injection ($regex) usando a resposta do login como oráculo booleano

Nasceu na trainer-04 (Discovery). O /auth/login de lá aceita objetos JSON no
corpo, então {"email":{"$regex":"^a"},"password":{"$ne":null}} loga como o
primeiro usuário cujo e-mail casa. Cada requisição responde "casou" ou "não
casou" — um oráculo booleano completo sobre a coleção de usuários. Fazer isso
em série custa uma requisição por caractere testado; com pool de workers o
mesmo trabalho cabe em segundos, que é a razão de a ferramenta existir.

Três modos, todos em cima do mesmo oráculo:

    ids      descobre os valores do campo de identidade (e-mails, logins)
    fields   descobre quais campos existem no documento ($exists)
    extract  extrai o valor de um campo, caractere a caractere ($regex ancorada)
