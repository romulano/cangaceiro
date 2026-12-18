# ldapinject — extrator de LDAP injection cega por oráculo booleano, atributo a atributo, sem precisar de bind

Escrito para um desafio de CTF: um endpoint HTTP
concatenava a entrada do usuário dentro de um filtro LDAP e devolvia um
booleano ("userFound"). Nenhuma ferramenta de programas/ fazia extração
cega de atributos por oráculo, e ldapsearch não serve — não há bind.
