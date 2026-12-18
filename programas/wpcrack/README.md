# wpcrack — cracker do hash de senha do WordPress 6.8+/7.0 ($wp$2y$…: bcrypt sobre HMAC-SHA384)

Algoritmo WP: bcrypt( base64( hmac_sha384(senha, chave="wp-sha384") ) ).
Uso:

    wpcrack -hash '$wp$2y$12$...' -w wordlist.txt [-c 16]
    wpcrack -hash '$wp$2y$12$...' -verify 'senhaConhecida'   (valida o algoritmo)
