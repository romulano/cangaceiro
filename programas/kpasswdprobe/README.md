# kpasswdprobe — sonda do kpasswd (Kerberos change-password, RFC 3244): envia uma requisição vazia por TCP/UDP e decodifica o KRB-ERROR

Sonda do serviço kpasswd (Kerberos change-password, RFC 3244). Envia UMA requisição vazia (sem AP-REQ, sem senha) por protocolo e decodifica o KRB-ERROR devolvido.

Uso: `kpasswdprobe [-port 464] [-timeout 4s] [-proto tcp|udp|both] <host|host:porta>`
