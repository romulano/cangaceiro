# sshprobe — reconhecimento de SSH só de leitura: banner, versão, algoritmos do KEXINIT e host key

O que faz, e o que NÃO faz:

  - lê o banner (produto, versão, distro);
  - lê o KEXINIT do servidor (algoritmos de troca de chave, host key, cifra,
    MAC) — o pacote vem em claro, antes de qualquer criptografia;
  - registra a host key (tipo e impressão SHA256);
  - descobre os MÉTODOS de autenticação aceitos (publickey, password,
    keyboard-interactive) sem mandar credencial nenhuma: cada método é
    oferecido numa conexão própria, e o callback que forneceria o segredo
    anota que o servidor pediu e aborta antes de responder;
  - compara a versão com faixas de CVE conhecidas (regreSSHion,
    CVE-2024-6387) e o KEXINIT com a condição do Terrapin (CVE-2023-48795).

Não tenta senha, não tem wordlist, não enumera usuário. Adivinhar credencial
de SSH continua fora do arsenal; usar a que a máquina vazou é o sshcred.
