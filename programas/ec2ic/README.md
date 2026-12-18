# ec2ic — EC2 Instance Connect: envia uma chave SSH efêmera via SendSSHPublicKey (SigV4) com credenciais do IMDS para entrar por SSH na instância

Vetor clássico de CTF em nuvem: um SSRF entrega credenciais temporárias do
IMDS; se o papel tiver `ec2-instance-connect:SendSSHPublicKey`, dá para
empurrar uma chave para QUALQUER usuário do SO (incl. root) e entrar por SSH
pelos ~60s de validade — desde que o sshd use o AuthorizedKeysCommand da
ec2-instance-connect (padrão nas AMIs Ubuntu/Amazon Linux).

Sem dependências externas (SigV4 à mão, igual ao s3cli).
