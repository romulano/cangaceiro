# ctf-host — registra o nome do alvo no hosts.txt de CTF sem sudo e sem tocar em /etc/hosts, para o motor resolver vhosts no host ou no container

Por que existe uma versão em Go, se já há o script em ~/.local/bin: porque o
motor precisa dela ONDE ELE RODA, e ele nem sempre roda no seu terminal.
Rodando pelo painel (visual-web), o `ctfmotor` vive dentro de um container, e
ali o script do host não existe. O sintoma foi medido na trainer-01: o motor
descobriu `alvo-h.lab`, propôs o registro e anotou

    ⊘ registrar-hosts    ferramenta "ctf-host" ausente — regra pulada

A regra fez a coisa certa e o nome nunca chegou ao `hosts.txt`. Como as
ferramentas do repositório são resolvidas primeiro em `programas/<nome>/<nome>`
(ver ctfmotor/exec.go), basta existir aqui para o motor achá-la nos dois
lugares — no host e dentro da imagem.

O CONTRATO é o mesmo do script, e não é negociável:

  - escreve APENAS o arquivo de origem (`ctf-hosts/hosts.txt`);
  - nunca toca em /etc/hosts e nunca chama sudo — quem sincroniza é o serviço
    do systemd no host, que valida o arquivo antes de aplicar;
  - só retorna depois de CONFIRMAR que o nome resolve (ou que sumiu), porque o
    comando seguinte do motor vai usar esse nome imediatamente;
  - trava com lock de arquivo, para duas ondas do motor não se atropelarem.

Dentro do container, o arquivo de origem entra por bind mount e o /etc/hosts
do host entra somente-leitura. O sincronizador escreve o /etc/hosts NO LUGAR
(`cat > `), preservando o inode, então a atualização atravessa o mount — é o
que faz a espera por resolução funcionar dos dois lados.
