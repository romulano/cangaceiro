# ctfHost — mapeia hostname→IP em /etc/hosts sem sudo (setuid root)

**Substitui:** `sudo vim /etc/hosts` / `echo "$ip $host" | sudo tee -a /etc/hosts`

**Por que existe:** o agente precisa resolver nomes do alvo (vhost de CTF, domínio
interno) por conta própria, numa missão autônoma, sem parar para pedir a senha de
root a cada hostname novo.

## Uso

```
ctfHost add <ip> <hostname> [hostname...]
ctfHost del <hostname-ou-ip> [...]
ctfHost list
```

## Contrato de segurança (não negociável — roda com setuid root)

- Só toca `/etc/hosts`; o caminho é fixo no código, nunca vem de argumento ou
  variável de ambiente.
- Só cria/remove linhas marcadas com `# cangaceiro:ctfhost`. Uma entrada manual
  (ex. `127.0.0.1 localhost`) nunca é tocada nem sobrescrita.
- Recusa hostnames reservados (`localhost` e variantes) mesmo que peçam.
- Valida IP e hostname antes de escrever; sem shell, sem exec de outro programa,
  sem ler env.
- Escrita atômica (arquivo temporário + rename) com lock de arquivo, para duas
  chamadas concorrentes (workers em paralelo) não se atropelarem.

A decisão de **qual** host pode ser mapeado (dentro do escopo da missão) não é
deste binário — é de quem o chama (`tool/hosts.go`, com o escopo da missão).

## Setup único (fora do alcance do agente — precisa de sudo humano)

```bash
sudo chown root:root programas/ctfHost/ctfHost
sudo chmod 4755 programas/ctfHost/ctfHost
```
