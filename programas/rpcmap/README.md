# rpcmap — sonda rpcbind/portmapper sem credencial: lista os programas ONC RPC registrados e os exports NFS do mountd, só leitura

Sonda de rpcbind/portmapper (ONC RPC sobre TCP), sem credencial. Faz PMAPPROC_DUMP (lista programas RPC registrados) e, se houver mountd em TCP, MOUNTPROC_EXPORT (lista exports NFS). Somente leitura: não monta, não escreve, sem brute force.

Uso: `rpcmap [-port 111] [-timeout 5s] [-nomount] <host>`
