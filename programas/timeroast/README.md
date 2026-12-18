# timeroast — extrai e quebra hashes de contas de computador/trust de um DC pelo MS-SNTP (UDP/123), sem autenticação

Por que existe: o host não tem o timeroast.py da Secura e a técnica é uma das poucas
primitivas de extração de credencial em AD que não exigem nenhuma credencial. Nenhum
scanner do repositório olhava UDP/123 — foi exatamente o vetor da máquina 03
("Overlooked").

Protocolo (MS-SNTP §3.1.5.1): o cliente manda um pacote NTP mode 3 de 68 bytes —
48 bytes de cabeçalho NTP + 4 bytes de "key identifier" + 16 bytes de MAC zerado.
O key identifier é o **RID** da conta. O DC procura a conta, calcula

    MAC = MD5( NTLM(senha)  ||  resposta_ntp[0:48] )

e responde com os mesmos 68 bytes, agora com o MAC preenchido. Isso entrega um hash
offline-crackável de qualquer conta cujo RID se adivinhe, sem tocar em LDAP, SMB ou
Kerberos e sem gerar evento de logon falho.

Formato de saída: `<rid>:$sntp-ms$<mac_hex>$<salt_hex>` (hashcat -m 31300).
