# kdcprobe — sonda Kerberos (KDC) sem credencial: um AS-REQ sem pré-autenticação revela realm, etypes e se o principal é AS-REP roastable

Sonda Kerberos (KDC) sem credencial: envia um único AS-REQ sem pré-autenticação.
Descobre realm, etypes anunciados e se o principal consultado dispensa pré-autenticação (AS-REP roastable). Não coleta hash, não itera usuários nem senhas.

Uso: `kdcprobe [flags] host[:porta]` (as flags vêm antes do alvo).
