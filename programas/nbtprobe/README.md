# nbtprobe — sonda NetBIOS/SMB sem credencial: NBSTAT (UDP 137), session request (139/tcp) e negociação SMB (dialeto, SMB1, assinatura)

Sonda do NetBIOS Session Service (139/tcp), sem credencial.
Faz: NBSTAT (UDP 137), session request com poucos called names, negociação SMB (dialeto, SMB1, assinatura).
Não faz: login, brute force, escrita no alvo.

Uso: `nbtprobe [flags] alvo` (as flags vêm antes do alvo).
