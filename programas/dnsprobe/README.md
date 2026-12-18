# dnsprobe — sonda de servidor DNS sem credencial: resposta em UDP/TCP, version.bind, recursão aberta, fator de amplificação e AXFR

Sonda de servidor DNS (porta 53) sem credencial. Responde: o serviço está exposto e o que entrega a quem chega de fora?
Verifica resposta em UDP e TCP, version.bind/hostname.bind/id.server (CHAOS TXT), recursão aberta (com controle RD=0), fator de amplificação e AXFR (só a primeira mensagem).
