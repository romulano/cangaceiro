# wafw00f — identifica qual WAF/CDN está na frente de um alvo web (porte do WAFW00F com 172 assinaturas)

Porte fiel do WAFW00F (EnableSecurity), com as 172 detecções do upstream
traduzidas por gerar.py para assinaturas.go. A mecânica de requisição, os
payloads, a ordem de verificação e a detecção genérica são as do original —
ver o cabeçalho de sonda.go.

Por que ele existe aqui, e por que roda cedo
--------------------------------------------
Duas corridas do motor foram perdidas pela mesma razão. Contra
artiumsolucoes.com.br, 383 segundos de vhostfuzz e um `-p-` de 65535 portas
contra 191.252.138.101 — hospedagem compartilhada que devolve 421 para todo
Host que não serve. Contra fortalezatec.com.br, varredura em 104.21.11.190,
que é borda da Cloudflare e não o alvo.

Nos dois casos a pergunta que teria evitado o gasto é a mesma, e é barata:
esse IP é do alvo, ou é de um WAF/CDN na frente dele? Dois pedidos HTTP
respondem. Por isso esta ferramenta roda ANTES da varredura de portas — o
resultado dela decide se a varredura vale a pena.
