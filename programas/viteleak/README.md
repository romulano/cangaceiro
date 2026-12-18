# viteleak — leitura arbitrária de arquivos num Vite dev server pelo WebSocket de HMR (CVE-2026-39363)

O canal HMR do Vite expõe o método `fetchModule` pelo evento custom
`vite:invoke`. Chamando-o com uma URL `file://<caminho>?raw`, o plugin
`vite:asset` faz `fs.readFile` do caminho SEM aplicar a allow list
(`server.fs.allow`) — o que a rota HTTP `/@fs/` bloqueia. Resultado: leitura
de qualquer arquivo que o processo do Vite possa ler, inclusive fora da raiz
do projeto (`/etc/passwd`, `/proc/self/environ`, chaves, .env de outros
serviços montados no container).

Sem dependências externas: handshake e framing WebSocket implementados à mão.
