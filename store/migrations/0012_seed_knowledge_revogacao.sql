-- 0012_seed_knowledge_revogacao.sql
-- Autorização obsoleta: token emitido antes da revogação que continua valendo (2026-12-22).
-- Item também adicionado AO VIVO via POST /api/knowledge (mesmo id): com a Gaiola ligada é
-- ela quem guarda o conhecimento, e esta migration vale para base nova ou sem Gaiola.
INSERT OR IGNORE INTO knowledge (id, title, category, tags, trigger_text, technique, source, source_url, severity, enabled, created, updated) VALUES
('212b1f2165', 'Credencial derivada que sobrevive à revogação (token de exportação, link assinado, convite, chave de API, sessão)', 'access-control', '["revogação", "revocation", "token", "nonce", "jti", "uso-único", "export", "signed-url", "convite", "api-key", "offboarding", "authorization"]', 'um endpoint autenticado EMITE um token/nonce/link (jti, access_token, ticket, download_url) e outro o ACEITA sem conferir a sessão; app com organização, equipe, convite, papéis ou remoção de membro; exportação ou download por link', 'Emita N tokens COM acesso e guarde sem usar; perca o acesso; use os guardados. Se abrirem, a permissão só é conferida na emissão, não no uso.

Passo a passo:
1) Com a conta ainda autorizada, emita vários tokens (repetir o POST de emissão basta se emitir um novo não invalida os anteriores). Gaste UM para conhecer o "sim" e veja se é de uso único. Não use os outros.
2) Tire o acesso dessa conta: remover da organização, rebaixar o papel, sair da equipe, logout, trocar a senha, revogar a chave. Só conta de teste sua ou do operador, nunca usuário real.
3) Prove que a revogação valeu: a emissão com a mesma sessão agora dá 401/403.
4) Use um token guardado. Controles: um token inventado da mesma forma tem de ser recusado; um token do dono, da mesma hora, tem de abrir (separa revogação de expiração).
5) Crie um dado novo DEPOIS da revogação e procure-o na resposta: é o que prova acesso continuado, e não um retrato antigo. Repita com o token mais velho para medir a validade.

Variações: token emitido na organização A usado no caminho da B; ampliar datas/filtros no download; token gerado por papel alto e usado depois do rebaixamento; link de convite antigo que devolve o acesso; sessão ou refresh token vivo após troca de senha; websocket já aberto.

Armadilhas: comparar identidades reusando o MESMO token de uso único dá falso negativo (o primeiro acesso o gastou). Token que abre sem sessão, sozinho, pode ser desenho de link assinado: o achado é ele sobreviver à revogação. Em WordPress o nonce é preso a usuário e sessão: teste na MESMA sessão, após o rebaixamento.

Ferramenta: authzprobe -u ''...?access_token={TOKEN}'' -emitir <url> -campo <campo> -como <membro> -dono <dono> -guardar tokens.json; depois da revogação, o MESMO comando com -apos-revogacao tokens.json no lugar de -guardar, mais -marca ''<texto do dado novo>''.

Correção a sugerir: reconferir a permissão atual no USO do token, invalidar os emitidos ao revogar, validade curta.', 'manual', 'https://medium.com/@hgr00x/broken-access-control-in-order-export-via-reusable-nonce-after-permission-revocation-e9ed31d7f73c', 'high', 1, '2026-12-22T22:00:00-03:00', '2026-12-22T22:00:00-03:00');
