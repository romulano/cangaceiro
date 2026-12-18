-- modo da conexão: "rotas" (GET <url>/catalogo + <url>/itens) ou "documento"
-- (GET <url> devolve o envelope inteiro com todos os itens; o cangaceiro filtra).
ALTER TABLE integration_source ADD COLUMN mode TEXT NOT NULL DEFAULT 'rotas';
