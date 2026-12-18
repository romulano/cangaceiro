-- Integração passou a ser AO VIVO: o cangaceiro guarda só a conexão (URL + token) e o
-- catálogo; os itens são consultados no sistema externo na hora. Sai a cópia local.
DROP TABLE IF EXISTS integration_item;
-- fontes do modelo de import não são conexões válidas (url era só referência)
DELETE FROM integration_source;
ALTER TABLE integration_source ADD COLUMN token TEXT NOT NULL DEFAULT '';
ALTER TABLE integration_source ADD COLUMN last_check TEXT NOT NULL DEFAULT '';
ALTER TABLE integration_source ADD COLUMN last_ok INTEGER NOT NULL DEFAULT 0;
ALTER TABLE integration_source ADD COLUMN last_status TEXT NOT NULL DEFAULT '';
ALTER TABLE integration_source ADD COLUMN catalog TEXT NOT NULL DEFAULT '[]';
