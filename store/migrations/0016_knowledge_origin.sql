-- Proveniência do card: de qual missão/achado ele nasceu. Permite auditar a origem de
-- um conhecimento "aprendido em missão" e, no futuro, sinalizar para revalidação os cards
-- derivados de um achado que foi depois invalidado/apagado. Vazio/0 = origem não registrada
-- (cards manuais, importados, ou aprendidos antes desta coluna existir).
ALTER TABLE knowledge ADD COLUMN origin_task    TEXT    NOT NULL DEFAULT '';
ALTER TABLE knowledge ADD COLUMN origin_finding INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS knowledge_origin ON knowledge(origin_task, origin_finding);
