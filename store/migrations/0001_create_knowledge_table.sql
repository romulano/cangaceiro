CREATE TABLE IF NOT EXISTS knowledge (
	id           TEXT PRIMARY KEY,
	title        TEXT NOT NULL,
	category     TEXT NOT NULL DEFAULT '',
	tags         TEXT NOT NULL DEFAULT '[]',
	trigger_text TEXT NOT NULL DEFAULT '',
	technique    TEXT NOT NULL DEFAULT '',
	source       TEXT NOT NULL DEFAULT '',
	source_url   TEXT NOT NULL DEFAULT '',
	severity     TEXT NOT NULL DEFAULT '',
	enabled      INTEGER NOT NULL DEFAULT 0,
	created      TEXT NOT NULL DEFAULT '',
	updated      TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS knowledge_category ON knowledge(category);
CREATE INDEX IF NOT EXISTS knowledge_source ON knowledge(source);
