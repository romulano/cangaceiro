CREATE TABLE IF NOT EXISTS experience (
	id           TEXT PRIMARY KEY,
	title        TEXT NOT NULL,
	category     TEXT NOT NULL DEFAULT '',
	tags         TEXT NOT NULL DEFAULT '[]',
	trigger_text TEXT NOT NULL DEFAULT '',
	technique    TEXT NOT NULL DEFAULT '',
	why          TEXT NOT NULL DEFAULT '',
	source       TEXT NOT NULL DEFAULT '',
	severity     TEXT NOT NULL DEFAULT '',
	times_seen   INTEGER NOT NULL DEFAULT 0,
	enabled      INTEGER NOT NULL DEFAULT 0,
	created      TEXT NOT NULL DEFAULT '',
	updated      TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS experience_category ON experience(category);
CREATE INDEX IF NOT EXISTS experience_source ON experience(source);
