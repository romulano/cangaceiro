CREATE TABLE IF NOT EXISTS integration_source (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL DEFAULT '',
	kind        TEXT NOT NULL DEFAULT '',
	url         TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	enabled     INTEGER NOT NULL DEFAULT 1,
	created     TEXT NOT NULL DEFAULT '',
	updated     TEXT NOT NULL DEFAULT '',
	last_import TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS integration_item (
	id          TEXT PRIMARY KEY,
	source_id   TEXT NOT NULL REFERENCES integration_source(id) ON DELETE CASCADE,
	external_id TEXT NOT NULL,
	framework   TEXT NOT NULL DEFAULT '',
	language    TEXT NOT NULL DEFAULT '',
	data        TEXT NOT NULL DEFAULT '{}',
	enabled     INTEGER NOT NULL DEFAULT 1,
	created     TEXT NOT NULL DEFAULT '',
	updated     TEXT NOT NULL DEFAULT '',
	UNIQUE(source_id, external_id)
);

CREATE INDEX IF NOT EXISTS integration_item_framework ON integration_item(framework);
CREATE INDEX IF NOT EXISTS integration_item_language ON integration_item(language);
