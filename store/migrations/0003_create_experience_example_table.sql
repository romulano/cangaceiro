CREATE TABLE IF NOT EXISTS experience_example (
	experience_id TEXT NOT NULL REFERENCES experience(id) ON DELETE CASCADE,
	pos           INTEGER NOT NULL,
	hypothesis    TEXT NOT NULL DEFAULT '',
	why           TEXT NOT NULL DEFAULT '',
	evidence      TEXT NOT NULL DEFAULT '',
	created       TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (experience_id, pos)
);
