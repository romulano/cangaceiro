-- A base de experiência foi fundida na de conhecimento. O que ainda estiver no banco local vira
-- conhecimento (a evidência dos exemplos fica de fora: é texto do alvo) e as tabelas saem.
INSERT OR IGNORE INTO knowledge (id, title, category, tags, trigger_text, technique, source, source_url, severity, enabled, created, updated)
SELECT e.id, e.title, e.category, e.tags, e.trigger_text,
	e.technique
	|| CASE WHEN TRIM(e.why) <> '' THEN char(10) || char(10) || 'Por quê: ' || TRIM(e.why) ELSE '' END
	|| COALESCE((SELECT char(10) || char(10) || 'Casos já testados (hipótese — o que se aprendeu):' || char(10) || GROUP_CONCAT('- ' || x.hypothesis || CASE WHEN TRIM(x.why) <> '' THEN ' — ' || x.why ELSE '' END, char(10))
		FROM experience_example x WHERE x.experience_id = e.id AND TRIM(x.hypothesis) <> ''), ''),
	CASE WHEN e.source = '' THEN 'learned' ELSE e.source END, '', e.severity, e.enabled, e.created, e.updated
FROM experience e;
DROP TABLE experience_example;
DROP TABLE experience;
