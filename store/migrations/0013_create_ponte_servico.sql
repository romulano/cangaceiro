-- Serviços externos autorizados a LER missões encerradas (ver ponte/).
-- Guarda só o SHA-256 do token: o valor aparece uma única vez, na criação.
CREATE TABLE ponte_servico (
	id            TEXT PRIMARY KEY,
	nome          TEXT NOT NULL,
	token_hash    TEXT NOT NULL UNIQUE,
	criado        TEXT NOT NULL,
	ultimo_acesso TEXT NOT NULL DEFAULT '',
	ultima_missao TEXT NOT NULL DEFAULT ''
);
