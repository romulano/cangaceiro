package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// PonteServico é um serviço externo que pode ler missões encerradas. O token não é
// guardado, só o hash dele.
type PonteServico struct {
	ID           string `json:"id"`
	Nome         string `json:"nome"`
	Criado       string `json:"criado"`
	UltimoAcesso string `json:"ultimo_acesso"`
	UltimaMissao string `json:"ultima_missao"`
}

type PonteStore struct{ db *sql.DB }

func OpenPonte(db *sql.DB) *PonteStore { return &PonteStore{db: db} }

// O token tem 256 bits aleatórios: um hash simples basta (não há senha fraca a proteger).
func ponteHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Criar cadastra um serviço e devolve o token, que não pode ser lido de novo.
func (p *PonteStore) Criar(nome string) (PonteServico, string, error) {
	nome = strings.TrimSpace(nome)
	if nome == "" || len(nome) > 80 {
		return PonteServico{}, "", errors.New("informe um nome de até 80 caracteres")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return PonteServico{}, "", err
	}
	token := "cgp_" + hex.EncodeToString(b)
	s := PonteServico{ID: genShortID(), Nome: nome, Criado: time.Now().Format(time.RFC3339)}
	_, err := p.db.Exec(`INSERT INTO ponte_servico (id, nome, token_hash, criado) VALUES (?,?,?,?)`, s.ID, s.Nome, ponteHash(token), s.Criado)
	return s, token, err
}

func (p *PonteStore) Listar() ([]PonteServico, error) {
	rows, err := p.db.Query(`SELECT id, nome, criado, ultimo_acesso, ultima_missao FROM ponte_servico ORDER BY criado, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PonteServico{}
	for rows.Next() {
		var s PonteServico
		if err := rows.Scan(&s.ID, &s.Nome, &s.Criado, &s.UltimoAcesso, &s.UltimaMissao); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Autenticar devolve o id do serviço dono do token.
func (p *PonteStore) Autenticar(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	var id string
	err := p.db.QueryRow(`SELECT id FROM ponte_servico WHERE token_hash = ?`, ponteHash(token)).Scan(&id)
	return id, err == nil
}

// Registrar anota o acesso; missao vazia mantém a última lida.
func (p *PonteStore) Registrar(id, missao string) error {
	_, err := p.db.Exec(`UPDATE ponte_servico SET ultimo_acesso = ?, ultima_missao = CASE WHEN ? = '' THEN ultima_missao ELSE ? END WHERE id = ?`,
		time.Now().Format(time.RFC3339), missao, missao, id)
	return err
}

func (p *PonteStore) Revogar(id string) (bool, error) {
	r, err := p.db.Exec(`DELETE FROM ponte_servico WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}
