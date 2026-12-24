package store

import (
	"strings"
	"testing"
)

func TestPonteGuardaSoOHash(t *testing.T) {
	db := openTestDB(t, t.TempDir())
	defer db.Close()
	p := OpenPonte(db)
	s, token, err := p.Criar(" ensino ")
	if err != nil || s.Nome != "ensino" || len(token) < 60 {
		t.Fatal(s, token, err)
	}
	var hash string
	if err := db.QueryRow(`SELECT token_hash FROM ponte_servico WHERE id = ?`, s.ID).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hash, token) || strings.Contains(token, hash) {
		t.Fatal("token guardado em claro")
	}
	if id, ok := p.Autenticar(token); !ok || id != s.ID {
		t.Fatal("token válido recusado")
	}
	for _, x := range []string{"", hash, token + "0", token[:len(token)-1]} {
		if _, ok := p.Autenticar(x); ok {
			t.Errorf("aceitou %q", x)
		}
	}
	p.Registrar(s.ID, "m1")
	p.Registrar(s.ID, "") // listar não apaga a última missão lida
	if l, _ := p.Listar(); len(l) != 1 || l[0].UltimaMissao != "m1" {
		t.Errorf("registro errado: %+v", l)
	}
	if _, _, err := p.Criar("  "); err == nil {
		t.Error("aceitou nome vazio")
	}
	if ok, _ := p.Revogar("nada"); ok {
		t.Error("revogou o que não existe")
	}
}
