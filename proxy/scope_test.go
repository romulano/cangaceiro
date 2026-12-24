package proxy

import (
	"testing"

	"cangaceiro/scope"
)

// mkScope monta um escopo ativo com os alvos dados.
func mkScope(t *testing.T, entries ...string) *scope.Scope {
	t.Helper()
	sc := scope.Parse(entries)
	if !sc.Active() {
		t.Fatalf("escopo deveria estar ativo para %v", entries)
	}
	return sc
}

func TestScopeVerdict(t *testing.T) {
	alvo := mkScope(t, "alvo.exemplo.com")

	cases := []struct {
		nome         string
		mode         string
		sc           *scope.Scope
		host, method string
		wantOff      bool
		wantBlock    bool
	}{
		// Sem escopo configurado: nunca marca, nunca bloqueia.
		{"nil-scope", "monitor", nil, "qualquer.com", "POST", false, false},
		// Modo off: mesmo fora do alvo, não marca.
		{"off-ignora", "off", alvo, "fora.com", "POST", false, false},
		// Monitor: dentro do alvo não marca.
		{"monitor-dentro", "monitor", alvo, "alvo.exemplo.com", "POST", false, false},
		// Monitor: fora do alvo MARCA, mas não bloqueia (nem POST).
		{"monitor-fora-get", "monitor", alvo, "fora.com", "GET", true, false},
		{"monitor-fora-post", "monitor", alvo, "fora.com", "POST", true, false},
		// Enforce: dentro do alvo passa limpo.
		{"enforce-dentro", "enforce", alvo, "alvo.exemplo.com", "POST", false, false},
		// Enforce: GET/HEAD/OPTIONS fora do alvo = pesquisa passiva, marca mas passa.
		{"enforce-fora-get", "enforce", alvo, "fora.com", "GET", true, false},
		{"enforce-fora-head", "enforce", alvo, "fora.com", "HEAD", true, false},
		{"enforce-fora-options", "enforce", alvo, "fora.com", "OPTIONS", true, false},
		// Enforce: métodos com efeito colateral fora do alvo são BLOQUEADOS.
		{"enforce-fora-post", "enforce", alvo, "fora.com", "POST", true, true},
		{"enforce-fora-put", "enforce", alvo, "fora.com", "PUT", true, true},
		{"enforce-fora-delete", "enforce", alvo, "fora.com", "delete", true, true}, // minúsculo também
		// Host vazio nunca marca.
		{"host-vazio", "enforce", alvo, "", "POST", false, false},
	}

	for _, c := range cases {
		t.Run(c.nome, func(t *testing.T) {
			p := &Proxy{}
			p.SetScopeModeFromEnv(c.mode)
			p.SetScope(c.sc)
			off, block := p.scopeVerdict(c.host, c.method)
			if off != c.wantOff || block != c.wantBlock {
				t.Fatalf("scopeVerdict(%q,%q) modo=%s = (off=%v,block=%v); quero (off=%v,block=%v)",
					c.host, c.method, c.mode, off, block, c.wantOff, c.wantBlock)
			}
		})
	}
}

// Escopo vazio/inativo: InScope devolve true, então o proxy não marca nada,
// mesmo em enforce — não quebra uma sessão sem escopo definido.
func TestScopeVerdictEscopoVazio(t *testing.T) {
	p := &Proxy{}
	p.SetScopeModeFromEnv("enforce")
	p.SetScope(scope.Parse(nil)) // inativo
	off, block := p.scopeVerdict("qualquer.com", "POST")
	if off || block {
		t.Fatalf("escopo vazio não deveria marcar nem bloquear; off=%v block=%v", off, block)
	}
}

// Host explicitamente EXCLUÍDO é tratado como fora de escopo (o operador disse
// "não toque"), inclusive para bloqueio em enforce.
func TestScopeVerdictExcluido(t *testing.T) {
	sc := mkScope(t, "alvo.exemplo.com")
	sc.Exclude("admin.alvo.exemplo.com")

	p := &Proxy{}
	p.SetScopeModeFromEnv("enforce")
	p.SetScope(sc)

	// O subdomínio excluído: marcado, e POST bloqueado.
	off, block := p.scopeVerdict("admin.alvo.exemplo.com", "POST")
	if !off || !block {
		t.Fatalf("host excluído deveria ser off-scope e bloqueado em enforce; off=%v block=%v", off, block)
	}
}

// O padrão (env vazio) é monitor: marca mas não bloqueia.
func TestScopeModePadraoEhMonitor(t *testing.T) {
	p := &Proxy{}
	p.SetScopeModeFromEnv("") // vazio => monitor
	p.SetScope(mkScope(t, "alvo.exemplo.com"))
	off, block := p.scopeVerdict("fora.com", "POST")
	if !off || block {
		t.Fatalf("padrão deveria ser monitor (marca, não bloqueia); off=%v block=%v", off, block)
	}
}
