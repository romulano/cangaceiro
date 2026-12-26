package store

import (
	"strings"
	"testing"
)

func TestClassifyByCategory(t *testing.T) {
	cases := []struct {
		cat, want string
	}{
		{"idor", "acesso-identidade"},
		{"jwt", "acesso-identidade"},
		{"access-control", "acesso-identidade"},
		{"injection", "injecao"},
		{"sqli", "injecao"},
		{"xxe", "injecao"},
		{"ssrf", "ssrf-redirect"},
		{"upload", "arquivos-exec"},
		{"deserialization", "arquivos-exec"},
		{"graphql", "api"},
		{"logic", "logica-negocio"},
		{"logica", "logica-negocio"},
		{"secrets", "config-exposicao"},
		{"config", "config-exposicao"},
		{"rede", "rede-infra"},
		{"ad-kerberos", "active-directory"},
		{"ad-recon", "active-directory"},
		{"ad-mssql", "active-directory"},
		{"kerberos", "active-directory"},
		{"nuvem", "nuvem"},
		{"crypto", "cripto"},
		{"llm", "ia-agentes"},
		{"agentic", "ia-agentes"},
		{"mcp", "ia-agentes"},
		{"privesc", "posexploracao"},
		{"kubernetes", "posexploracao"},
		{"container", "posexploracao"},
		{"docker", "posexploracao"},
		{"mobile", "mobile"},
		{"recon", "recon"},
		{"pwn", "binario"},
		{"kernel", "binario"},
		{"heap", "binario"},
	}
	for _, c := range cases {
		if got := Classify(c.cat, nil, ""); got != c.want {
			t.Errorf("Classify(cat=%q) = %q, quer %q", c.cat, got, c.want)
		}
	}
}

func TestClassifyFallbackTagsTitle(t *testing.T) {
	// categoria vazia/desconhecida: cai para tags/título (estágio 2)
	if got := Classify("", []string{"prompt injection"}, "Jailbreak do agente"); got != "ia-agentes" {
		t.Errorf("tags prompt injection = %q, quer ia-agentes", got)
	}
	if got := Classify("web", nil, "Reflected XSS no parâmetro de busca"); got != "injecao" {
		t.Errorf("título XSS = %q, quer injecao", got)
	}
	if got := Classify("", nil, "SSRF via webhook de callback"); got != "ssrf-redirect" {
		t.Errorf("título SSRF = %q, quer ssrf-redirect", got)
	}
	if got := Classify("web", []string{"memory"}, "Use After Free"); got != "binario" {
		t.Errorf("título Use After Free = %q, quer binario", got)
	}
	if got := Classify("", nil, "Kernel: bypass de KASLR via over-read"); got != "binario" {
		t.Errorf("título kernel = %q, quer binario", got)
	}
	if got := Classify("", nil, "algo totalmente sem relação zzz"); got != DomainOther {
		t.Errorf("sem casar = %q, quer %q", got, DomainOther)
	}
}

func TestBuildClassMap(t *testing.T) {
	rows := []classRow{
		{"idor", nil, "IDOR por id", true},
		{"jwt", nil, "JWT alg none", true},
		{"access-control", nil, "Mass assignment", true},
		{"ssrf", nil, "SSRF em fetcher", true},
		{"ad-kerberos", nil, "Kerberoasting", true},
		{"recon", nil, "desabilitado", false}, // não entra (disabled)
	}
	m := buildClassMap("== MAPA TESTE", "knowledge", rows)
	if m == "" {
		t.Fatal("mapa vazio")
	}
	// 5 habilitados no total
	if !strings.Contains(m, "(5 no total") {
		t.Errorf("contagem total errada:\n%s", m)
	}
	// acesso-identidade tem 3 (idor, jwt, access-control) e deve vir primeiro
	if !strings.Contains(m, "acesso-identidade (3)") {
		t.Errorf("acesso-identidade deveria ter 3:\n%s", m)
	}
	// o item desabilitado não deve aparecer
	if strings.Contains(m, "recon") {
		t.Errorf("item desabilitado vazou no mapa:\n%s", m)
	}
	// instrui a buscar com a ferramenta
	if !strings.Contains(m, "action=search") || !strings.Contains(m, "domain=") {
		t.Errorf("mapa não instrui a busca por domínio:\n%s", m)
	}
}

// TestClassifyFronteiraDePalavra cobre o bug "sql" casava "mysql"/"mssql" (tornando o
// domínio rede-infra inalcançável por essas tags) e a taxonomia de classes web modernas.
func TestClassifyFronteiraDePalavra(t *testing.T) {
	cases := []struct{ in, want string }{
		// "sql" ainda casa injeção por prefixo/fronteira à esquerda…
		{"sqli", "injecao"},
		{"sql injection", "injecao"},
		// …mas NÃO engole mysql/mssql, que agora caem em rede-infra (seu domínio)
		{"mysql", "rede-infra"},
		{"mssql", "rede-infra"},
		{"postgres", "rede-infra"},
		// classes web modernas (melhoria de taxonomia)
		{"http request smuggling", "injecao"},
		{"desync attack", "injecao"},
		{"prototype pollution", "injecao"},
		{"dependency confusion", "config-exposicao"},
		{"web cache deception", "config-exposicao"},
	}
	for _, c := range cases {
		if got := Classify("", []string{c.in}, ""); got != c.want {
			t.Errorf("Classify(tag=%q) = %q, quer %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := []struct{ in, want string }{
		{"injecao", "injecao"},         // já é slug canônico
		{"INJECAO", "injecao"},         // caixa alta
		{"  injecao  ", "injecao"},     // espaços
		{"sqli", "injecao"},            // sinônimo de categoria
		{"sql-injection", "injecao"},   // idem
		{"ssti", "injecao"},            // idem
		{"ad-cs", "active-directory"},  // prefixo ad-
		{"mysql", "rede-infra"},        // via classificação por palavra-chave
		{"mssql", "rede-infra"},        // idem
		{"", ""},                       // vazio → buscar sem filtro
		{"dominio-que-nao-existe", ""}, // desconhecido → buscar sem filtro
	}
	for _, c := range cases {
		if got := NormalizeDomain(c.in); got != c.want {
			t.Errorf("NormalizeDomain(%q) = %q, quer %q", c.in, got, c.want)
		}
	}
}
