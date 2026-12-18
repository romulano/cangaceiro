package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestApex(t *testing.T) {
	casos := map[string]string{
		"victim.com":         "victim.com",
		"api.victim.com":     "victim.com",
		"a.b.c.victim.com":   "victim.com",
		"localhost":          "localhost",
		"victim.com:8443":    "victim.com",
		"api.victim.com:443": "victim.com",
	}
	for in, want := range casos {
		if got := apex(in); got != want {
			t.Errorf("apex(%q) = %q, queria %q", in, got, want)
		}
	}
}

func TestTrocarPrimeiroPonto(t *testing.T) {
	if got := trocarPrimeiroPonto("api.victim.com"); got != "apixvictim.com" {
		t.Errorf("trocarPrimeiroPonto = %q", got)
	}
	if got := trocarPrimeiroPonto("semponto"); got != "" {
		t.Errorf("host sem ponto deveria dar \"\", deu %q", got)
	}
}

func TestRefletiuEcoaVerbatim(t *testing.T) {
	o := "https://corsprobe-abc.example"
	if !refletiu(resposta{acaoPresente: true, acao: o}, o) {
		t.Error("eco idêntico não foi reconhecido como reflexão")
	}
	if !refletiu(resposta{acaoPresente: true, acao: " " + o + " "}, o) {
		t.Error("eco com espaço em volta não foi reconhecido (trim)")
	}
	if refletiu(resposta{acaoPresente: true, acao: "https://app.victim.com"}, o) {
		t.Error("ACAO fixo foi tratado como reflexão da origem enviada")
	}
	if refletiu(resposta{acaoPresente: true, acao: "*"}, o) {
		t.Error("curinga foi tratado como reflexão da isca")
	}
	if refletiu(resposta{acaoPresente: false}, o) {
		t.Error("ACAO ausente foi tratado como reflexão")
	}
	if !refletiu(resposta{acaoPresente: true, acao: "null"}, "null") {
		t.Error("null refletido não foi reconhecido")
	}
}

func TestClassificarSeveridadePorCredencial(t *testing.T) {
	u, _ := url.Parse("https://api.victim.com/conta")
	tab := []struct {
		id        string
		origem    string
		cred      bool
		wantFtype string
		wantSev   string
	}{
		{"arbitraria", "https://corsprobe-x.example", true, "cors-origem-refletida", "high"},
		{"arbitraria", "https://corsprobe-x.example", false, "cors-origem-refletida", "low"},
		{"null", "null", true, "cors-null-confiavel", "high"},
		{"null", "null", false, "cors-null-confiavel", "low"},
		{"subdominio", "https://x.victim.com", true, "cors-subdominio-confiavel", "med"},
		{"subdominio", "https://x.victim.com", false, "cors-subdominio-confiavel", "info"},
		{"prefixo", "https://api.victim.com.x.example", true, "cors-bypass-parser", "high"},
		{"sufixo", "https://xvictim.com", false, "cors-bypass-parser", "low"},
		{"ponto", "https://apixvictim.com", true, "cors-bypass-parser", "high"},
		{"esquema", "http://api.victim.com", true, "cors-bypass-parser", "high"},
	}
	for _, c := range tab {
		a, ok := classificar(teste{id: c.id, origem: c.origem}, resposta{status: 200, acao: c.origem, acaoPresente: true, acac: c.cred, tam: 100}, u)
		if !ok {
			t.Errorf("%s cred=%v: classificar não devolveu achado", c.id, c.cred)
			continue
		}
		if a.ftype != c.wantFtype || a.sev != c.wantSev {
			t.Errorf("%s cred=%v: got %s/%s, queria %s/%s", c.id, c.cred, a.ftype, a.sev, c.wantFtype, c.wantSev)
		}
		if !strings.Contains(a.detail, c.origem) {
			t.Errorf("%s: detail não cita o ACAO verbatim: %q", c.id, a.detail)
		}
	}
}

func TestCuringaEInfo(t *testing.T) {
	u, _ := url.Parse("https://api.victim.com/dados")
	a, ok := curinga(resposta{acaoPresente: true, acao: "*"}, resposta{}, u)
	if !ok || a.ftype != "cors-curinga" || a.sev != "info" {
		t.Errorf("curinga: ok=%v ftype=%s sev=%s", ok, a.ftype, a.sev)
	}
	if _, ok := curinga(resposta{}, resposta{}, u); ok {
		t.Error("sem curinga deveria devolver ok=false")
	}
}

func srv(fn func(origin string) (acao string, set bool, acac bool)) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acao, set, acac := fn(r.Header.Get("Origin"))
		if set {
			w.Header().Set("Access-Control-Allow-Origin", acao)
		}
		if acac {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		io.WriteString(w, "conteudo de teste — resposta com algum dado autenticado fake")
	}))
}

func avaliarURL(t *testing.T, raw string, headers ...string) []achado {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	o := opcoes{url: raw, metodo: "GET", ua: "corsprobe-test", timeout: 5 * time.Second, maxCorpo: 1 << 20, headers: headers}
	cli := &http.Client{Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	a, _, err := avaliar(context.Background(), o, u, cli, novoLimitador(0))
	if err != nil {
		t.Fatalf("avaliar: %v", err)
	}
	return a
}

func temFtype(as []achado, ftype string) *achado {
	for i := range as {
		if as[i].ftype == ftype {
			return &as[i]
		}
	}
	return nil
}

func TestIntegracaoReflexaoArbitrariaComCredenciais(t *testing.T) {
	ts := srv(func(o string) (string, bool, bool) {
		if o == "" {
			return "", false, false
		}
		return o, true, true
	})
	defer ts.Close()

	as := avaliarURL(t, ts.URL)
	if len(as) != 1 {
		t.Fatalf("queria exatamente 1 achado (arbitrária subsume o resto), veio %d: %+v", len(as), as)
	}
	if as[0].ftype != "cors-origem-refletida" || as[0].sev != "high" {
		t.Errorf("got %s/%s, queria cors-origem-refletida/high", as[0].ftype, as[0].sev)
	}
}

func TestIntegracaoReflexaoSemCredenciaisEBaixo(t *testing.T) {
	ts := srv(func(o string) (string, bool, bool) {
		if o == "" {
			return "", false, false
		}
		return o, true, false
	})
	defer ts.Close()

	as := avaliarURL(t, ts.URL)
	a := temFtype(as, "cors-origem-refletida")
	if a == nil || a.sev != "low" {
		t.Errorf("queria cors-origem-refletida/low, veio %+v", as)
	}
}

func TestIntegracaoSemCorsNaoAcusa(t *testing.T) {
	ts := srv(func(string) (string, bool, bool) { return "", false, false })
	defer ts.Close()
	if as := avaliarURL(t, ts.URL); len(as) != 0 {
		t.Errorf("endpoint sem CORS não pode gerar achado, veio %+v", as)
	}
}

func TestIntegracaoAllowlistFixaNaoEFalsoPositivo(t *testing.T) {
	const permitida = "https://parceiro-confiavel.example"
	ts := srv(func(o string) (string, bool, bool) {
		if o == permitida {
			return o, true, true
		}
		return "", false, false
	})
	defer ts.Close()
	if as := avaliarURL(t, ts.URL); len(as) != 0 {
		t.Errorf("allowlist fixa foi acusada como falha (falso positivo): %+v", as)
	}
}

func TestIntegracaoCuringa(t *testing.T) {
	ts := srv(func(string) (string, bool, bool) { return "*", true, false })
	defer ts.Close()
	as := avaliarURL(t, ts.URL)
	a := temFtype(as, "cors-curinga")
	if a == nil || a.sev != "info" {
		t.Errorf("queria cors-curinga/info, veio %+v", as)
	}
}

func TestIntegracaoBypassPrefixo(t *testing.T) {
	var allowPfx string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o := r.Header.Get("Origin")
		if allowPfx != "" && strings.HasPrefix(o, allowPfx) {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		io.WriteString(w, "conteudo")
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	allowPfx = "http://" + u.Hostname()

	as := avaliarURL(t, ts.URL)
	if temFtype(as, "cors-origem-refletida") != nil {
		t.Errorf("a isca arbitrária não deveria refletir aqui: %+v", as)
	}
	a := temFtype(as, "cors-bypass-parser")
	if a == nil || a.sev != "high" {
		t.Errorf("queria cors-bypass-parser/high, veio %+v", as)
	}
}
