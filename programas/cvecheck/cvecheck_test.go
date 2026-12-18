package main

import "testing"

func kevDeTeste(t *testing.T) *KEV {
	t.Helper()
	k, err := carregarKEV()
	if err != nil {
		t.Fatalf("KEV embutido ilegível: %v", err)
	}
	if len(k.Entradas) < 1000 {
		t.Fatalf("KEV com só %d entradas — embed quebrado?", len(k.Entradas))
	}
	return k
}

func TestCasamentoForte(t *testing.T) {
	k := kevDeTeste(t)
	hits := k.Casar("Apache Tomcat 9.0.30")
	if len(hits) == 0 {
		t.Fatal("Tomcat não casou nada")
	}
	viuTomcat := false
	for _, m := range hits {
		if !m.Forte {
			t.Errorf("casamento fraco vazou apesar de haver forte: %s (%s)", m.CVE, m.Product)
		}
		if contemToken(m.Product, "tomcat") {
			viuTomcat = true
		}
	}
	if !viuTomcat {
		t.Error("nenhum resultado é de Tomcat — casamento forte não pegou o produto certo")
	}
}

func TestNaoInundaPorFabricante(t *testing.T) {
	k := kevDeTeste(t)
	hits := k.Casar("Apache Tomcat 9.0.30")
	for _, m := range hits {
		if contemToken(m.Product, "ofbiz") || contemToken(m.Product, "flink") ||
			contemToken(m.Product, "hugegraph") {
			t.Errorf("produto Apache irrelevante vazou para um banner de Tomcat: %s (%s)", m.CVE, m.Product)
		}
	}
}

func TestBannerGenericoNaoCasa(t *testing.T) {
	k := kevDeTeste(t)
	if hits := k.Casar("server"); len(hits) != 0 {
		t.Errorf("banner genérico 'server' casou %d entradas (esperado 0)", len(hits))
	}
	if hits := k.Casar(""); len(hits) != 0 {
		t.Errorf("banner vazio casou %d entradas", len(hits))
	}
}

func TestNormalizar(t *testing.T) {
	casos := map[string]string{
		"Apache httpd/2.4.49": "apache httpd 2 4 49",
		"  OpenSSH_8.2p1  ":   "openssh 8 2p1",
	}
	for in, want := range casos {
		if got := normalizar(in); got != want {
			t.Errorf("normalizar(%q) = %q, queria %q", in, got, want)
		}
	}
}

func contemToken(s, tok string) bool {
	return casaTermo(" "+normalizar(s)+" ", tok)
}

func TestBannersDoIncidenteNaoCasamProdutoMicrosoft(t *testing.T) {
	kev := &KEV{Entradas: []Entrada{
		{CVE: "CVE-2023-36802", Vendor: "Microsoft", Product: "Streaming Service Proxy"},
		{CVE: "CVE-2014-4077", Vendor: "Microsoft", Product: "Input Method Editor (IME) Japanese"},
		{CVE: "CVE-2021-41773", Vendor: "Apache", Product: "HTTP Server"},
		{CVE: "CVE-2020-1938", Vendor: "Apache", Product: "Tomcat"},
	}}
	for _, b := range []string{
		"http-proxy HTTP/1.1 200 OK",
		"http-alt HTTP/1.0 501 Unsupported method ('GET') | Server:BaseHTTP/0.6 Python/3.12.3",
		"HTTP/1.1 200 OK | Server:nginx/1.24.0 (Ubuntu)",
	} {
		for _, m := range kev.Casar(b) {
			if m.Entrada.Vendor == "Microsoft" {
				t.Errorf("%q casou %s (%s)", b, m.Entrada.CVE, m.Entrada.Product)
			}
		}
	}
	if ms := kev.Casar("Apache Tomcat/9.0.30"); len(ms) != 1 || ms[0].Entrada.CVE != "CVE-2020-1938" || !ms[0].Forte {
		t.Errorf("Tomcat continua casando forte, e só ele: %+v", ms)
	}
	if ms := kev.Casar("Apache httpd 2.4.49"); len(ms) != 2 {
		t.Errorf("sem produto específico, o fabricante Apache segue casando fraco: %+v", ms)
	}
}
