package ingest

import "testing"

const nmapXML = `<?xml version="1.0"?>
<nmaprun scanner="nmap">
 <host>
  <status state="up"/>
  <address addr="10.0.0.5" addrtype="ipv4"/>
  <hostnames><hostname name="alvo.lab"/></hostnames>
  <ports>
   <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9"/></port>
   <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"/></port>
   <port protocol="tcp" portid="443"><state state="closed"/></port>
  </ports>
 </host>
</nmaprun>`

func TestParseNmap(t *testing.T) {
	r, err := Auto([]byte(nmapXML), "nmap top")
	if err != nil {
		t.Fatal(err)
	}
	if r.Format != "nmap-xml" {
		t.Errorf("formato: %s", r.Format)
	}
	var hasHost, hasSvc80, hasTech bool
	for _, a := range r.Assets {
		switch {
		case a.Type == "host" && a.Value == "10.0.0.5":
			hasHost = true
		case a.Type == "service" && a.Value == "10.0.0.5:80/tcp":
			hasSvc80 = true
			if a.Meta["product"] != "nginx" || a.Meta["version"] != "1.18.0" {
				t.Errorf("meta do serviço errada: %v", a.Meta)
			}
		case a.Type == "tech" && a.Value == "nginx 1.18.0":
			hasTech = true
		case a.Type == "service" && a.Value == "10.0.0.5:443/tcp":
			t.Error("porta fechada não devia virar serviço")
		}
	}
	if !hasHost || !hasSvc80 || !hasTech {
		t.Fatalf("faltou ativo: host=%v svc80=%v tech=%v (%+v)", hasHost, hasSvc80, hasTech, r.Assets)
	}
	if len(r.Facts) != 2 {
		t.Errorf("esperava 2 fatos (2 portas abertas), veio %d", len(r.Facts))
	}
}

const nucleiJSONL = `{"template-id":"CVE-2021-1234","type":"http","host":"https://alvo.lab","matched-at":"https://alvo.lab/api","info":{"name":"Teste CVE","severity":"high","tags":["cve"]}}
{"template-id":"tech-detect","type":"http","host":"https://alvo.lab","matched-at":"https://alvo.lab/","info":{"name":"nginx","severity":"info"}}`

func TestParseNuclei(t *testing.T) {
	r, err := Auto([]byte(nucleiJSONL), "nuclei")
	if err != nil {
		t.Fatal(err)
	}
	if r.Format != "nuclei-jsonl" {
		t.Errorf("formato: %s", r.Format)
	}
	if len(r.Facts) != 2 {
		t.Fatalf("esperava 2 fatos, veio %d", len(r.Facts))
	}
	// o endpoint matched-at vira ativo
	var hasEndpoint bool
	for _, a := range r.Assets {
		if a.Type == "endpoint" && a.Value == "https://alvo.lab/api" {
			hasEndpoint = true
		}
	}
	if !hasEndpoint {
		t.Errorf("faltou o endpoint do match: %+v", r.Assets)
	}
}

const ndjson = `{"host":"10.0.0.9","port":"8080","service":"http","product":"Apache","title":"painel exposto","severity":"medium"}
{"url":"https://alvo.lab/debug","title":"debug endpoint aberto"}`

func TestParseNDJSON(t *testing.T) {
	r, err := Auto([]byte(ndjson), "arsenal")
	if err != nil {
		t.Fatal(err)
	}
	if r.Format != "ndjson" {
		t.Errorf("formato: %s", r.Format)
	}
	if len(r.Facts) < 2 {
		t.Errorf("esperava >=2 fatos, veio %d", len(r.Facts))
	}
	var hasEndpoint, hasSvc bool
	for _, a := range r.Assets {
		if a.Type == "endpoint" && a.Value == "https://alvo.lab/debug" {
			hasEndpoint = true
		}
		if a.Type == "service" && a.Value == "10.0.0.9:8080" {
			hasSvc = true
		}
	}
	if !hasEndpoint || !hasSvc {
		t.Errorf("ativos faltando: endpoint=%v svc=%v (%+v)", hasEndpoint, hasSvc, r.Assets)
	}
}

func TestUnknownFormat(t *testing.T) {
	if _, err := Auto([]byte("texto solto de nmap normal\nPORT STATE\n22 open"), "x"); err == nil {
		t.Error("texto não estruturado devia falhar")
	}
	if _, err := Auto([]byte("   "), "x"); err == nil {
		t.Error("vazio devia falhar")
	}
}
