package scope

import (
	"strings"
	"testing"
)

func TestInScope(t *testing.T) {
	s := Parse([]string{"127.0.0.1", "10.0.0.0/24", "exemplo.com", "*.lab.test"})
	s.Deny("alfred")

	cases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.42", true},
		{"10.0.1.42", false},
		{"exemplo.com", true},
		{"api.exemplo.com", true},
		{"exemplo.com.evil.net", false},
		{"lab.test", true},
		{"a.lab.test", true},
		{"outro.com", false},
		{"alfred", false},
		{"8.8.8.8", false},
	}
	for _, c := range cases {
		if got := s.InScope(c.host); got != c.want {
			t.Errorf("InScope(%q) = %v, quer %v", c.host, got, c.want)
		}
	}
}

func TestFileNamesAreNotHosts(t *testing.T) {
	s := Parse([]string{"192.168.56.0/24"})
	cmd := `curl -s 'http://192.168.56.39/' --data 'xml=<!ENTITY x SYSTEM "php://filter/convert.base64-encode/resource=/var/www/html/index.php">' ; cat /flag.txt ; cat config.yaml robots.txt app.js`
	in, out := s.Classify(cmd)
	foundTarget := false
	for _, h := range in {
		if h == "192.168.56.39" {
			foundTarget = true
		}
	}
	if !foundTarget {
		t.Errorf("alvo 192.168.56.39 deveria estar no escopo; in=%v", in)
	}
	if len(out) != 0 {
		t.Errorf("nenhum nome de arquivo deveria virar host fora do escopo, veio %v", out)
	}
	_, out2 := s.Classify(`curl http://evil.example.com/x && wget http://10.9.9.9/y`)
	foundDomain, foundIP := false, false
	for _, h := range out2 {
		if h == "evil.example.com" {
			foundDomain = true
		}
		if h == "10.9.9.9" {
			foundIP = true
		}
	}
	if !foundDomain || !foundIP {
		t.Errorf("domínio/IP real fora do escopo deveria ser pego, veio %v", out2)
	}
}

func TestURLWithTrailingPunctuationStaysInScope(t *testing.T) {
	s := Parse([]string{"172.20.3.157", "alvo-c.lab"})
	cmd := `B=http://172.20.3.157; H='Host: alvo-c.lab'; curl --noproxy '*' -H "$H" $B/api/register`
	in, out := s.Classify(cmd)
	foundTarget := false
	for _, h := range in {
		if h == "172.20.3.157" {
			foundTarget = true
		}
	}
	if !foundTarget {
		t.Errorf("172.20.3.157 (no escopo) deveria estar em in; in=%v out=%v", in, out)
	}
	for _, h := range out {
		if strings.Contains(h, "172.20.3.157") {
			t.Errorf("o IP do escopo não deveria aparecer em out (pontuação grudada?): %q", h)
		}
	}
}

func TestAddExpandsScopeAtRuntime(t *testing.T) {
	s := Parse([]string{"172.20.3.157"})
	if s.InScope("api.alvo-c.lab") {
		t.Fatal("api.alvo-c.lab não deveria estar no escopo ainda")
	}
	if got := s.Add("alvo-c.lab"); got != "alvo-c.lab" {
		t.Errorf("Add devolveu %q, quer alvo-c.lab", got)
	}
	if !s.InScope("alvo-c.lab") || !s.InScope("api.alvo-c.lab") {
		t.Error("após Add(alvo-c.lab), alvo-c.lab e api.alvo-c.lab deveriam estar no escopo")
	}
	if got := s.Add("  "); got != "" {
		t.Errorf("Add de entrada vazia deveria devolver \"\", veio %q", got)
	}
}

func TestInactiveScopeAllowsAll(t *testing.T) {
	s := Parse(nil)
	if !s.InScope("qualquer.com") {
		t.Error("escopo vazio deveria permitir tudo")
	}
	s.Deny("alfred")
	if s.InScope("alfred") {
		t.Error("host negado deveria continuar fora mesmo com escopo vazio")
	}
}

func TestClassifyFromCommand(t *testing.T) {
	s := Parse([]string{"127.0.0.1", "exemplo.com"})
	in, out := s.Classify(`curl https://api.exemplo.com/login && nmap 10.0.0.5 http://mal.com/`)
	if len(in) == 0 {
		t.Errorf("esperava hosts no escopo, veio %v", in)
	}
	foundMal, foundIP := false, false
	for _, h := range out {
		if h == "mal.com" {
			foundMal = true
		}
		if h == "10.0.0.5" {
			foundIP = true
		}
	}
	if !foundMal || !foundIP {
		t.Errorf("esperava mal.com e 10.0.0.5 fora do escopo, veio %v", out)
	}
}

func TestOutputFilenamesAreNotTreatedAsHosts(t *testing.T) {
	sc := Parse([]string{"172.20.4.216", "alvo-c.lab"})
	cmd := `curl -s --noproxy '*' -b cj.txt -H 'Host: alvo-c.lab' -D proof.hdr -o out.bin ` +
		`http://172.20.4.216/api/applications/68/proof > body.raw; cat out.head resp.dat`
	if _, out := sc.Classify(cmd); len(out) > 0 {
		t.Fatalf("nomes de arquivo tratados como host fora do escopo: %v", out)
	}
	if !sc.InScope("172.20.4.216") || !sc.InScope("alvo-c.lab") {
		t.Fatal("o alvo legítimo deveria estar no escopo")
	}
}
