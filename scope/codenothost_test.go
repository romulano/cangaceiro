package scope

import "testing"

func TestExtract_CodeTokensNotHosts(t *testing.T) {
	// Tokens de código que NÃO devem ser tratados como host (falsos positivos
	// que empurravam o agente a disfarçar o comando — ver 4.1).
	for _, cmd := range []string{
		`subprocess.run(["ls","-la"])`,
		`echo subprocess.run`,
		`yq '.metadata.name' k8s.yaml`,
		`grep ASP.NET resposta.txt`,
		`print(obj.name)`,
	} {
		if got := Extract(cmd); len(got) != 0 {
			t.Errorf("Extract(%q) tratou código como host; got=%v", cmd, got)
		}
	}
}

func TestExtract_RealHostsStillCaught(t *testing.T) {
	// A redução de falsos positivos não pode criar falso-negativo: host real
	// chega pela URL ou pelo comando de rede.
	cases := map[string]string{
		"curl http://evil.app/x":       "evil.app",
		"curl evil.app":                "evil.app",
		"wget http://leak.dev/p":       "leak.dev",
		"nc target.run 443":            "target.run",
		"curl http://a.metadata.name/": "a.metadata.name",
	}
	for cmd, want := range cases {
		if got := Extract(cmd); !has(got, want) {
			t.Errorf("Extract(%q) deveria extrair o host real %q; got=%v", cmd, want, got)
		}
	}
}
