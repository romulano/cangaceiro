package store

import "testing"

func TestClassifyCapabilityKind_WholeWord(t *testing.T) {
	cases := map[string]string{
		// os falsos positivos de 4.4: pedaço de palavra NÃO deve classificar
		"Exposição de resources do Kubernetes":       "leak", // "resources" não vira rce; cai em "exposição"
		"Enumeração do servidor web Apache":           "",     // "servidor" não vira idor/authz
		"Upload de selfie no perfil sem validação":    "upload", // "selfie" não vira lfi; "upload" classifica
		"design do fluxo de login":                    "",     // "design" não vira token-forge por "sign"
		// verdadeiros positivos (palavra inteira) continuam
		"RCE pré-autenticação via upload":             "rce",  // rce ganha de upload (vem antes)
		"IDOR no endpoint /api/users/{id}":            "authz-bypass",
		"LFI em ?file=":                               "lfi",
		"SQLi na busca":                               "sqli",
		"JWT com alg=none":                            "token-forge",
		"Desserialização insegura de pickle":          "deserialization",
		"Vazamento de dados de clientes":              "leak",
	}
	for in, want := range cases {
		if got := ClassifyCapabilityKind(in); got != want {
			t.Errorf("ClassifyCapabilityKind(%q)=%q, quero %q", in, got, want)
		}
	}
}
