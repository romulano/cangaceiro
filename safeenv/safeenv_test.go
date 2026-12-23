package safeenv

import (
	"os"
	"strings"
	"testing"
)

func TestBaseDropsSecretsKeepsPath(t *testing.T) {
	os.Setenv("GAIOLA_TOKEN", "segredo-123")
	os.Setenv("CANGACEIRO_TOKEN", "painel-abc")
	os.Setenv("ARAUTO_TOKEN", "arauto-xyz")
	defer func() {
		os.Unsetenv("GAIOLA_TOKEN")
		os.Unsetenv("CANGACEIRO_TOKEN")
		os.Unsetenv("ARAUTO_TOKEN")
	}()
	base := strings.Join(Base(), "\n")
	for _, secret := range []string{"GAIOLA_TOKEN", "CANGACEIRO_TOKEN", "ARAUTO_TOKEN", "segredo-123", "painel-abc"} {
		if strings.Contains(base, secret) {
			t.Errorf("segredo %q vazou no ambiente seguro", secret)
		}
	}
	if !strings.Contains(base, "PATH=") {
		t.Error("PATH devia ser preservado")
	}
}

func TestWithAppendsExtra(t *testing.T) {
	got := strings.Join(With([]string{"HTTP_PROXY=http://127.0.0.1:8788"}), "\n")
	if !strings.Contains(got, "HTTP_PROXY=http://127.0.0.1:8788") {
		t.Error("as variáveis extras (proxy) deviam ser anexadas")
	}
}
