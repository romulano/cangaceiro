package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Faltando -payload, bisect/bypass saem com erro DEPOIS de o begin já ter sido
// emitido; o stream -json precisa fechar com um end (ok:false) mesmo assim.
// O os.Exit mata o processo, então o caso roda num subprocesso e a mãe confere
// a primeira e a última linha do NDJSON. Servidor só em loopback (httptest).
func TestFaltaPayloadFechaStream(t *testing.T) {
	if mode := os.Getenv("WP_CHILD_MODE"); mode != "" {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("ok"))
		}))
		defer srv.Close()
		os.Args = []string{"wafprobe", "-u", srv.URL + "/?search=FUZZ",
			"-mode", mode, "-json", "-block-code", "403", "-q"}
		main()
		return
	}
	for _, mode := range []string{"bisect", "bypass"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run", "TestFaltaPayloadFechaStream")
			cmd.Env = append(os.Environ(), "WP_CHILD_MODE="+mode)
			out, err := cmd.Output()
			s := strings.TrimSpace(string(out))
			ee, ok := err.(*exec.ExitError)
			if !ok || ee.ExitCode() != 2 {
				t.Fatalf("esperava exit 2, veio err=%v stdout=%q", err, s)
			}
			lines := strings.Split(s, "\n")
			if !strings.Contains(lines[0], `"kind":"begin"`) {
				t.Fatalf("primeira linha não é begin: %q", lines[0])
			}
			last := lines[len(lines)-1]
			if !strings.Contains(last, `"kind":"end"`) || !strings.Contains(last, `"ok":false`) {
				t.Fatalf("última linha não é end(ok:false): %q", last)
			}
		})
	}
}
