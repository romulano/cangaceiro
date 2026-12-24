package netctl

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"cangaceiro/store"
)

func TestResolveProxyValidacao(t *testing.T) {
	// Sem URL: erro claro, sem rede.
	if _, err := ResolveProxy(store.ProxyConfig{}, io.Discard); err == nil || !strings.Contains(err.Error(), "sem URL") {
		t.Fatalf("proxy sem URL deveria falhar com 'sem URL'; veio %v", err)
	}
	// URL sem host: inválida, detectada antes de qualquer sondagem de rede.
	for _, raw := range []string{"http://", "garbage", "sem-esquema"} {
		if _, err := ResolveProxy(store.ProxyConfig{URL: raw, Name: "p"}, io.Discard); err == nil || !strings.Contains(err.Error(), "inválida") {
			t.Fatalf("URL %q deveria ser inválida; veio %v", raw, err)
		}
	}
}

func TestVPNLabel(t *testing.T) {
	if got := vpnLabel(store.VPNConfig{Name: "lab", Dir: "/x"}); got != "lab" {
		t.Fatalf("com Name deveria usar o Name; veio %q", got)
	}
	if got := vpnLabel(store.VPNConfig{Dir: "/opt/vpn"}); got != "/opt/vpn" {
		t.Fatalf("sem Name deveria cair no Dir; veio %q", got)
	}
}

func TestVPNCmdValidacaoAntesDeExecutar(t *testing.T) {
	// Sem diretório: erro antes de rodar qualquer comando.
	if _, err := vpnCmd(context.Background(), store.VPNConfig{}, "echo oi", time.Second); err == nil || !strings.Contains(err.Error(), "diretório") {
		t.Fatalf("VPN sem diretório deveria falhar; veio %v", err)
	}
	// Comando vazio: idem.
	if _, err := vpnCmd(context.Background(), store.VPNConfig{Dir: "/tmp"}, "   ", time.Second); err == nil || !strings.Contains(err.Error(), "vazio") {
		t.Fatalf("comando vazio deveria falhar; veio %v", err)
	}
}

func TestOneLine(t *testing.T) {
	if got := oneLine("  a\nb\n c "); got != "a · b ·  c" {
		t.Fatalf("oneLine juntou errado: %q", got)
	}
	long := strings.Repeat("z", 200)
	got := oneLine(long)
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("string longa deveria terminar em reticência")
	}
	if n := utf8.RuneCountInString(got); n > 180 {
		t.Fatalf("string longa deveria ser truncada a <=180 runas; veio %d", n)
	}
}

func TestFirstLine(t *testing.T) {
	if got := firstLine("\n\n  primeira\nsegunda", nil); got != "primeira" {
		t.Fatalf("firstLine deveria pegar a primeira não-vazia; veio %q", got)
	}
	if got := firstLine("", context.DeadlineExceeded); got != context.DeadlineExceeded.Error() {
		t.Fatalf("log vazio com erro deveria devolver o erro; veio %q", got)
	}
	if got := firstLine("   \n  ", nil); got != "(sem saída)" {
		t.Fatalf("log vazio sem erro deveria devolver '(sem saída)'; veio %q", got)
	}
}

func TestLastLine(t *testing.T) {
	if got := lastLine("um\ndois\n  três  \n\n"); got != "três" {
		t.Fatalf("lastLine deveria pegar a última não-vazia; veio %q", got)
	}
	if got := lastLine("  \n "); got != "" {
		t.Fatalf("log vazio deveria devolver vazio; veio %q", got)
	}
}
