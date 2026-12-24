package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"cangaceiro/store"
)

func comprime(t *testing.T, enc, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	var w io.WriteCloser
	switch enc {
	case "gzip":
		w = gzip.NewWriter(&b)
	case "zlib":
		w = zlib.NewWriter(&b)
	default:
		w, _ = flate.NewWriter(&b, flate.DefaultCompression)
	}
	io.WriteString(w, s)
	w.Close()
	return b.Bytes()
}

func cab(enc string) http.Header { return http.Header{"Content-Encoding": {enc}} }

func TestRecBodyDecoded(t *testing.T) {
	const txt = "Fatal error: Uncaught mysqli_sql_exception — ação"
	for nome, c := range map[string]struct {
		enc string
		b   []byte
	}{
		"gzip":         {"gzip", comprime(t, "gzip", txt)},
		"deflate zlib": {"deflate", comprime(t, "zlib", txt)},
		"deflate cru":  {"deflate", comprime(t, "flate", txt)},
		"sem codec":    {"", []byte(txt)},
		"mentira":      {"gzip", []byte(txt)}, // diz gzip e manda texto puro
	} {
		if got := recBodyDecoded(cab(c.enc), c.b, int64(len(c.b))); got != txt {
			t.Errorf("%s: got %q", nome, got)
		}
	}
}

func TestRecBodyDecodedCortadoGuardaOComeco(t *testing.T) {
	b := comprime(t, "gzip", strings.Repeat("linha com conteudo variado 0123456789\n", 2000)+"fim")
	got := recBodyDecoded(cab("gzip"), b[:len(b)/2], int64(len(b)))
	if !strings.HasPrefix(got, "linha com conteudo") || !strings.Contains(got, "truncado na gravação") {
		t.Fatalf("esperava prefixo legível e aviso de corte, veio %.120q", got)
	}
}

func TestRecBodyDecodedLimitaBomba(t *testing.T) {
	b := comprime(t, "gzip", strings.Repeat("A", 20<<20))
	got := recBodyDecoded(cab("gzip"), b, int64(len(b)))
	if len(got) > maxBodyRecord+300 {
		t.Fatalf("registro inflou para %d bytes", len(got))
	}
}

// O agente tem de receber os bytes ORIGINAIS (comprimidos); só o registro é legível.
func TestProxyGravaLegivelSemMexerNoCliente(t *testing.T) {
	const txt = "<dt>Name</dt><dd>conteudo</dd>"
	gz := comprime(t, "gzip", txt)
	alvo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(gz)
	}))
	defer alvo.Close()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(New(ca, st))
	defer px.Close()
	pu, _ := url.Parse(px.URL)
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableCompression: true}}
	req, _ := http.NewRequest("GET", alvo.URL+"/x", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(b, gz) || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("o cliente devia receber o gzip intacto (%d bytes, %q)", len(b), resp.Header.Get("Content-Encoding"))
	}
	tr := st.SearchTraffic("", "", 1)
	if len(tr) != 1 || tr[0].RespBody != txt || tr[0].RespLen != len(gz) {
		t.Fatalf("registro: %+v", tr)
	}
}
