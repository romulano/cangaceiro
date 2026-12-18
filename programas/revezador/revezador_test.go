package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAVoltaUsaTodosUmaVezAntesDeRepetir(t *testing.T) {
	pool := poolDeTeste(t, 10)
	var ordem []int
	for i := 0; i < 10; i++ {
		_, pos := pool.Proximo()
		ordem = append(ordem, pos)
	}
	for i, pos := range ordem {
		if pos != i+1 {
			t.Fatalf("saída %d usou o proxy %d: a volta tem de ser 1,2,…,N — veio %v", i+1, pos, ordem)
		}
	}
	if _, pos := pool.Proximo(); pos != 1 {
		t.Errorf("depois do último a volta tem de voltar ao primeiro, veio %d", pos)
	}
}

func TestTresProgramasConcorrentesNaoRepetemNemPulam(t *testing.T) {
	const proxies, saidasPorPrograma, programas = 10, 30, 3
	pool := poolDeTeste(t, proxies)

	var mu sync.Mutex
	contagem := map[int]int{}
	var wg sync.WaitGroup
	for p := 0; p < programas; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < saidasPorPrograma; i++ {
				_, pos := pool.Proximo()
				mu.Lock()
				contagem[pos]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	total := programas * saidasPorPrograma
	esperado := total / proxies
	for pos := 1; pos <= proxies; pos++ {
		if contagem[pos] != esperado {
			t.Errorf("proxy %d usado %dx, esperado %d — o rodízio não é global: %v",
				pos, contagem[pos], esperado, contagem)
		}
	}
}

func TestCadaRequestSaiPorUmProxyDiferente(t *testing.T) {
	alvo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Saiu-Por"))
	}))
	defer alvo.Close()

	const n = 5
	var ups []*Upstream
	for i := 1; i <= n; i++ {
		nome := fmt.Sprintf("proxy-%d", i)
		p := proxyFalso(t, nome)
		u, err := interpretar("http://" + p)
		if err != nil {
			t.Fatal(err)
		}
		u.Nome = nome
		ups = append(ups, u)
	}
	rev := servidorDeTeste(t, NovaPool(ups))
	defer rev.Close()

	cli := clienteVia(t, rev.URL)
	var saidas []string
	for i := 0; i < n*2; i++ {
		res, err := cli.Get(alvo.URL + "/x")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		saidas = append(saidas, string(b))
	}

	for i, s := range saidas {
		querido := fmt.Sprintf("proxy-%d", i%n+1)
		if s != querido {
			t.Errorf("request %d saiu por %q, esperado %q — volta completa: %v", i, s, querido, saidas)
		}
	}
}

func TestProxyMortoNaoTravaOsOutros(t *testing.T) {
	alvo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "vivo")
	}))
	defer alvo.Close()

	bom1, _ := interpretar("http://" + proxyFalso(t, "bom1"))
	morto, _ := interpretar("http://127.0.0.1:1")
	bom2, _ := interpretar("http://" + proxyFalso(t, "bom2"))
	rev := servidorDeTeste(t, NovaPool([]*Upstream{bom1, morto, bom2}))
	defer rev.Close()

	cli := clienteVia(t, rev.URL)
	codigos := []int{}
	for i := 0; i < 3; i++ {
		res, err := cli.Get(alvo.URL + "/x")
		if err != nil {
			t.Fatalf("request %d nem completou: %v", i, err)
		}
		codigos = append(codigos, res.StatusCode)
		res.Body.Close()
	}
	if codigos[0] != 200 || codigos[2] != 200 {
		t.Errorf("os proxies vivos tinham de atender: %v", codigos)
	}
	if codigos[1] != http.StatusBadGateway {
		t.Errorf("o proxy morto tinha de virar 502 explícito, veio %d", codigos[1])
	}
}

func TestListaAceitaOQueOOperadorEscreve(t *testing.T) {
	ups, err := LerTexto(`
# os de fora
http://10.0.0.1:3128
10.0.0.2:8080                 # sem esquema vira http, como no curl -x
socks5://10.0.0.3:1080
http://usuario:senha@10.0.0.4:3128
http://10.0.0.1:3128          # repetido: repetiria a volta, então sai
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 4 {
		t.Fatalf("proxies = %d, esperado 4 (o repetido não conta): %v", len(ups), nomes(ups))
	}
	if ups[1].URL.Scheme != "http" || ups[1].URL.Host != "10.0.0.2:8080" {
		t.Errorf("sem esquema devia virar http: %s", ups[1].URL)
	}
	if !ups[2].EhSocks() {
		t.Error("socks5:// devia ser reconhecido como SOCKS")
	}
	if s, _ := ups[3].URL.User.Password(); s != "senha" {
		t.Error("credencial do proxy se perdeu")
	}
}

func TestListaRecusaOQueNaoDaParaUsar(t *testing.T) {
	for _, ruim := range []string{"", "# só comentário", "ftp://10.0.0.1:21", "10.0.0.1"} {
		if _, err := LerTexto(ruim); err == nil {
			t.Errorf("lista %q devia ser recusada", ruim)
		}
	}
}

func TestSenhaNaoApareceNoLog(t *testing.T) {
	u, err := interpretar("http://usuario:supersecreta@10.0.0.4:3128")
	if err != nil {
		t.Fatal(err)
	}
	if s := esconderSenha(u); strings.Contains(s, "supersecreta") {
		t.Errorf("a senha vazou no log: %s", s)
	} else if !strings.Contains(s, "usuario") {
		t.Errorf("o usuário some junto e aí não dá para saber qual proxy é: %s", s)
	}
}

func TestTrocarAListaRecomecaAVolta(t *testing.T) {
	pool := poolDeTeste(t, 3)
	pool.Proximo()
	pool.Proximo()
	novos, _ := LerTexto("http://10.9.0.1:1\nhttp://10.9.0.2:2\n")
	pool.Trocar(novos)
	if _, pos := pool.Proximo(); pos != 1 {
		t.Errorf("depois de trocar a lista a volta recomeça do 1, veio %d", pos)
	}
}

func poolDeTeste(t *testing.T, n int) *Pool {
	t.Helper()
	var linhas []string
	for i := 1; i <= n; i++ {
		linhas = append(linhas, fmt.Sprintf("http://10.0.0.%d:3128", i))
	}
	ups, err := LerTexto(strings.Join(linhas, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return NovaPool(ups)
}

func proxyFalso(t *testing.T, nome string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fora := r.Clone(r.Context())
		fora.RequestURI = ""
		fora.Header.Set("X-Saiu-Por", nome)
		res, err := http.DefaultTransport.RoundTrip(fora)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func servidorDeTeste(t *testing.T, p *Pool) *httptest.Server {
	t.Helper()
	s := &Servidor{pool: p, timeout: 5 * time.Second, log: &Registro{}}
	return httptest.NewServer(s)
}

func clienteVia(t *testing.T, proxyURL string) *http.Client {
	t.Helper()
	u, err := interpretar(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(u.URL), DisableKeepAlives: true},
	}
}

func nomes(ups []*Upstream) []string {
	var out []string
	for _, u := range ups {
		out = append(out, u.Nome)
	}
	sort.Strings(out)
	return out
}
