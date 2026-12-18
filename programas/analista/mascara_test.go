package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestMascaraTrocaIPMantendoAPorta(t *testing.T) {
	m := NovaMascara()
	got := m.Mascarar("nmap 93.152.209.6:3053 e http://10.10.11.5:8080/x; de novo 93.152.209.6")
	want := "nmap <ip>:3053 e http://<ip2>:8080/x; de novo <ip>"
	if got != want {
		t.Errorf("máscara:\n got %q\nwant %q", got, want)
	}
	if v := m.Desmascarar(`{"alvo":"<ip>","argv":["-u","http://<ip2>:8080"]}`); !strings.Contains(v, `"93.152.209.6"`) ||
		!strings.Contains(v, "http://10.10.11.5:8080") {
		t.Errorf("desmascarar não devolveu os IPs: %s", v)
	}
}

func TestMascaraNaoMexeNoQueNaoIdentifica(t *testing.T) {
	m := NovaMascara()
	for _, s := range []string{"127.0.0.1:8765", "0.0.0.0", "versão 999.1.2.3", "nginx/1.24.0"} {
		if got := m.Mascarar(s); got != s {
			t.Errorf("%q não devia mudar, virou %q", s, got)
		}
	}
	if got := m.Desmascarar("alvo <ip9>"); got != "alvo <ip9>" {
		t.Errorf("apelido que o modelo inventou não é adivinhado: %q", got)
	}
}

func pontaQueGuarda(t *testing.T, resposta string) (*[]string, string) {
	t.Helper()
	var mu sync.Mutex
	var corpos []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		corpos = append(corpos, string(b))
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": resposta}}},
		})
	}))
	t.Cleanup(s.Close)
	return &corpos, s.URL
}

func TestOModeloNaoRecebeOIPEAPropostaVoltaComEle(t *testing.T) {
	corpos, url := pontaQueGuarda(t,
		`{"decisoes":[{"verbo":"vetar","porque":"porta 3053 de <ip> já vista","alvo":"<ip>"}]}`)
	c := ConfigPadrao()
	b := c.Backends["openai"]
	b.URL, b.Agendamento = url, nil
	b.Headers = map[string]string{"Content-Type": "application/json"}
	c.Backends["openai"] = b
	c.Backend = "openai"
	c.Limites.Tentativas = 1
	a, err := NovoAnalista(c, NovosTrilhos(c, t.TempDir(), nil), nil, NovaSaida(false))
	if err != nil {
		t.Fatal(err)
	}
	au, err := a.Auditar(context.Background(), "g1-despacho",
		`{"acoes":[{"chave":"k","alvo":"93.152.209.6","cmd":"nc 93.152.209.6 3053"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, corpo := range *corpos {
		if strings.Contains(corpo, "93.152.209.6") {
			t.Fatalf("o IP chegou ao modelo: %s", corpo)
		}
		var req struct {
			Messages []struct{ Content string } `json:"messages"`
		}
		_ = json.Unmarshal([]byte(corpo), &req)
		texto := ""
		for _, m := range req.Messages {
			texto += m.Content
		}
		if !strings.Contains(texto, "nc <ip> 3053") {
			t.Errorf("o modelo tinha de ler `nc <ip> 3053`: %s", texto[len(texto)-400:])
		}
	}
	if len(au.Decisoes) != 1 || au.Decisoes[0].Alvo != "93.152.209.6" {
		t.Errorf("a decisão tinha de voltar com o IP real para o motor: %+v", au.Decisoes)
	}
}

func TestMascaraDesligadaPeloConfig(t *testing.T) {
	corpos, url := pontaQueGuarda(t, `{"ok":true}`)
	c := ConfigPadrao()
	b := c.Backends["openai"]
	b.URL, b.Agendamento = url, nil
	c.Backends["openai"] = b
	c.Backend = "openai"
	c.Limites.Tentativas = 1
	falso := false
	c.Privacidade.MascararIP = &falso
	cli, err := NovoCliente(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Perguntar(context.Background(), "validar", "s", "alvo 93.152.209.6"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains((*corpos)[0], "93.152.209.6") {
		t.Error("com mascarar_ip: false o IP vai como está")
	}
}
