package ponte

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"cangaceiro/store"
)

const (
	ip      = "172.31.40.7"
	outroIP = "10.9.8.7"
	dominio = "loja.exemplo.test"
	senha   = "Sup3rS3nh4X"
	cookie  = "a1b2c3d4e5f6g7h8i9j0"
	segredo = "o-segredo-guardado-no-banco-77"
)

// novaFonte cria uma missão encerrada com achado e tráfego, e devolve a fonte e o id.
func novaFonte(t *testing.T, situacao string, comAchado bool) (Fonte, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := store.OpenTasks(filepath.Join(dir, "tasks.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	tk := ts.Add(store.Task{Name: "Teste em " + ip, Goal: "Ler o segredo de http://" + ip + ":9090 (senha: `" + senha + "`)",
		Scope: []string{ip, "*." + dominio}})
	id := tk.ID
	ts.Finish(id, situacao, "", 1)
	h := map[string]string{"Cookie": "PHPSESSID=" + cookie, "Authorization": "Bearer abcdefgh12345678"}
	st.SaveTraffic(store.Traffic{TaskID: id, Method: "GET", URL: "http://" + ip + ":9090/", Host: ip + ":9090", Status: 200,
		ReqHeaders: h, RespHeaders: map[string]string{"content-type": "text/html"}, RespBody: "ola admin@" + dominio, RespLen: 30})
	st.SaveTraffic(store.Traffic{TaskID: id, Method: "POST", URL: "http://" + ip + ":9090/login.php", Host: ip + ":9090", Status: 302,
		ReqBody: "user=admin&password=" + senha})
	st.SaveTraffic(store.Traffic{TaskID: id, Method: "GET", URL: "http://" + ip + ":9090/item.php?id=1+UNION+SELECT+1", Host: ip + ":9090",
		Status: 200, RespBody: `{"secret":"` + segredo + `","db":"` + outroIP + `"}`, RespLen: 70})
	st.SaveTraffic(store.Traffic{TaskID: id, Method: "GET", URL: "https://terceiro.test/x", Host: "terceiro.test", Status: 403, OffScope: true})
	st.SaveTraffic(store.Traffic{TaskID: "outra", Method: "GET", URL: "http://192.0.2.9/alheia", Host: "192.0.2.9", Status: 200})
	st.SaveFact(store.Fact{TaskID: id, Target: "http://" + ip + ":9090/item.php", Summary: "parâmetro id injetável", Confidence: "alta"})
	if comAchado {
		st.SaveFinding(store.Finding{TaskID: id, Title: "SQL injection", Severity: "critical", Target: "http://" + ip + ":9090/item.php",
			Detail: "UNION em id", Evidence: "GET /item.php?id=1 UNION SELECT 1 → {\"secret\":\"" + segredo + "\"}"})
	}
	return Fonte{Store: st, Tasks: ts}, id
}

func TestDossieMascaraTudo(t *testing.T) {
	f, id := novaFonte(t, store.TaskDone, true)
	d, err := f.Dossie(id)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(d)
	s := string(b)
	for _, v := range []string{ip, outroIP, dominio, senha, cookie, segredo, "terceiro.test", "192.0.2.9", "alheia"} {
		if strings.Contains(s, v) {
			t.Errorf("vazou %q em %s", v, s)
		}
	}
	for _, v := range []string{"http://ALVO:9090/item.php", "password=[SENHA]", "[SEGREDO-1]", "UNION"} {
		if !strings.Contains(s, v) {
			t.Errorf("faltou %q em %s", v, s)
		}
	}
	if d.Requisicoes.Total != 4 || d.Requisicoes.Enviadas != 3 {
		t.Errorf("requisições: total %d, enviadas %d; queria 4 e 3", d.Requisicoes.Total, d.Requisicoes.Enviadas)
	}
	if d.Achados[0].Severidade != "critico" || d.Missao.Situacao != "concluida" {
		t.Errorf("enumerações erradas: %+v %+v", d.Achados[0], d.Missao)
	}
}

func TestDossieRecusa(t *testing.T) {
	casos := []struct {
		situacao string
		achado   bool
		quer     error
	}{
		{store.TaskDone, false, ErrSemAchados},
		{store.TaskRunning, true, ErrEmAndamento},
	}
	for _, c := range casos {
		f, id := novaFonte(t, c.situacao, c.achado)
		if _, err := f.Dossie(id); !errors.Is(err, c.quer) {
			t.Errorf("%s/%v: veio %v, queria %v", c.situacao, c.achado, err, c.quer)
		}
		if l := f.Listar(); len(l) != 0 {
			t.Errorf("%s/%v: listou %+v", c.situacao, c.achado, l)
		}
	}
	f, _ := novaFonte(t, store.TaskDone, true)
	for _, id := range []string{"", "nao-existe"} {
		if _, err := f.Dossie(id); !errors.Is(err, ErrNaoEncontrada) {
			t.Errorf("id %q: veio %v", id, err)
		}
	}
}

func TestListar(t *testing.T) {
	f, id := novaFonte(t, store.TaskCanceled, true)
	l := f.Listar()
	if len(l) != 1 || l[0].ID != id || l[0].Situacao != "cancelada" || l[0].Achados["critico"] != 1 {
		t.Fatalf("lista errada: %+v", l)
	}
	if strings.Contains(l[0].Nome, ip) {
		t.Errorf("nome sem máscara: %q", l[0].Nome)
	}
}

// Um alvo escrito de forma que a máscara não troca derruba a requisição, não o dossiê.
func TestTravaFinalDescartaRequisicao(t *testing.T) {
	f, id := novaFonte(t, store.TaskDone, true)
	f.Store.SaveTraffic(store.Traffic{TaskID: id, Method: "GET", URL: "http://" + ip + ":9090/r?u=" + strings.ReplaceAll(ip, ".", "%2E"),
		Host: ip + ":9090", Status: 200})
	d, err := f.Dossie(id)
	if err != nil {
		t.Fatal(err)
	}
	if d.Requisicoes.Total != 5 || d.Requisicoes.Enviadas != 3 {
		t.Errorf("total %d, enviadas %d; queria 5 e 3", d.Requisicoes.Total, d.Requisicoes.Enviadas)
	}
}

func TestMascaraPadroes(t *testing.T) {
	m := novaMascara(store.Task{ID: "x", Scope: []string{ip, "10.1.0.0/16"}}, nil, nil, nil)
	casos := map[string]string{
		"http://" + ip + "/a":                       "http://ALVO/a",
		"ver 1.2.3.4":                               "ver 1.2.3.4",
		"em%20" + ip:                                "em%20ALVO",
		"Cookie: a=b; c=d":                          "Cookie: [COOKIE]",
		"Authorization: Basic YWRtaW46YWRtaW4=":     "Authorization: [TOKEN]",
		`{"password":"abc","x":1}`:                  `{"password":"[SENHA]","x":1}`,
		"a=1&senha=abc&b=2":                         "a=1&senha=[SENHA]&b=2",
		"joao@exemplo.com.br":                       "[EMAIL]",
		"cpf 123.456.789-09":                        "cpf [CPF]",
		"$2y$10$abcdefghijklmnopqrstuv":             "[HASH]",
		"5f4dcc3b5aa765d61d8327deb882cf99":          "[HASH]",
		"FLAG{abc}":                                 "[SEGREDO]",
		"name=\"password\"\r\n\r\nabc\r\n--b":       "name=\"password\"\r\n\r\n[SENHA]\r\n--b",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIE\nxx": "[CHAVE-PRIVADA]",
		"id=1' UNION SELECT password FROM users-- ": "id=1' UNION SELECT password FROM users-- ",
	}
	for in, quer := range casos {
		if got := m.texto(in); got != quer {
			t.Errorf("%q → %q, queria %q", in, got, quer)
		}
	}
	nomes := novaMascara(store.Task{ID: "x", Scope: []string{"loja-br", "web", "api.loja-br", ip}}, nil, nil, nil)
	for in, quer := range map[string]string{
		"https://loja-br/a e usuarios_loja-br.json": "https://ALVO/a e usuarios_ALVO.json",
		"http://web:80/ no servidor web":            "http://ALVO-2:80/ no servidor web",
		"https://website/":                          "https://website/",
		"https://api.loja-br/":                      "https://ALVO-3/",
		"/tmp/" + ip + "8000":                       "/tmp/ALVO-48000",
		"pods 10.42.0.x e 10.43.0-255.1":            "pods [REDE-INTERNA] e [REDE-INTERNA]",
		"Pillow>=10.1.0":                            "Pillow>=10.1.0",
	} {
		if got := nomes.texto(in); got != quer {
			t.Errorf("%q → %q, queria %q", in, got, quer)
		}
		if nomes.vazou(nomes.texto(in)) {
			t.Errorf("trava acusou texto limpo: %q", in)
		}
	}
	if !nomes.vazou("x https://web/") || !nomes.vazou("a"+ip+"99") {
		t.Error("trava não viu o alvo")
	}
	v6 := novaMascara(store.Task{ID: "x", Scope: []string{"2001:db8::7"}}, nil, nil, nil)
	if got := v6.texto("http://[2001:db8::7]:80/"); got != "http://[ALVO]:80/" {
		t.Errorf("IPv6: %q", got)
	}
	if a, b := m.texto("10.1.2.3 10.1.2.3"), "ALVO-2 ALVO-2"; a != b {
		t.Errorf("marcador instável: %q, queria %q", a, b)
	}
}

func TestEscolherLimita(t *testing.T) {
	var tr []store.Traffic
	for i := 0; i < 2000; i++ {
		tr = append(tr, store.Traffic{ID: int64(i), Method: "GET", URL: "http://a.test/p" + strings.Repeat("x", i%500), Status: 200})
	}
	for i := 0; i < 50; i++ {
		tr = append(tr, store.Traffic{ID: int64(5000 + i), Method: "GET", URL: "http://a.test/igual?n=1", Status: 404})
	}
	out := escolher(tr, nil, nil, nil)
	if len(out) > maxRequisicoes {
		t.Errorf("passou do limite: %d", len(out))
	}
	for i := 1; i < len(out); i++ {
		if out[i].ID <= out[i-1].ID {
			t.Fatal("fora da ordem cronológica")
		}
	}
	if n := len(escolher(tr[2000:], nil, nil, nil)); n != maxIguais {
		t.Errorf("iguais: %d, queria %d", n, maxIguais)
	}
}

func TestResposta(t *testing.T) {
	casos := []struct {
		t    store.Traffic
		quer string
	}{
		{store.Traffic{}, RespVazia},
		{store.Traffic{RespBody: "ok"}, RespCompleta},
		{store.Traffic{RespBody: "ok", Truncated: true}, RespCortada},
		{store.Traffic{RespBody: strings.Repeat("é", maxTexto)}, RespCortada},
		{store.Traffic{RespBody: strings.Repeat("\ufffd\x01a", 50)}, RespIlegivel},
	}
	for i, c := range casos {
		if r := resposta(c.t); r.Estado != c.quer || !strings.HasPrefix(c.t.RespBody, r.Texto) {
			t.Errorf("caso %d: %q, queria %q", i, r.Estado, c.quer)
		}
	}
}
