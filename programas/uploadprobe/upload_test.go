package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnviarIgnoraContentTypeVelho(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, "bad multipart: "+err.Error(), http.StatusBadRequest)
			return
		}
		f, fh, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "sem campo file", http.StatusBadRequest)
			return
		}
		defer f.Close()
		w.WriteHeader(200)
		w.Write([]byte("OK file=" + fh.Filename + " csrf=" + r.FormValue("csrf")))
	}))
	defer srv.Close()

	o := &options{
		method: "POST", field: "file", url: srv.URL, timeout: 5 * time.Second,
		forms: []string{"csrf=tok123"},
		headers: []string{
			"Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryVELHO",
			"X-Requested-With: XMLHttpRequest",
		},
	}
	res, err := enviar(context.Background(), srv.Client(), o, []byte("PAYLOAD"), "shell.so", "application/octet-stream")
	if err != nil {
		t.Fatalf("enviar falhou: %v", err)
	}
	if res.status != 200 {
		t.Fatalf("esperava 200 (boundary da ferramenta vence), veio %d: %s", res.status, res.body)
	}
	if !strings.Contains(res.body, "file=shell.so") || !strings.Contains(res.body, "csrf=tok123") {
		t.Errorf("o servidor não recebeu o esperado: %q", res.body)
	}
}

func TestSweepNomeGanhaExtensaoDoPayload(t *testing.T) {
	var recebidos []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseMultipartForm(1 << 20)
		fn := ""
		if _, fh, err := r.FormFile("file"); err == nil {
			fn = fh.Filename
		}
		recebidos = append(recebidos, fn)
		if strings.HasSuffix(fn, ".php") {
			w.WriteHeader(200)
			w.Write([]byte("SHELL UPLOADED"))
			return
		}
		http.Error(w, "extension not allowed", 403)
	}))
	defer srv.Close()

	o := &options{method: "POST", field: "file", url: srv.URL, sweep: true,
		name: "t", okMatch: "SHELL UPLOADED", timeout: 5 * time.Second}
	if _, achou := sweepPayloads(context.Background(), srv.Client(), o); !achou {
		t.Fatalf("sweep não passou; nomes recebidos: %v", recebidos)
	}
	if len(recebidos) == 0 || recebidos[0] != "t.php" {
		t.Fatalf("o primeiro upload devia chegar como t.php, chegou %v", recebidos)
	}
}

func TestSweepNaoRenomeiaExtensaoIntrinseca(t *testing.T) {
	if primeiroCC() == "" {
		t.Skip("sem gcc: o so-ctor não compila neste host")
	}
	var recebidos []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseMultipartForm(1 << 20)
		fn := ""
		if _, fh, err := r.FormFile("file"); err == nil {
			fn = fh.Filename
		}
		recebidos = append(recebidos, fn)
		if strings.HasSuffix(fn, ".so") {
			w.WriteHeader(200)
			w.Write([]byte("Plugin uploaded successfully"))
			return
		}
		http.Error(w, "Only .so plugin files are allowed", 400)
	}))
	defer srv.Close()

	o := &options{method: "POST", field: "file", url: srv.URL, sweep: true,
		exts: []string{"php", "phtml"}, okMatch: "Plugin uploaded successfully", timeout: 10 * time.Second}
	venc, achou := sweepPayloads(context.Background(), srv.Client(), o)
	if !achou {
		t.Fatalf("sweep não achou o .so; nomes recebidos: %v", recebidos)
	}
	if !strings.HasPrefix(venc, "so-ctor") {
		t.Errorf("esperava o so-ctor como vencedor, veio %q", venc)
	}
	sos := 0
	for _, r := range recebidos {
		if strings.HasSuffix(r, ".so") {
			sos++
		}
	}
	if sos != 1 {
		t.Errorf("o .so devia subir 1 vez (o fan-out não se aplica a ele), subiu %d: %v", sos, recebidos)
	}
}

func TestSweepSemCriterioNaoViraCritQuandoAlvoAceitaTudo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseMultipartForm(1 << 20)
		fn := ""
		if _, fh, err := r.FormFile("file"); err == nil {
			fn = fh.Filename
		}
		w.WriteHeader(200)
		w.Write([]byte("OK uploaded " + fn))
	}))
	defer srv.Close()

	o := &options{method: "POST", field: "file", url: srv.URL, sweep: true, timeout: 10 * time.Second}
	if venc, achou := sweepPayloads(context.Background(), srv.Client(), o); achou {
		t.Fatalf("falso positivo: sem critério e com alvo que aceita tudo igual ao controle, não pode haver crit (venceu %q)", venc)
	}
}

func TestSweepSemCriterioCritQuandoDifereDoControle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseMultipartForm(1 << 20)
		fn := ""
		if _, fh, err := r.FormFile("file"); err == nil {
			fn = fh.Filename
		}
		if strings.HasSuffix(fn, ".txt") {
			http.Error(w, "benign files not allowed", 403)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte("OK uploaded " + fn))
	}))
	defer srv.Close()

	o := &options{method: "POST", field: "file", url: srv.URL, sweep: true, timeout: 10 * time.Second}
	if _, achou := sweepPayloads(context.Background(), srv.Client(), o); !achou {
		t.Fatal("o payload perigoso foi aceito onde o controle benigno (.txt) foi recusado — isso difere do controle e deve virar crit")
	}
}

func TestDiagnosticoRejeicaoSeparaEnviadoDeNaoEnviado(t *testing.T) {
	const msg = "Only .so plugin files are allowed"

	naoEnviado := diagnosticoRejeicao(18, 400, msg, true, map[string]bool{".php": true, ".jsp": true})
	if !strings.Contains(naoEnviado, "NENHUM upload desta corrida usou essa extensão") {
		t.Errorf("com .so nunca enviado, o diagnóstico devia dizer isso: %s", naoEnviado)
	}
	if strings.Contains(naoEnviado, "FOI enviado") {
		t.Errorf("não pode afirmar envio que não houve: %s", naoEnviado)
	}

	enviado := diagnosticoRejeicao(18, 400, msg, true, map[string]bool{".php": true, ".so": true})
	if !strings.Contains(enviado, "FOI enviado") || !strings.Contains(enviado, "-field") {
		t.Errorf("com o .so enviado e recusado, aponte para a forma da requisição: %s", enviado)
	}
	if !strings.Contains(enviado, ".php .so") {
		t.Errorf("o diagnóstico deve listar as extensões enviadas: %s", enviado)
	}
}

func TestSweepParaNoQueDaCerto(t *testing.T) {
	var recebidos []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseMultipartForm(1 << 20)
		fn := ""
		if _, fh, err := r.FormFile("file"); err == nil {
			fn = fh.Filename
		}
		recebidos = append(recebidos, fn)
		if strings.HasSuffix(fn, ".phtml") {
			w.WriteHeader(200)
			w.Write([]byte("SHELL UPLOADED"))
			return
		}
		http.Error(w, "extension not allowed", 403)
	}))
	defer srv.Close()

	base := func() *options {
		return &options{method: "POST", field: "file", url: srv.URL, sweep: true,
			timeout: 5 * time.Second, exts: []string{"php", "php5", "phtml", "pht"}}
	}

	o := base()
	o.okMatch = "SHELL UPLOADED"
	venc, achou := sweepPayloads(context.Background(), srv.Client(), o)
	if !achou || !strings.Contains(venc, ".phtml") {
		t.Fatalf("sweep por palavra falhou: achou=%v venc=%q", achou, venc)
	}
	for _, r := range recebidos {
		if strings.HasSuffix(r, ".pht") {
			t.Errorf("sweep não parou: testou %q após o acerto", r)
		}
	}

	o2 := base()
	o2.okStatus = 200
	venc2, achou2 := sweepPayloads(context.Background(), srv.Client(), o2)
	if !achou2 || !strings.Contains(venc2, ".phtml") {
		t.Fatalf("sweep por status falhou: achou=%v venc=%q", achou2, venc2)
	}
}
