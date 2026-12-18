package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func servidorComResposta(t *testing.T, corpo string) (*Config, func()) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"texto": "Claro! Aqui está:\n```json\n" + corpo + "\n```"})
	}))
	dir := t.TempDir()
	c := ConfigPadrao()
	c.Arquivo = filepath.Join(dir, "analista.json")
	c.Backend = "teste"
	c.Backends["teste"] = Backend{
		Tipo: "http", URL: srv.URL, Metodo: "POST",
		Headers:  map[string]string{"Content-Type": "application/json"},
		Corpo:    map[string]any{"p": "{{prompt}}"},
		Resposta: RespostaMapa{Texto: "texto"},
		Timeout:  "5s",
	}
	if err := c.Valida(); err != nil {
		t.Fatal(err)
	}
	return c, srv.Close
}

func analistaGravando(t *testing.T, cfg *Config, dir string) *Analista {
	t.Helper()
	a, err := NovoAnalista(cfg, NovosTrilhos(cfg, t.TempDir(), nil), nil, NovaSaida(true))
	if err != nil {
		t.Fatal(err)
	}
	g, err := NovoGravador(dir)
	if err != nil {
		t.Fatal(err)
	}
	return a.ComGravador(g)
}

func TestSemGravadorNadaEGravado(t *testing.T) {
	var g *Gravador
	g.Gravar(Chamada{Tarefa: "validar"})
	if g.Caminho() != "" {
		t.Error("gravador nulo devolveu caminho")
	}
}

func TestGravaEReexecutaOVeredito(t *testing.T) {
	cfg, fechar := servidorComResposta(t, `{"status":"confirmado","confianca":0.9,
		"porque":"a chave abre a base","impacto":"leitura de dado de cliente","sev_sugerida":"crit",
		"segredo":{"onde":"","o_que_abre":"","validado":"validado"}}`)
	defer fechar()
	dir := t.TempDir()
	a := analistaGravando(t, cfg, dir)

	const achado = `{"kind":"finding","ftype":"segredo-no-bundle","sev":"crit","detail":"chave no main.js"}`
	v, err := a.Validar(context.Background(), achado, "")
	if err != nil {
		t.Fatal(err)
	}
	if v.SevSugerida == "crit" {
		t.Fatalf("o teto do segredo não agiu: sev %q", v.SevSugerida)
	}

	arq := filepath.Join(dir, "chamadas.ndjson")
	st, err := os.Stat(arq)
	if err != nil {
		t.Fatalf("a chamada não foi gravada: %v", err)
	}
	if m := st.Mode().Perm(); m != 0o600 {
		t.Errorf("o arquivo das decisões saiu %v, esperava 0600", m)
	}
	b, _ := os.ReadFile(arq)
	var c Chamada
	if err := json.Unmarshal(bytes.TrimSpace(b), &c); err != nil {
		t.Fatal(err)
	}
	if c.Tarefa != "validar" || c.Entrada != achado {
		t.Errorf("gravou tarefa/entrada errada: %+v", c)
	}
	if !strings.Contains(c.RespostaCrua, "```json") {
		t.Errorf("a resposta não foi gravada crua: %q", c.RespostaCrua)
	}

	r, err := Replay(a, arq)
	if err != nil {
		t.Fatal(err)
	}
	if r.Lidas != 1 || r.Iguais != 1 || len(r.Diferentes) != 0 {
		t.Fatalf("replay sem mudança de código acusou diferença: %+v", r)
	}
}

func TestReplayDetectaMudancaDeRegra(t *testing.T) {
	cfg, fechar := servidorComResposta(t, `{"status":"confirmado","confianca":0.9,
		"porque":"achei uma chave","sev_sugerida":"crit",
		"segredo":{"onde":"main.js linha 4","o_que_abre":"","validado":"validado"}}`)
	defer fechar()
	dir := t.TempDir()
	a := analistaGravando(t, cfg, dir)
	const achado = `{"kind":"finding","ftype":"segredo-no-bundle","sev":"crit","detail":"chave"}`
	if _, err := a.Validar(context.Background(), achado, ""); err != nil {
		t.Fatal(err)
	}
	arq := filepath.Join(dir, "chamadas.ndjson")

	original := placeholdersDeCampo
	defer func() { placeholdersDeCampo = original }()

	placeholdersDeCampo = original
	tetoOriginal := forcaSev["crit"]
	forcaSev["crit"] = 0
	defer func() { forcaSev["crit"] = tetoOriginal }()

	r, err := Replay(a, arq)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Diferentes) != 1 {
		t.Fatalf("o replay não viu a mudança de regra: %+v", r)
	}
	d := r.Diferentes[0]
	if !strings.Contains(d.Antes, "low") {
		t.Errorf("o lado 'antes' perdeu o rebaixamento gravado: %s", d.Antes)
	}
	if !strings.Contains(d.Depois, "crit") {
		t.Errorf("o lado 'agora' não tem a severidade que a regra afrouxada deixa passar: %s", d.Depois)
	}
	var saida bytes.Buffer
	r.Relatar(&saida)
	for _, esperado := range []string{"1 diferentes", "O QUE MUDOU", "Diferença não é erro"} {
		if !strings.Contains(saida.String(), esperado) {
			t.Errorf("o relato não menciona %q: %s", esperado, saida.String())
		}
	}
}

func TestReplayDeEscolherReexecutaVetoEPergunta(t *testing.T) {
	cfg, fechar := servidorComResposta(t, `{"acoes":[],
		"vetar":[{"alvo":"104.21.92.81","porque":"borda da Cloudflare"},{"alvo":"10.0.0.1"}],
		"perguntas":[{"texto":"existe conta de teste?","porque":"destrava o painel","chute":"sigo publico"},
		             {"texto":"sem chute","porque":"nao destrava nada"}]}`)
	defer fechar()
	dir := t.TempDir()
	a := analistaGravando(t, cfg, dir)
	e, err := a.Escolher(context.Background(), `{"host":"10.0.0.1"}`, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Vetos) != 1 || len(e.Perguntas) != 1 {
		t.Fatalf("as conferências não agiram: %d vetos, %d perguntas", len(e.Vetos), len(e.Perguntas))
	}
	r, err := Replay(a, filepath.Join(dir, "chamadas.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Lidas != 1 || r.Iguais != 1 {
		t.Fatalf("o replay de escolher divergiu do caminho real: %+v", r)
	}

	original := placeholdersDeCampo
	nova := map[string]bool{}
	for k, v := range original {
		nova[k] = v
	}
	nova["existe conta de teste"] = true
	placeholdersDeCampo = nova
	defer func() { placeholdersDeCampo = original }()
	r2, err := Replay(a, filepath.Join(dir, "chamadas.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Diferentes) != 1 {
		t.Fatalf("o replay não viu a regra de campo preenchido mudar: %+v", r2)
	}
	if strings.Contains(r2.Diferentes[0].Depois, "existe conta de teste") {
		t.Errorf("a pergunta devia ter sido descartada pela regra apertada: %s", r2.Diferentes[0].Depois)
	}
}

func TestTarefaDeTextoLivreEDeclaradaComoNaoReexecutavel(t *testing.T) {
	dir := t.TempDir()
	arq := filepath.Join(dir, "chamadas.ndjson")
	linhas := []Chamada{
		{Tarefa: "relatorio", RespostaCrua: "um relatório inteiro", Decidido: []byte(`"texto"`)},
		{Tarefa: "forjar", RespostaCrua: "package main", Decidido: []byte(`"codigo"`)},
	}
	f, _ := os.Create(arq)
	for _, c := range linhas {
		b, _ := json.Marshal(c)
		_, _ = f.Write(append(b, '\n'))
	}
	f.Close()

	cfg := ConfigPadrao()
	a, err := NovoAnalista(cfg, NovosTrilhos(cfg, t.TempDir(), nil), nil, NovaSaida(true))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Replay(a, arq)
	if err != nil {
		t.Fatal(err)
	}
	if r.Lidas != 2 || r.Iguais != 0 || len(r.Diferentes) != 0 {
		t.Fatalf("tarefa de texto livre não devia ser comparada: %+v", r)
	}
	if len(r.Ignoradas) != 2 {
		t.Fatalf("as ignoradas não foram declaradas: %+v", r.Ignoradas)
	}
	var saida bytes.Buffer
	r.Relatar(&saida)
	if !strings.Contains(saida.String(), "não é reexecutável offline") {
		t.Errorf("o relato não explica a tarefa ignorada: %s", saida.String())
	}
}

func TestRespostaQueDeixouDeDecodificarViraDiferenca(t *testing.T) {
	dir := t.TempDir()
	arq := filepath.Join(dir, "chamadas.ndjson")
	b, _ := json.Marshal(Chamada{
		Tarefa: "validar", Entrada: "{}",
		RespostaCrua: "isto não é JSON nenhum",
		Decidido:     []byte(`{"status":"duvidoso"}`),
	})
	if err := os.WriteFile(arq, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := ConfigPadrao()
	a, _ := NovoAnalista(cfg, NovosTrilhos(cfg, t.TempDir(), nil), nil, NovaSaida(true))
	r, err := Replay(a, arq)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Diferentes) != 1 || !strings.HasPrefix(r.Diferentes[0].Depois, "ERRO:") {
		t.Fatalf("resposta ilegível não virou diferença: %+v", r)
	}
}

func TestLinhaCorrompidaEContadaSemDerrubar(t *testing.T) {
	dir := t.TempDir()
	arq := filepath.Join(dir, "chamadas.ndjson")
	boa, _ := json.Marshal(Chamada{
		Tarefa: "validar", Entrada: "{}",
		RespostaCrua: `{"status":"duvidoso","confianca":0.1,"porque":"x"}`,
		Decidido:     []byte(`{"status":"duvidoso","confianca":0.1,"porque":"x","impacto":"","sev_sugerida":"","cwe":"","cvss":"","faltam":null,"controle_negativo":"","proximos":null}`),
	})
	conteudo := "{ isto nao fecha\n" + string(boa) + "\n\n"
	if err := os.WriteFile(arq, []byte(conteudo), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := ConfigPadrao()
	a, _ := NovoAnalista(cfg, NovosTrilhos(cfg, t.TempDir(), nil), nil, NovaSaida(true))
	r, err := Replay(a, arq)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Erros) != 1 {
		t.Errorf("a linha corrompida não foi contada: %+v", r.Erros)
	}
	if r.Lidas != 1 {
		t.Errorf("a linha boa não foi lida: %d", r.Lidas)
	}
}
