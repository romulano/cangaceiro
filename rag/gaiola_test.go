package rag

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"cangaceiro/intel"
	"cangaceiro/store"
)

// falsa imita as rotas da Gaiola que o cangaceiro usa, com o mesmo isolamento.
type falsa struct {
	mu       sync.Mutex
	docs     map[string]documento
	ordem    []string // ids na ordem em que chegaram
	enviados int
	fora     bool
	recusa   string
	modo     string
	sim      float64
}

func (f *falsa) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer tk" {
		w.WriteHeader(401)
		return
	}
	if f.fora {
		w.WriteHeader(503)
		return
	}
	const c = "/v1/colecoes/cangaceiro/"
	switch {
	case r.Method == "GET" && r.URL.Path == c+"documentos":
		// Páginas de 2, com o índice como cursor.
		var ids []string
		for id := range f.docs {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		apos, _ := strconv.Atoi(r.URL.Query().Get("apos"))
		fim, prox := min(apos+2, len(ids)), 0
		if fim < len(ids) {
			prox = fim
		}
		out := []documento{}
		for _, id := range ids[apos:fim] {
			out = append(out, f.docs[id])
		}
		json.NewEncoder(w).Encode(map[string]any{"documentos": out, "proximo": prox})
	case r.URL.Path == c[:len(c)-1]+"/documentos:lote":
		var b struct{ Documentos []documento }
		json.NewDecoder(r.Body).Decode(&b)
		var res []map[string]any
		for _, d := range b.Documentos {
			if d.IDExterno == f.recusa {
				res = append(res, map[string]any{"id_externo": d.IDExterno, "erro": "validação"})
				continue
			}
			f.docs[d.IDExterno] = d
			f.ordem = append(f.ordem, d.IDExterno)
			f.enviados++
			res = append(res, map[string]any{"id_externo": d.IDExterno, "estado": "criado"})
		}
		if f.recusa != "" {
			w.WriteHeader(207)
		}
		json.NewEncoder(w).Encode(map[string]any{"resultados": res})
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, c+"documentos/"):
		delete(f.docs, strings.TrimPrefix(r.URL.Path, c+"documentos/"))
		w.WriteHeader(204)
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, c+"subcolecoes/"):
		for id, d := range f.docs {
			if d.Subcolecao == strings.TrimPrefix(r.URL.Path, c+"subcolecoes/") {
				delete(f.docs, id)
			}
		}
		io.WriteString(w, `{"documentos_apagados":1}`)
	case r.URL.Path == "/v1/buscar":
		var p pedidoBusca
		json.NewDecoder(r.Body).Decode(&p)
		f.modo = p.Modo
		var ids []string
		for id, d := range f.docs {
			ok := d.Subcolecao == p.Subcolecao && strings.Contains(strings.ToLower(d.Texto), strings.ToLower(p.Consulta))
			if len(p.Categorias) > 0 {
				tem := false
				for _, x := range d.Categorias {
					tem = tem || slices.Contains(p.Categorias, x)
				}
				ok = ok && tem
			}
			if ok {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		ts := []map[string]any{}
		for _, id := range ids {
			ts = append(ts, map[string]any{"documento": map[string]any{"id_externo": id}, "similaridade": f.sim})
		}
		json.NewEncoder(w).Encode(map[string]any{"trechos": ts, "parametros": map[string]any{"similaridade_minima": 0.5}})
	default:
		w.WriteHeader(404)
	}
}

type amb struct {
	f        *falsa
	g        *Gaiola
	dir, url string
	fo       Fontes
	migrou   int
}

// abrir sobe um "cangaceiro" sobre a pasta: stores locais + Gaiola.
func (a *amb) abrir(t *testing.T) error {
	t.Helper()
	db, err := store.OpenDB(filepath.Join(a.dir, "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.Exec(`DELETE FROM knowledge WHERE created = '' OR source <> 'teste'`) // sem as sementes
	ks, err1 := store.OpenKnowledge(db, "")
	es, err2 := store.OpenExperience(db, "")
	st, err3 := store.Open(a.dir)
	ts, err4 := store.OpenTasks(filepath.Join(a.dir, "tasks.jsonl"))
	is, err5 := intel.Open(filepath.Join(a.dir, "intel"))
	for _, e := range []error{err1, err2, err3, err4, err5} {
		if e != nil {
			t.Fatal(e)
		}
	}
	t.Cleanup(st.Close)
	a.fo = Fontes{Conhecimento: ks, Experiencia: es, Inteligencia: is, Missoes: st, Tarefas: ts}
	a.g = Nova(a.url, "tk", filepath.Join(a.dir, "pend.jsonl"), a.fo, io.Discard)
	a.g.AoMigrar = func() error {
		a.migrou++
		if err := store.ArquivarLocal(db, filepath.Join(a.dir, "arquivo.db")); err != nil {
			return err
		}
		return is.ArquivarLocal(a.dir)
	}
	return a.g.Abrir(context.Background())
}

func novoAmb(t *testing.T) *amb {
	esperaAbrir = 0
	a := &amb{f: &falsa{docs: map[string]documento{}, sim: 0.9}, dir: t.TempDir()}
	srv := httptest.NewServer(a.f)
	t.Cleanup(srv.Close)
	a.url = srv.URL
	return a
}

func montar(t *testing.T) *amb {
	t.Helper()
	a := novoAmb(t)
	if err := a.abrir(t); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *amb) reabrir(t *testing.T) {
	t.Helper()
	if err := a.abrir(t); err != nil {
		t.Fatal(err)
	}
}

func (a *amb) sync(t *testing.T) {
	t.Helper()
	if err := a.g.Reconciliar(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// base devolve quantos documentos existem fora o marcador.
func (a *amb) base() int {
	n := len(a.f.docs)
	if _, ok := a.f.docs[idMarcador]; ok {
		n--
	}
	return n
}

func TestReconciliaNaOrdemEIdempotente(t *testing.T) {
	a := montar(t)
	k := a.fo.Conhecimento.Add(store.Knowledge{Title: "IDOR", Category: "idor", Tags: []string{"experiencia", "API REST"}, Technique: "troque o id", Enabled: true})
	e := a.fo.Experiencia.Add(store.Experience{Title: "Bypass", Category: "ssrf", Technique: "decimal", Enabled: true,
		Examples: []store.ExperienceExample{{Hypothesis: "h1", Evidence: "TEXTO-DO-ALVO"}}})
	tk := a.fo.Tarefas.Add(store.Task{Goal: "g"})
	a.fo.Missoes.SaveFact(store.Fact{TaskID: tk.ID, Summary: "nginx 1.18"})
	a.fo.Missoes.SaveFinding(store.Finding{TaskID: tk.ID, Title: "painel aberto", Detail: "d", Evidence: "TEXTO-DO-ALVO"})
	a.fo.Missoes.SaveFact(store.Fact{TaskID: "excluida", Summary: "de tarefa que não existe"})
	it := intel.Item{Title: "CVE-2026-1 em X", Tags: []string{"kev"}, CVEs: []string{"CVE-2026-1"}, Summary: "s"}
	a.fo.Inteligencia.SaveItems([]intel.Item{it})
	a.sync(t)

	quer := []string{"conhecimento:" + k.ID, "experiencia:" + e.ID, "fato:" + tk.ID + ":1", "achado:" + tk.ID + ":1", intel.IDExterno(it), idMarcador}
	if strings.Join(a.f.ordem, " ") != strings.Join(quer, " ") {
		t.Fatalf("ordem/conteúdo: %v, quero %v", a.f.ordem, quer)
	}
	for id, d := range a.f.docs {
		if strings.Contains(d.Texto, "TEXTO-DO-ALVO") {
			t.Fatalf("evidência bruta no texto buscável de %s", id)
		}
	}
	if b, _ := json.Marshal(a.f.docs[quer[3]]); strings.Contains(string(b), "TEXTO-DO-ALVO") {
		t.Fatal("evidência do achado é da missão: não sai do cangaceiro")
	}
	for _, c := range a.f.docs[quer[0]].Categorias {
		if c == "experiencia" {
			t.Fatal("tag livre não pode usar categoria reservada")
		}
	}
	if s := a.f.docs[quer[2]].Subcolecao; s != "missao:"+tk.ID {
		t.Fatalf("subcoleção do fato: %q", s)
	}
	if c := a.f.docs[quer[4]].Categorias; len(c) != 1 || c[0] != store.RagIntelKEV {
		t.Fatalf("categoria da inteligência: %v", c)
	}
	n := a.f.enviados
	a.sync(t)
	a.reabrir(t)
	a.sync(t)
	if a.f.enviados != n {
		t.Fatalf("reenviou sem mudança: %d → %d", n, a.f.enviados)
	}

	// Desligado: continua guardado, fora da base da coleção.
	a.fo.Conhecimento.SetEnabled(k.ID, false)
	a.fo.Experiencia.Delete(e.ID)
	a.fo.Tarefas.Delete(tk.ID)
	a.sync(t)
	if a.base() != 2 || a.f.docs[quer[0]].Subcolecao != subDesativados {
		t.Fatalf("depois de desligar/excluir: %v", a.f.docs)
	}
	a.reabrir(t)
	if x, ok := a.fo.Conhecimento.Get(k.ID); !ok || x.Enabled {
		t.Fatalf("desligado deveria voltar desligado: %+v %v", x, ok)
	}
}

func TestReabreSoComAGaiola(t *testing.T) {
	a := montar(t)
	k := a.fo.Conhecimento.Add(store.Knowledge{Title: "IDOR", Category: "idor", Tags: []string{"a"}, Trigger: "g", Technique: "nulo\x00aqui", SourceURL: "https://x", Severity: "high", Enabled: true})
	e := a.fo.Experiencia.Add(store.Experience{Title: "B", Technique: "t", Why: "w", Enabled: true, Examples: []store.ExperienceExample{{Hypothesis: "h", Evidence: "prova"}}})
	e, _ = a.fo.Experiencia.Reinforce(e.ID)
	a.fo.Inteligencia.SaveItems([]intel.Item{{Title: "aviso", URL: "https://y", Summary: "s", Published: "2026", CVEs: []string{"CVE-2026-2"}}})
	it := a.fo.Inteligencia.Items(0)[0]
	a.sync(t)

	a.dir = t.TempDir() // outra máquina, sem nada local
	a.reabrir(t)
	k.Technique = "nulo aqui"
	k2, _ := a.fo.Conhecimento.Get(k.ID)
	k2.Domain = k.Domain
	e2, _ := a.fo.Experiencia.Get(e.ID)
	e2.Domain = e.Domain
	if !reflect.DeepEqual(k, k2) || !reflect.DeepEqual(e, e2) || !reflect.DeepEqual(it, a.fo.Inteligencia.Items(0)[0]) {
		t.Fatalf("não voltou igual:\n%+v\n%+v\n%+v\n%+v", k, k2, e, e2)
	}
	if n := a.fo.Inteligencia.SaveItems([]intel.Item{{Title: "aviso", URL: "https://y"}}); n != 0 {
		t.Fatal("coletar de novo o mesmo item não pode duplicar")
	}
}

func TestMigraBaseLocal(t *testing.T) {
	a := novoAmb(t)
	db, _ := store.OpenDB(filepath.Join(a.dir, "c.db"))
	ks, _ := store.OpenKnowledge(db, "")
	es, _ := store.OpenExperience(db, "")
	k := ks.Add(store.Knowledge{Title: "local", Technique: "t", Source: "teste", Enabled: true})
	es.Add(store.Experience{Title: "local", Technique: "t", Enabled: true})
	db.Close()
	is, _ := intel.Open(filepath.Join(a.dir, "intel"))
	is.SaveItems([]intel.Item{{Title: "exploit", URL: "https://z", Tags: []string{"exploit"}}})

	// Interrompida: a Gaiola recusa um item, então nada local pode ser arquivado.
	a.f.recusa = "conhecimento:" + k.ID
	a.reabrir(t)
	if a.g.Reconciliar(context.Background()) == nil || a.migrou != 0 || a.f.docs[idMarcador].IDExterno != "" {
		t.Fatal("migração incompleta não pode ser dada como pronta")
	}
	a.f.recusa = ""
	a.reabrir(t)
	if len(a.fo.Conhecimento.List()) != 1 {
		t.Fatal("a base local tinha de continuar disponível")
	}
	a.sync(t)
	if a.migrou != 1 || a.base() != 3 {
		t.Fatalf("migrou=%d docs=%d", a.migrou, a.base())
	}
	db2, _ := store.OpenDB(filepath.Join(a.dir, "c.db"))
	defer db2.Close()
	var n int
	db2.QueryRow(`SELECT (SELECT count(*) FROM knowledge)+(SELECT count(*) FROM experience)`).Scan(&n)
	if _, err := os.Stat(filepath.Join(a.dir, "intel", "intel_items.jsonl")); n != 0 || err == nil {
		t.Fatalf("sobrou base local: %d linhas, intel=%v", n, err)
	}
	a.reabrir(t)
	a.sync(t)
	if a.migrou != 1 || len(a.fo.Conhecimento.List()) != 1 || len(a.fo.Experiencia.List()) != 1 || len(a.fo.Inteligencia.Items(0)) != 1 {
		t.Fatal("depois de migrar, a base tem de vir da Gaiola")
	}
}

func TestQuedaERetomada(t *testing.T) {
	a := montar(t)
	velho := a.fo.Conhecimento.Add(store.Knowledge{Title: "velho", Technique: "x", Enabled: true})
	a.sync(t)
	a.f.fora = true
	k := a.fo.Conhecimento.Add(store.Knowledge{Title: "XXE", Technique: "entidade externa", Enabled: true})
	a.fo.Conhecimento.Delete(velho.ID)
	if a.g.Reconciliar(context.Background()) == nil {
		t.Fatal("esperava erro com a Gaiola fora")
	}
	if h := a.fo.Conhecimento.Buscar(context.Background(), "entidade", "", 5, false); len(h) != 1 || h[0].ID != k.ID {
		t.Fatalf("busca em memória: %v", h)
	}
	// O cangaceiro cai antes de a Gaiola voltar, no meio de uma escrita.
	f, _ := os.OpenFile(a.g.pendArq, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"id":"conhecimento:cort`)
	f.Close()
	if a.abrir(t) == nil {
		t.Fatal("sem a Gaiola não há base: não pode abrir vazio")
	}
	a.f.fora = false
	a.reabrir(t)
	a.fo.Conhecimento.Add(store.Knowledge{Title: "depois do corte", Technique: "x", Enabled: true})
	a.reabrir(t)
	if n := len(a.fo.Conhecimento.List()); n != 2 {
		t.Fatalf("pendências reaplicadas: %d itens, quero 2", n)
	}
	a.sync(t)
	if _, ok := a.f.docs["conhecimento:"+velho.ID]; ok || a.base() != 2 {
		t.Fatalf("a Gaiola não ficou igual: %v", a.f.docs)
	}
	if b, _ := os.ReadFile(a.g.pendArq); len(b) != 0 {
		t.Fatalf("pendências confirmadas deveriam sair: %s", b)
	}
}

func TestRegistroFaltandoNaoApaga(t *testing.T) {
	a := montar(t)
	k := a.fo.Conhecimento.Add(store.Knowledge{Title: "x", Technique: "x", Enabled: true})
	a.sync(t)
	d := a.f.docs["conhecimento:"+k.ID]
	d.Metadados = map[string]any{}
	a.f.docs["conhecimento:"+k.ID] = d
	if a.abrir(t) == nil {
		t.Fatal("documento sem registro tem de impedir a abertura, não sumir")
	}
}

func TestIntelPorCVEUsaBuscaExata(t *testing.T) {
	a := montar(t)
	a.fo.Inteligencia.SaveItems([]intel.Item{{Title: "falha", CVEs: []string{"CVE-2026-7777"}}})
	a.sync(t)
	if h := a.fo.Inteligencia.Buscar(context.Background(), "tem exploit para cve-2026-7777?", 5); len(h) != 1 || a.f.modo != "textual" {
		t.Fatalf("hits=%v modo=%q", h, a.f.modo)
	}
}

func TestDocumentoRecusadoNaoTravaOsOutros(t *testing.T) {
	a := montar(t)
	r := a.fo.Conhecimento.Add(store.Knowledge{Title: "ruim", Technique: "x", Enabled: true})
	a.fo.Conhecimento.Add(store.Knowledge{Title: "boa", Technique: "x", Enabled: true})
	a.f.recusa = "conhecimento:" + r.ID
	if err := a.g.Reconciliar(context.Background()); err == nil || !strings.Contains(err.Error(), r.ID) {
		t.Fatalf("erro deveria citar o recusado: %v", err)
	}
	if e := a.g.Estado(); len(a.f.docs) != 1 || e.Pendentes != 1 || e.Conhecimento != 1 {
		t.Fatalf("estado: %+v docs=%d", e, len(a.f.docs))
	}
}

func TestBuscaIsoladaECorte(t *testing.T) {
	a := montar(t)
	ctx := context.Background()
	t1, t2 := a.fo.Tarefas.Add(store.Task{Goal: "a"}), a.fo.Tarefas.Add(store.Task{Goal: "b"})
	a.fo.Missoes.SaveFact(store.Fact{TaskID: t1.ID, Summary: "jenkins na porta 8080"})
	a.fo.Missoes.SaveFact(store.Fact{TaskID: t2.ID, Summary: "jenkins em outro alvo"})
	a.fo.Conhecimento.Add(store.Knowledge{Title: "jenkins sem login", Category: "auth", Technique: "x", Enabled: true})
	a.sync(t)

	if h := a.fo.Missoes.BuscarMissao(ctx, "jenkins", 5, true); h != nil {
		t.Fatalf("sem tarefa em curso não pode voltar nada: %v", h)
	}
	a.fo.Missoes.SetCurrentTask(t1.ID)
	for _, fora := range []bool{false, true} { // pela Gaiola e pela reserva local
		a.f.fora = fora
		h := a.fo.Missoes.BuscarMissao(ctx, "jenkins", 5, true)
		if len(h) != 1 || h[0].Resumo != "jenkins na porta 8080" {
			t.Fatalf("fora=%v: %v", fora, h)
		}
	}
	a.f.fora = false
	a.g.foraAte = a.g.foraAte.AddDate(-1, 0, 0)
	if h := a.fo.Conhecimento.Buscar(ctx, "jenkins", "acesso-identidade", 5, true); len(h) != 1 {
		t.Fatalf("domínio certo: %v", h)
	}
	if h := a.fo.Conhecimento.Buscar(ctx, "jenkins", "injecao", 5, true); len(h) != 0 {
		t.Fatalf("domínio errado: %v", h)
	}
	a.f.sim = 0.2
	if h := a.fo.Conhecimento.Buscar(ctx, "jenkins", "", 5, true); len(h) != 0 {
		t.Fatalf("abaixo da similaridade mínima não entra no prompt: %v", h)
	}
	if h := a.fo.Conhecimento.Buscar(ctx, "jenkins", "", 5, false); len(h) != 1 {
		t.Fatalf("pela ferramenta entra: %v", h)
	}
}
