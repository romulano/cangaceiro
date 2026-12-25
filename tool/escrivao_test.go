package tool

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"cangaceiro/llm"
	"cangaceiro/store"
)

// escrivaoFalso conta as chamadas e responde sempre a mesma decisão (ou erro).
type escrivaoFalso struct {
	args    string
	err     error
	n       int
	ctxErr  error
	entrada string
}

func (c *escrivaoFalso) Chat(ctx context.Context, m []llm.Message, _ []llm.Tool) (llm.Message, string, error) {
	c.n++
	c.ctxErr = ctx.Err()
	c.entrada = m[len(m)-1].Content
	if c.err != nil {
		return llm.Message{}, "", c.err
	}
	return curadorFalso{c.args}.Chat(ctx, nil, nil)
}

func bancada(t *testing.T) (*store.Store, *Knowledge, *RecordFinding) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.OpenDB(filepath.Join(dir, "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ks, _ := store.OpenKnowledge(db, "")
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	st.SetCurrentTask("t1")
	k := &Knowledge{Store: ks}
	return st, k, &RecordFinding{Store: st, Escrivao: k}
}

func gravar(t *testing.T, r *RecordFinding, ctx context.Context, titulo, sev string) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{"title": titulo, "severity": sev, "target": "http://10.9.8.7:9090/register",
		"detail": "o cadastro aceita role", "evidence": "POST role=administrator -> 200"})
	out, err := r.Run(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const novoPadrao = `{"action":"new","reason":"não existia","entry":{"title":"Cadastro público com papel controlado","category":"privesc","technique":"Enviar role=administrator em http://10.9.8.7:9090/register","trigger":"formulário de cadastro"}}`

func TestAchadoCriticoOuAltoPassaPeloEscrivao(t *testing.T) {
	_, k, r := bancada(t)
	e := &escrivaoFalso{args: novoPadrao}
	k.SetEscrivao(e, nil, nil)
	n := k.Store.Count()

	for _, sev := range []string{"medium", "low", "info"} {
		gravar(t, r, context.Background(), "achado comum "+sev, sev)
	}
	if e.n != 0 {
		t.Fatalf("abaixo de alto não é obrigatório; chamou %d vez(es)", e.n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // a missão parou no meio: o escrivão termina assim mesmo
	out := gravar(t, r, ctx, "privesc no cadastro", "crítico")
	if e.n != 1 || e.ctxErr != nil || k.Store.Count() != n+1 || !strings.Contains(out, "padrão NOVO") {
		t.Fatalf("crítico tinha de ser lavrado: n=%d ctx=%v out=%s", e.n, e.ctxErr, out)
	}
	h := k.Store.Search("cadastro público papel controlado", 1)
	if len(h) != 1 || h[0].Source != store.KnowledgeLearned || strings.Contains(h[0].Technique, "10.9.8.7") || !strings.Contains(h[0].Technique, "<alvo>") {
		t.Fatalf("o alvo vazou para a base: %+v", h)
	}
	gravar(t, r, context.Background(), "privesc no cadastro", "critical") // repetido
	if e.n != 1 {
		t.Fatal("achado já julgado não volta ao escrivão")
	}
	gravar(t, r, context.Background(), "leitura de arquivo no download", "alto")
	if e.n != 2 {
		t.Fatal("alto também é obrigatório")
	}
}

func TestEscrivaoRecusa(t *testing.T) {
	_, k, r := bancada(t)
	k.SetEscrivao(&escrivaoFalso{args: `{"action":"reject","reason":"sem mecanismo"}`}, nil, nil)
	n := k.Store.Count()
	if out := gravar(t, r, context.Background(), "verificador confirmou", "critical"); !strings.Contains(out, "NÃO entra") || k.Store.Count() != n {
		t.Fatalf("recusado não pode gravar: %s", out)
	}
	out, _ := k.Run(context.Background(), json.RawMessage(`{"action":"add","title":"banner","technique":"versão no header"}`))
	if !strings.Contains(out, "NÃO entra") || k.Store.Count() != n {
		t.Fatalf("a recusa vale também para o add do worker: %s", out)
	}
}

func TestEscrivaoFalhaFicaPendenteEReservaAssume(t *testing.T) {
	st, k, r := bancada(t)
	ruim := &escrivaoFalso{err: errors.New("fora do ar")}
	k.SetEscrivao(ruim, nil, nil)
	n := k.Store.Count()
	gravar(t, r, context.Background(), "privesc no cadastro", "critical")
	if out, _ := k.Run(context.Background(), json.RawMessage(`{"action":"add","title":"t","technique":"x"}`)); !strings.Contains(out, "NADA foi gravado") {
		t.Fatalf("sem julgamento não entra: %s", out)
	}
	if k.Store.Count() != n {
		t.Fatal("falha do escrivão não pode gravar texto cru")
	}
	// Decisão sem título/técnica também não vale: o achado segue pendente.
	k.SetEscrivao(&escrivaoFalso{args: `{"action":"new","reason":"r"}`}, nil, nil)
	k.LavrarPendentes(context.Background(), st.FindingsFor("t1"))
	if k.Store.Count() != n {
		t.Fatal("padrão vazio não pode ser gravado")
	}
	boa := &escrivaoFalso{args: novoPadrao}
	k.SetEscrivao(ruim, boa, nil)
	k.LavrarPendentes(context.Background(), st.FindingsFor("t1"))
	if boa.n != 1 || k.Store.Count() != n+1 {
		t.Fatalf("a reserva tinha de lavrar o pendente: n=%d", boa.n)
	}
	k.LavrarPendentes(context.Background(), st.FindingsFor("t1"))
	if boa.n != 1 {
		t.Fatal("nada mais pendente")
	}
}

// O segundo achado já encontra na lista de parecidos o padrão que o primeiro gravou.
func TestEscrivaoVeOQueAcabouDeGravar(t *testing.T) {
	_, k, r := bancada(t)
	e := &escrivaoFalso{args: novoPadrao}
	k.SetEscrivao(e, nil, nil)
	gravar(t, r, context.Background(), "cadastro público com papel controlado", "critical")
	gravar(t, r, context.Background(), "papel controlado no cadastro público do segundo formulário", "high")
	if e.n != 2 || !strings.Contains(e.entrada, "Cadastro público com papel controlado") {
		t.Fatalf("não viu o padrão recém-gravado (n=%d)", e.n)
	}
}
