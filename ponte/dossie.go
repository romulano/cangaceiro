package ponte

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"cangaceiro/store"
)

const (
	maxTexto       = 32 << 10 // por corpo (enviado ou recebido)
	maxCorpos      = 12 << 20 // soma dos corpos: o JSON final fica abaixo de 20 MB
	maxRequisicoes = 400
	maxIguais      = 5  // mesmas rota e resposta: guarda até 5 (o payload muda, a lição é a mesma)
	inicioMissao   = 30 // primeiras requisições: mostram o reconhecimento
)

// Motivos para uma missão não ser oferecida.
var (
	ErrNaoEncontrada = errors.New("missão não encontrada")
	ErrSemAchados    = errors.New("a missão não tem achados")
	ErrEmAndamento   = errors.New("a missão ainda não foi encerrada")
	ErrMascara       = errors.New("a máscara deixou passar dado sensível; a resposta foi bloqueada")
)

var situacoes = map[string]string{
	store.TaskDone: "concluida", store.TaskCanceled: "cancelada", store.TaskFailed: "falhou",
}

// Fonte lê as missões. Só leitura: nada aqui grava no store.
type Fonte struct {
	Store *store.Store
	Tasks *store.TaskStore
}

// conferir devolve os achados da missão, ou o motivo de ela não poder ser lida.
func (f Fonte) conferir(t store.Task) ([]store.Finding, error) {
	if situacoes[t.Status] == "" {
		return nil, ErrEmAndamento
	}
	// t.ID nunca é vazio aqui: FindingsFor("") devolveria os achados de TODAS as missões.
	if t.ID == "" {
		return nil, ErrNaoEncontrada
	}
	fs := f.Store.FindingsFor(t.ID)
	if len(fs) == 0 {
		return nil, ErrSemAchados
	}
	return fs, nil
}

// Listar devolve as missões encerradas e com achado, da mais recente para a mais antiga.
func (f Fonte) Listar() []Resumo {
	out := []Resumo{}
	for _, t := range f.Tasks.List() {
		fs, err := f.conferir(t)
		if err != nil {
			continue
		}
		r := Resumo{ID: t.ID, Nome: nome(t), Categoria: t.Category, Situacao: situacoes[t.Status],
			Inicio: t.Started, Fim: t.Finished, Achados: map[string]int{}}
		for _, x := range fs {
			r.Achados[severidade(x.Severity)]++
		}
		m := novaMascara(t, fs, nil, nil)
		m.aplicar(&r)
		if m.vazou(r.Nome) || m.vazou(r.Categoria) {
			r.Nome = "missão " + t.ID
			r.Categoria = ""
		}
		out = append(out, r)
	}
	return out
}

// Dossie monta e mascara a missão. Não devolve nada sem máscara: se a conferência final
// ainda achar um dado conhecido, falha com ErrMascara.
func (f Fonte) Dossie(id string) (*Dossie, error) {
	t, ok := f.Tasks.Get(id)
	if !ok || id == "" {
		return nil, ErrNaoEncontrada
	}
	achados, err := f.conferir(t)
	if err != nil {
		return nil, err
	}
	caps := f.Store.CapabilitiesFor(id)
	fatos := f.Store.FactsFor(id)
	tr := f.Store.SearchTrafficFor(id, "", "", 1<<30) // da mais nova para a mais antiga
	for i, j := 0, len(tr)-1; i < j; i, j = i+1, j-1 {
		tr[i], tr[j] = tr[j], tr[i]
	}

	d := &Dossie{
		Contrato: VersaoContrato,
		Missao: MissaoDoc{ID: t.ID, Nome: nome(t), Categoria: t.Category, Objetivo: t.Goal,
			Situacao: situacoes[t.Status], Inicio: t.Started, Fim: t.Finished, Duracao: duracao(t)},
		Achados: []AchadoDoc{}, Fatos: []FatoDoc{}, Hipoteses: []HipoteseDoc{}, Capacidades: []CapacidadeDoc{},
	}
	for _, x := range achados {
		d.Achados = append(d.Achados, AchadoDoc{Ref: ref("achado", x.ID), Titulo: x.Title, Severidade: severidade(x.Severity),
			Alvo: x.Target, Detalhe: x.Detail, Evidencia: x.Evidence, Hipotese: refHip(x.Hyp)})
	}
	for _, x := range fatos {
		d.Fatos = append(d.Fatos, FatoDoc{Ref: ref("fato", x.ID), Alvo: x.Target, Resumo: x.Summary,
			Detalhe: x.Detail, Confianca: x.Confidence, Hipotese: refHip(x.Hyp)})
	}
	for _, x := range f.Store.HypothesesFor(id) {
		d.Hipoteses = append(d.Hipoteses, HipoteseDoc{Ref: refHip(x.ID), Texto: x.Text, Teste: x.Test, Veredito: veredito(x.Verdict)})
	}
	for _, x := range caps {
		d.Capacidades = append(d.Capacidades, CapacidadeDoc{Ref: ref("capacidade", x.ID), Tipo: x.Kind, Alvo: x.Target,
			Resumo: x.Summary, Prova: x.PoC, Precondicao: x.Precond})
	}
	d.Requisicoes = RequisicoesDoc{Total: len(tr), Itens: []RequisicaoDoc{}}
	for _, x := range escolher(tr, achados, caps, fatos) {
		d.Requisicoes.Itens = append(d.Requisicoes.Itens, requisicao(x))
	}

	m := novaMascara(t, achados, caps, tr)
	m.aplicar(d)
	// Trava final. Uma requisição que ainda traga dado conhecido (ex.: o alvo escrito de
	// forma ofuscada num payload) sai da lista; em qualquer outro campo, nada é devolvido.
	limpas := d.Requisicoes.Itens[:0]
	for _, x := range d.Requisicoes.Itens {
		if !m.vazouEm(x) {
			limpas = append(limpas, x)
		}
	}
	d.Requisicoes.Itens = limpas
	d.Requisicoes.Enviadas = len(limpas)
	resto := *d
	resto.Requisicoes = RequisicoesDoc{}
	if m.vazouEm(resto) {
		return nil, ErrMascara
	}
	return d, nil
}

func ref(tipo string, id int64) string { return fmt.Sprintf("%s:%d", tipo, id) }

func refHip(id string) string {
	if id == "" {
		return ""
	}
	return "hipotese:" + id
}

func nome(t store.Task) string {
	if n := strings.TrimSpace(t.Name); n != "" {
		return n
	}
	l, _, _ := strings.Cut(strings.TrimSpace(t.Goal), "\n")
	if r := []rune(l); len(r) > 120 {
		return string(r[:120]) + "…"
	}
	return l
}

func duracao(t store.Task) int {
	a, e1 := time.Parse(time.RFC3339, t.Started)
	b, e2 := time.Parse(time.RFC3339, t.Finished)
	if e1 != nil || e2 != nil || b.Before(a) {
		return 0
	}
	return int(b.Sub(a).Seconds())
}

func severidade(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "critico", "crítico", "critica", "crítica":
		return "critico"
	case "high", "alto", "alta":
		return "alto"
	case "medium", "medio", "médio", "media", "média":
		return "medio"
	case "low", "baixo", "baixa":
		return "baixo"
	}
	return "info"
}

func veredito(s string) string {
	switch s {
	case "confirmada", "refutada", "inconclusiva":
		return s
	}
	return "sem_veredito"
}

// ---- escolha das requisições ----

// escolher reduz uma missão de milhares de requisições ao que ajuda a entendê-la. A ordem
// de prioridade é: citadas na prova; no endereço do achado; nos endereços dos fatos (o que
// não funcionou); o começo da missão; o resto. Devolve em ordem cronológica.
func escolher(tr []store.Traffic, achados []store.Finding, caps []store.Capability, fatos []store.Fact) []store.Traffic {
	var prova strings.Builder
	var alvos, outros []string
	for _, a := range achados {
		prova.WriteString(a.Evidence + "\n" + a.Detail + "\n" + a.Target + "\n")
		alvos = append(alvos, a.Target)
	}
	for _, c := range caps {
		prova.WriteString(c.PoC + "\n")
		alvos = append(alvos, c.Target)
	}
	for _, x := range fatos {
		outros = append(outros, x.Target)
	}
	txt := solta(prova.String())

	prio := func(i int, t store.Traffic) int {
		u := solta(t.URL)
		switch {
		case citada(txt, u):
			return 0
		case casaAlvo(u, alvos):
			return 1
		case casaAlvo(u, outros):
			return 2
		case i < inicioMissao:
			return 3
		}
		return 4
	}
	type cand struct{ i, p int }
	cs := make([]cand, 0, len(tr))
	for i, t := range tr {
		if t.OffScope {
			continue
		}
		cs = append(cs, cand{i, prio(i, t)})
	}
	sort.SliceStable(cs, func(a, b int) bool { return cs[a].p < cs[b].p })

	iguais := map[string]int{}
	bytes, fica := 0, []int{}
	for _, c := range cs {
		if len(fica) >= maxRequisicoes {
			break
		}
		t := tr[c.i]
		k := fmt.Sprint(t.Method, "\x00", rota(t.URL), "\x00", t.Status, "\x00", t.RespLen, "\x00", c.p == 0)
		if iguais[k] >= maxIguais {
			continue
		}
		n := min(len(t.ReqBody), maxTexto) + min(len(t.RespBody), maxTexto)
		if bytes+n > maxCorpos {
			continue
		}
		iguais[k]++
		bytes += n
		fica = append(fica, c.i)
	}
	sort.Ints(fica)
	out := make([]store.Traffic, 0, len(fica))
	for _, i := range fica {
		out = append(out, tr[i])
	}
	return out
}

// solta normaliza para comparar URL gravada (codificada) com URL escrita na evidência.
func solta(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	if u, err := url.PathUnescape(s); err == nil {
		s = u
	}
	return strings.ToLower(s)
}

// citada: a URL aparece na prova. Exige caminho ou query, senão a raiz do site casaria com tudo.
func citada(prova, u string) bool {
	_, r, _ := strings.Cut(u, "://")
	_, r, _ = strings.Cut(r, "/")
	return len(r) >= 4 && strings.Contains(prova, r)
}

func casaAlvo(u string, alvos []string) bool {
	for _, a := range alvos {
		a = strings.TrimSpace(solta(a))
		if p, err := url.Parse(a); err != nil || p.Host == "" || len(p.Path)+len(p.RawQuery) < 2 {
			continue // sem caminho o alvo é o host inteiro: não ajuda a escolher
		}
		if strings.HasPrefix(u, a) {
			return true
		}
	}
	return false
}

func rota(u string) string {
	r, _, _ := strings.Cut(u, "?")
	return r
}

func requisicao(t store.Traffic) RequisicaoDoc {
	corpo, _ := cortar(t.ReqBody)
	return RequisicaoDoc{Ref: ref("req", t.ID), Hora: t.Time, Metodo: t.Method, URL: t.URL, Status: t.Status,
		CorpoEnviado: corpo, Resposta: resposta(t)}
}

func resposta(t store.Traffic) RespostaDoc {
	r := RespostaDoc{Tipo: cabecalho(t.RespHeaders, "Content-Type"), Tamanho: t.RespLen}
	if t.RespBody == "" {
		r.Estado = RespVazia
		return r
	}
	if ilegivel(t.RespBody) {
		r.Estado = RespIlegivel
		return r
	}
	var cortou bool
	r.Texto, cortou = cortar(t.RespBody)
	r.Estado = RespCompleta
	if cortou || t.Truncated {
		r.Estado = RespCortada
	}
	return r
}

func cabecalho(h map[string]string, k string) string {
	for n, v := range h {
		if strings.EqualFold(n, k) {
			return v
		}
	}
	return ""
}

func cortar(s string) (string, bool) {
	if len(s) <= maxTexto {
		return s, false
	}
	i := maxTexto
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i], true
}

// ilegivel reconhece corpo binário ou comprimido que foi gravado como texto: muitos bytes
// trocados por U+FFFD ou de controle. Um caractere solto (página em latin-1) não conta.
func ilegivel(s string) bool {
	ruins, total := 0, 0
	for _, r := range s {
		if total++; total > 4096 {
			break
		}
		if r == utf8.RuneError || (r < 32 && r != '\n' && r != '\r' && r != '\t') {
			ruins++
		}
	}
	return ruins*10 > total
}
