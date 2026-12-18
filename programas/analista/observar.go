package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	debouncePadrao = 10 * time.Second

	maxConsultas = 20

	maxAcoesPorConsulta = 5

	maxExtensoes = 3

	intervaloLeitura = 300 * time.Millisecond
)

type Evento struct {
	Seq       int64    `json:"seq"`
	Kind      string   `json:"kind"`
	TS        string   `json:"ts"`
	Regra     string   `json:"regra"`
	Ferrament string   `json:"ferramenta"`
	Alvo      string   `json:"alvo"`
	Cmd       string   `json:"cmd"`
	Status    string   `json:"status"`
	Detalhe   string   `json:"detalhe"`
	Fatos     int      `json:"fatos"`
	Linhas    int      `json:"linhas"`
	NDJSON    int      `json:"ndjson"`
	Mudo      bool     `json:"mudo"`
	Log       string   `json:"log"`
	FType     string   `json:"ftype"`
	Sev       string   `json:"sev"`
	Title     string   `json:"title"`
	Detail    string   `json:"detail"`
	URL       string   `json:"url"`
	Host      string   `json:"host"`
	GastoPct  int      `json:"gasto_pct"`
	Restante  string   `json:"restante"`
	Extensoes int      `json:"extensoes"`
	Dormentes int      `json:"dormentes"`
	SemFato   int      `json:"execucoes_sem_fato"`
	Base      string   `json:"base"`
	Modo      string   `json:"modo"`
	Alvos     []string `json:"alvos"`
	Orcamento string   `json:"orcamento"`
	OK        bool     `json:"ok"`
	Motivo    string   `json:"motivo"`
}

type Gatilho struct {
	Nome   string
	Porque string
	Ev     Evento
}

type Observador struct {
	analista  *Analista
	saida     *Saida
	eventos   string
	fila      string
	desde     int64
	soOpinar  bool
	debounce  time.Duration
	sevMinima int

	consultas      int
	extensoes      int
	acumulados     []Gatilho
	contexto       []Evento
	julgados       map[string]bool
	ultimaProp     string
	fatosDesde     int
	girandoEmFalso bool
}

func NovoObservador(a *Analista, s *Saida, eventos, fila string, desde int64, soOpinar bool) *Observador {
	return &Observador{
		analista: a, saida: s, eventos: eventos, fila: fila, desde: desde,
		soOpinar: soOpinar, debounce: debouncePadrao,
		sevMinima: sevPeso("med"), julgados: map[string]bool{},
	}
}

func sevPeso(s string) int {
	switch s {
	case "crit":
		return 4
	case "high":
		return 3
	case "med":
		return 2
	case "low":
		return 1
	}
	return 0
}

func (o *Observador) Rodar(ctx context.Context) error {
	o.saida.Log(fmt.Sprintf("observando %s (desde o evento %d)", o.eventos, o.desde), "info")
	if o.soOpinar {
		o.saida.Log("modo só-opinar: nada será escrito na fila", "info")
	}

	var offset int64
	var restos []byte
	var ultimoGatilho time.Time
	tick := time.NewTicker(intervaloLeitura)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			o.encerrar("interrompido")
			return nil
		case <-tick.C:
		}

		novos, novoOffset, sobra, err := lerDesde(o.eventos, offset, restos)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		offset, restos = novoOffset, sobra

		for _, ev := range novos {
			if ev.Seq <= o.desde {
				continue
			}
			o.desde = ev.Seq
			o.lembrar(ev)
			if ev.Kind == "fim" {
				o.consultarSePendente(ctx, true)
				o.encerrar("o motor terminou: " + ev.Motivo)
				return nil
			}
			if g, vale := o.avaliar(ev); vale {
				o.acumulados = append(o.acumulados, g)
				if ultimoGatilho.IsZero() {
					ultimoGatilho = time.Now()
				}
			}
		}

		if len(o.acumulados) > 0 && time.Since(ultimoGatilho) >= o.debounce {
			o.consultarSePendente(ctx, false)
			ultimoGatilho = time.Time{}
		}
	}
}

func (o *Observador) lembrar(ev Evento) {
	const janela = 60
	o.contexto = append(o.contexto, ev)
	if len(o.contexto) > janela {
		o.contexto = o.contexto[len(o.contexto)-janela:]
	}
	if ev.Kind == "acao.terminada" {
		o.fatosDesde += ev.Fatos
	}
}

func (o *Observador) avaliar(ev Evento) (Gatilho, bool) {
	switch ev.Kind {
	case "achado":
		if sevPeso(ev.Sev) < o.sevMinima {
			return Gatilho{}, false
		}
		chave := ev.FType + "\x00" + ev.URL + "\x00" + ev.Host
		if o.julgados[chave] {
			return Gatilho{}, false
		}
		o.julgados[chave] = true
		return Gatilho{"achado", fmt.Sprintf("achado %s (%s): %s", ev.FType, ev.Sev, ev.Title), ev}, true

	case "acao.terminada":
		if ev.Mudo {
			return Gatilho{"mudo", fmt.Sprintf("%s escreveu %d linha(s) e não produziu fato nenhum (log %s)",
				ev.Ferrament, ev.Linhas, ev.Log), ev}, true
		}
		return Gatilho{}, false

	case "emperrou":
		return Gatilho{"emperrou", fmt.Sprintf("%d execuções seguidas sem fato novo — a corrida está gastando orçamento sem aprender", ev.SemFato), ev}, true

	case "orcamento":
		if ev.GastoPct < 50 {
			return Gatilho{}, false
		}
		return Gatilho{"orcamento", fmt.Sprintf("%d%% do orçamento gasto, restam %s", ev.GastoPct, ev.Restante), ev}, true

	case "pontofixo":
		return Gatilho{"pontofixo", fmt.Sprintf("nenhuma regra tem mais o que propor (%d dormentes)", ev.Dormentes), ev}, true
	}
	return Gatilho{}, false
}

func (o *Observador) consultarSePendente(ctx context.Context, forcar bool) {
	if len(o.acumulados) == 0 {
		return
	}
	gatilhos := o.acumulados
	o.acumulados = nil

	if o.girandoEmFalso {
		return
	}
	if o.consultas >= maxConsultas {
		o.saida.Log(fmt.Sprintf("teto de %d consultas alcançado; não vou perguntar de novo", maxConsultas), "warn")
		return
	}
	o.consultas++
	o.consultar(ctx, gatilhos)
}

func (o *Observador) consultar(ctx context.Context, gatilhos []Gatilho) {
	nomes := map[string]int{}
	for _, g := range gatilhos {
		nomes[g.Nome]++
	}
	o.saida.Log(fmt.Sprintf("consulta %d/%d — gatilhos: %s", o.consultas, maxConsultas, resumoGatilhos(nomes)), "info")

	for _, g := range gatilhos {
		if g.Nome != "achado" {
			continue
		}
		bruto, _ := json.Marshal(map[string]any{
			"ftype": g.Ev.FType, "sev": g.Ev.Sev, "title": g.Ev.Title,
			"detail": g.Ev.Detail, "url": g.Ev.URL, "host": g.Ev.Host,
			"regra": g.Ev.Regra,
		})
		v, err := o.analista.Validar(ctx, string(bruto), o.situacao(gatilhos))
		if err != nil {
			o.saida.Log("validar: "+err.Error(), "error")
			continue
		}
		o.enfileirarProximos(v.Proximos)
	}

	if temAlemDeAchado(gatilhos) {
		e, err := o.analista.Escolher(ctx, o.situacao(gatilhos), o.jaFeito())
		if err != nil {
			o.saida.Log("escolher: "+err.Error(), "error")
			return
		}
		o.enfileirarVetos(e.Vetos)
		o.enfileirarWordlists(e.Wordlists, e.Trocas)
		o.enfileirarAcoes(e.Acoes)
		o.talvezPedirTempo(gatilhos, e)
	}
}

func (o *Observador) talvezPedirTempo(gatilhos []Gatilho, e *Escolha) {
	if e.Orcamento == nil || strings.TrimSpace(e.Orcamento.Pedir) == "" {
		return
	}
	if !temGatilho(gatilhos, "orcamento") {
		o.saida.Log("a IA pediu mais tempo fora do gatilho de orçamento — ignorado", "warn")
		return
	}
	if o.extensoes >= maxExtensoes {
		o.saida.Log(fmt.Sprintf("as %d extensões já foram usadas; não vou pedir de novo", maxExtensoes), "warn")
		return
	}
	if _, err := time.ParseDuration(e.Orcamento.Pedir); err != nil {
		o.saida.Log("pedido de orçamento ilegível: "+e.Orcamento.Pedir, "warn")
		return
	}
	o.extensoes++
	o.escrever(PedidoFila{
		Origem: "ia", Orcamento: e.Orcamento.Pedir, Porque: e.Orcamento.Porque,
	})
	o.saida.Log(fmt.Sprintf("pedi +%s de orçamento (%d/%d): %s",
		e.Orcamento.Pedir, o.extensoes, maxExtensoes, e.Orcamento.Porque), "info")
}

func (o *Observador) enfileirarAcoes(acoes []Acao) {
	n := 0
	assinatura := []string{}
	for _, a := range acoes {
		if n >= maxAcoesPorConsulta {
			o.saida.Log(fmt.Sprintf("a IA propôs mais que %d ações; o excedente foi descartado", maxAcoesPorConsulta), "warn")
			break
		}
		assinatura = append(assinatura, a.Ferramenta+" "+strings.Join(a.Args, " "))
		n++
	}
	sort.Strings(assinatura)
	prop := strings.Join(assinatura, "\n")

	if prop != "" && prop == o.ultimaProp && o.fatosDesde == 0 {
		o.saida.Log("a IA repetiu a proposta anterior sem fato novo entre elas — parando de perguntar", "warn")
		o.girandoEmFalso = true
		return
	}
	o.ultimaProp, o.fatosDesde = prop, 0

	for i, a := range acoes {
		if i >= maxAcoesPorConsulta {
			break
		}
		o.escrever(PedidoFila{
			Origem: "ia", Ferramenta: a.Ferramenta, Args: a.Args, Alvo: a.Alvo,
			Porque: a.Porque, Espera: a.Espera,
		})
	}
}

func (o *Observador) enfileirarVetos(vetos []Veto) {
	for i := range vetos {
		v := vetos[i]
		o.escrever(PedidoFila{Origem: "ia", Vetar: &v, Porque: v.Porque})
		o.saida.Log("veto: "+alcanceDoVeto(v)+" — "+v.Porque, "warn")
	}
}

func (o *Observador) enfileirarWordlists(ws []Wordlist, ts []TrocaWordlist) {
	for i := range ws {
		w := ws[i]
		o.escrever(PedidoFila{Origem: "ia", Wordlist: &w, Porque: w.Porque})
	}
	for i := range ts {
		t := ts[i]
		o.escrever(PedidoFila{Origem: "ia", TrocarWordlist: &t, Porque: t.Porque})
	}
}

func (o *Observador) enfileirarProximos(px []Proximo) {
	n := 0
	for _, p := range px {
		if p.Recusado != "" || p.Ferramenta == "" {
			continue
		}
		if n >= maxAcoesPorConsulta {
			break
		}
		n++
		o.escrever(PedidoFila{
			Origem: "ia", Ferramenta: p.Ferramenta, Args: p.Args,
			Porque: p.Porque, Espera: "fecha a prova do achado",
		})
	}
}

func (o *Observador) escrever(p PedidoFila) {
	if o.soOpinar || o.fila == "" {
		o.saida.Log("(só opinando) proporia: "+resumoPedido(p), "info")
		return
	}
	if err := appendFila(o.fila, p); err != nil {
		o.saida.Log("fila: "+err.Error(), "error")
		return
	}
	o.saida.Log("→ fila: "+resumoPedido(p), "info")
}

func (o *Observador) encerrar(motivo string) {
	o.saida.Log(fmt.Sprintf("encerrando (%s) — %d consulta(s), %d extensão(ões) de orçamento",
		motivo, o.consultas, o.extensoes), "info")
}

func (o *Observador) situacao(gatilhos []Gatilho) string {
	var b strings.Builder
	b.WriteString("O QUE DISPAROU ESTA PERGUNTA:\n")
	for _, g := range gatilhos {
		b.WriteString("  - [" + g.Nome + "] " + g.Porque + "\n")
	}
	b.WriteString("\nOS ÚLTIMOS ACONTECIMENTOS DA CORRIDA:\n")
	for _, ev := range o.contexto {
		if l := resumoEvento(ev); l != "" {
			b.WriteString("  " + l + "\n")
		}
	}
	return b.String()
}

func (o *Observador) jaFeito() string {
	var linhas []string
	vistos := map[string]bool{}
	for _, ev := range o.contexto {
		if ev.Kind != "acao.terminada" || ev.Cmd == "" || vistos[ev.Cmd] {
			continue
		}
		vistos[ev.Cmd] = true
		linhas = append(linhas, fmt.Sprintf("%s → %s (%d fato(s))", ev.Cmd, ev.Status, ev.Fatos))
	}
	if len(linhas) == 0 {
		return "(nada executado ainda)"
	}
	return strings.Join(linhas, "\n")
}

func resumoEvento(ev Evento) string {
	switch ev.Kind {
	case "acao.terminada":
		s := fmt.Sprintf("%s: %s → %s, %d fato(s)", ev.Regra, ev.Cmd, ev.Status, ev.Fatos)
		if ev.Mudo {
			s += " [escreveu " + fmt.Sprint(ev.Linhas) + " linhas e não virou fato]"
		}
		return s
	case "achado":
		return fmt.Sprintf("ACHADO [%s] %s — %s %s", ev.Sev, ev.FType, ev.Title, ev.URL)
	case "onda":
		return fmt.Sprintf("onda %s", ev.Base)
	case "orcamento":
		return fmt.Sprintf("orçamento: %d%% gasto, restam %s", ev.GastoPct, ev.Restante)
	case "orcamento.estendido":
		return fmt.Sprintf("orçamento estendido em %s", ev.Orcamento)
	case "pontofixo":
		return fmt.Sprintf("ponto fixo: %d regras dormentes", ev.Dormentes)
	}
	return ""
}

func resumoPedido(p PedidoFila) string {
	if p.Orcamento != "" {
		return "+" + p.Orcamento + " de orçamento — " + p.Porque
	}
	if p.Vetar != nil {
		return "PARAR " + alcanceDoVeto(*p.Vetar) + " — " + p.Porque
	}
	if p.Wordlist != nil {
		return fmt.Sprintf("wordlist ia:%s (%d palavras) — %s", p.Wordlist.Nome, len(p.Wordlist.Palavras), p.Porque)
	}
	if p.TrocarWordlist != nil {
		t := p.TrocarWordlist
		return fmt.Sprintf("trocar wordlist de %s (%s): %s — %s", t.Ferramenta, ouSubstituir(t.Modo), strings.Join(t.Listas, ", "), p.Porque)
	}
	return p.Ferramenta + " " + strings.Join(p.Args, " ") + "  (" + p.Porque + ")"
}

func resumoGatilhos(m map[string]int) string {
	var p []string
	for k, v := range m {
		if v > 1 {
			p = append(p, fmt.Sprintf("%s×%d", k, v))
		} else {
			p = append(p, k)
		}
	}
	sort.Strings(p)
	return strings.Join(p, ", ")
}

func temAlemDeAchado(gs []Gatilho) bool {
	for _, g := range gs {
		if g.Nome != "achado" {
			return true
		}
	}
	return false
}

func temGatilho(gs []Gatilho, nome string) bool {
	for _, g := range gs {
		if g.Nome == nome {
			return true
		}
	}
	return false
}
