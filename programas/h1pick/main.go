package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	versao     = "1.0"
	ferramenta = "h1pick"
)

type candidato struct {
	Handle string `json:"handle"`
	Nome   string `json:"nome,omitempty"`
	URL    string `json:"url,omitempty"`

	BountyMin *float64 `json:"bounty_min,omitempty"`
	BountyMax *float64 `json:"bounty_max,omitempty"`

	Relatorios90d *int `json:"relatorios_90d,omitempty"`
	IdadeDias     *int `json:"idade_dias,omitempty"`

	CadastroGratis *bool  `json:"cadastro_gratis,omitempty"`
	ServicoGratis  *bool  `json:"servico_gratis,omitempty"`
	ExigeConvite   *bool  `json:"exige_convite,omitempty"`
	SuperficieWeb  *bool  `json:"superficie_web,omitempty"`
	Friccao        string `json:"friccao_cadastro,omitempty"`

	Wildcard        *bool    `json:"escopo_wildcard,omitempty"`
	AssetsInScope   *int     `json:"assets_in_scope,omitempty"`
	SafeHarbor      *bool    `json:"safe_harbor,omitempty"`
	ProibeAutomacao *bool    `json:"proibe_automacao,omitempty"`
	RespostaDias    *float64 `json:"resposta_dias,omitempty"`
	UltimoResolvido *int     `json:"dias_ultimo_resolvido,omitempty"`

	JaTrabalhado *bool `json:"ja_trabalhado,omitempty"`

	Nota string `json:"nota,omitempty"`
}

type avaliacao struct {
	Kind       string   `json:"kind"`
	Tool       string   `json:"tool"`
	Handle     string   `json:"handle"`
	Nome       string   `json:"nome,omitempty"`
	URL        string   `json:"url,omitempty"`
	Status     string   `json:"status"`
	Score      float64  `json:"score"`
	Posicao    int      `json:"posicao,omitempty"`
	Motivos    []string `json:"motivos,omitempty"`
	Pendencias []string `json:"pendencias,omitempty"`
	Alertas    []string `json:"alertas,omitempty"`
	Detalhe    []string `json:"detalhe,omitempty"`
}

const (
	stAprovado  = "aprovado"
	stPendente  = "pendente"
	stReprovado = "reprovado"
)

var friccaoImpede = map[string]string{
	"cartao":               "cadastro exige cartão de crédito (regra: nada de pagar no alvo)",
	"documento":            "cadastro exige documento oficial",
	"telefone-estrangeiro": "cadastro exige telefone de outro país (indisponível)",
}

var friccaoPeso = map[string]float64{
	"nenhuma":              6,
	"":                     0,
	"captcha":              3,
	"telefone":             2,
	"telefone-estrangeiro": 0,
	"documento":            0,
	"cartao":               0,
}

func avalia(c candidato) avaliacao {
	a := avaliacao{Kind: "programa", Tool: ferramenta, Handle: c.Handle, Nome: c.Nome, URL: c.URL}

	if c.JaTrabalhado != nil && *c.JaTrabalhado {
		a.Motivos = append(a.Motivos, "programa já trabalhado: existe pasta em bounty/ (regra 19)")
	}
	switch {
	case c.BountyMin == nil:
		a.Pendencias = append(a.Pendencias, "bounty mínimo (Low) não lido na página do programa")
	case *c.BountyMin < 1:
		if *c.BountyMin <= 0 {
			a.Motivos = append(a.Motivos, "não paga bounty em dinheiro (regra 2)")
		} else {
			a.Motivos = append(a.Motivos, fmt.Sprintf("Low paga US$ %.2f, abaixo do piso de US$ 1 (regra 2)", *c.BountyMin))
		}
	}

	naoOuPendente := func(p *bool, faltaMsg, reprovaMsg string) {
		switch {
		case p == nil:
			a.Pendencias = append(a.Pendencias, faltaMsg)
		case !*p:
			a.Motivos = append(a.Motivos, reprovaMsg)
		}
	}
	naoOuPendente(c.CadastroGratis, "não verificado se dá para criar conta de graça",
		"cadastro não é gratuito (regra 3)")
	naoOuPendente(c.ServicoGratis, "não verificado se dá para usar o produto sem pagar",
		"usar o serviço exige pagamento (regra 3)")
	naoOuPendente(c.SuperficieWeb, "não verificado se há superfície web alcançável",
		"sem superfície web alcançável pelo navegador")

	switch {
	case c.ExigeConvite == nil:
		a.Pendencias = append(a.Pendencias, "não verificado se exige convite/VPN/credencial do time")
	case *c.ExigeConvite:
		a.Motivos = append(a.Motivos, "exige convite, VPN, NDA ou credencial fornecida pelo time")
	}

	if m, ok := friccaoImpede[c.Friccao]; ok {
		a.Motivos = append(a.Motivos, m)
	}
	if c.Friccao == "" {
		a.Pendencias = append(a.Pendencias, "fricção do cadastro não verificada (captcha? telefone? cartão?)")
	}

	if c.Wildcard != nil && !*c.Wildcard {
		n := "escopo sem wildcard: lista de nomes exatos"
		if c.AssetsInScope != nil {
			n = fmt.Sprintf("escopo sem wildcard: %d nomes exatos — enumerar subdomínio não gera alvo novo", *c.AssetsInScope)
		}
		a.Alertas = append(a.Alertas, n)
	}
	if c.ProibeAutomacao != nil && *c.ProibeAutomacao {
		a.Alertas = append(a.Alertas, "política proíbe scanner automatizado: tudo manual pelo navegador")
	}
	if c.SafeHarbor != nil && !*c.SafeHarbor {
		a.Alertas = append(a.Alertas, "sem safe harbor declarado")
	}
	if c.Friccao == "captcha" {
		a.Alertas = append(a.Alertas, "cadastro com captcha: cada conta de teste custa uma interrupção do usuário")
	}
	if c.Relatorios90d != nil && *c.Relatorios90d > 300 {
		a.Alertas = append(a.Alertas, fmt.Sprintf("%d relatórios em 90 dias: duplicata é o risco principal", *c.Relatorios90d))
	}

	add := func(pts float64, rotulo string) {
		a.Score += pts
		a.Detalhe = append(a.Detalhe, fmt.Sprintf("%s %.1f", rotulo, pts))
	}

	if c.Relatorios90d != nil {
		add(notaRelatorios(*c.Relatorios90d), fmt.Sprintf("relatórios/90d=%d", *c.Relatorios90d))
	} else {
		a.Pendencias = append(a.Pendencias, `"Reports received | 90 days" não lido (o card da vitrine mostra RESOLVIDOS, não recebidos)`)
	}
	if c.IdadeDias != nil {
		add(notaIdade(*c.IdadeDias), fmt.Sprintf("idade=%dd", *c.IdadeDias))
	} else {
		a.Pendencias = append(a.Pendencias, "data de lançamento do programa não lida")
	}
	if c.BountyMin != nil && *c.BountyMin >= 1 {
		add(notaBounty(*c.BountyMin), fmt.Sprintf("Low=US$%.0f", *c.BountyMin))
	}
	if c.Wildcard != nil && *c.Wildcard {
		add(7, "wildcard")
	}
	if p, ok := friccaoPeso[c.Friccao]; ok && p > 0 {
		add(p, "cadastro="+c.Friccao)
	}
	if c.SafeHarbor != nil && *c.SafeHarbor {
		add(2, "safe-harbor")
	}
	if c.RespostaDias != nil {
		add(notaResposta(*c.RespostaDias), fmt.Sprintf("resposta=%.0fd", *c.RespostaDias))
		if *c.RespostaDias > 14 {
			a.Alertas = append(a.Alertas, fmt.Sprintf("resposta média de %.0f dias: relatório fica parado na fila", *c.RespostaDias))
		}
	} else {
		a.Pendencias = append(a.Pendencias, "tempo de resposta do time não lido (regra 2: preferir quem responde rápido)")
	}
	if c.UltimoResolvido != nil {
		add(notaAtividade(*c.UltimoResolvido), fmt.Sprintf("últ.resolvido=%dd", *c.UltimoResolvido))
		if *c.UltimoResolvido > 90 {
			a.Alertas = append(a.Alertas, fmt.Sprintf("nenhum relatório resolvido há %d dias: programa possivelmente morto", *c.UltimoResolvido))
		}
	} else {
		a.Pendencias = append(a.Pendencias, "last_report_resolved_at não lido (fila pequena pode ser programa morto)")
	}
	a.Score = math.Round(a.Score*10) / 10

	switch {
	case len(a.Motivos) > 0:
		a.Status = stReprovado
	case len(a.Pendencias) > 0:
		a.Status = stPendente
	default:
		a.Status = stAprovado
	}
	return a
}

func notaRelatorios(r int) float64 {
	if r < 0 {
		return 0
	}
	return clamp(25*(1-math.Log10(1+float64(r))/math.Log10(1001)), 0, 25)
}

func notaIdade(d int) float64 {
	if d < 0 {
		return 0
	}
	if d <= 30 {
		return 20
	}
	return clamp(20*(1-float64(d-30)/335), 0, 20)
}

func notaBounty(min float64) float64 {
	if min < 1 {
		return 0
	}
	return clamp(20*(1-math.Log(min)/math.Log(500)), 0, 20)
}

func notaResposta(dias float64) float64 {
	switch {
	case dias <= 1:
		return 15
	case dias <= 3:
		return 13
	case dias <= 7:
		return 9
	case dias <= 14:
		return 5
	case dias <= 30:
		return 2
	}
	return 0
}

func notaAtividade(dias int) float64 {
	switch {
	case dias < 0:
		return 0
	case dias <= 7:
		return 5
	case dias <= 30:
		return 4
	case dias <= 60:
		return 2
	case dias <= 90:
		return 1
	}
	return 0
}

func clamp(v, lo, hi float64) float64 { return math.Max(lo, math.Min(hi, v)) }

const exemplo = `[
  {
    "handle": "exemplo_novo",
    "nome": "Exemplo SaaS",
    "url": "https://hackerone.com/exemplo_novo",
    "bounty_min": 25,
    "bounty_max": 1000,
    "relatorios_90d": 12,
    "idade_dias": 21,
    "cadastro_gratis": true,
    "servico_gratis": true,
    "exige_convite": false,
    "superficie_web": true,
    "friccao_cadastro": "nenhuma",
    "escopo_wildcard": true,
    "assets_in_scope": 3,
    "safe_harbor": true,
    "proibe_automacao": false,
    "resposta_dias": 2,
    "dias_ultimo_resolvido": 9
  }
]`

func uso() {
	fmt.Fprintf(os.Stderr, `%s v%s — ranqueia programas de bug bounty pelos critérios do modo bounty.

Lê candidatos em JSON (array), aplica os filtros duros e ordena o que sobrou.
Não faz requisição nenhuma: o catálogo do HackerOne é lido pelo navegador MCP e
despejado aqui. Campo ausente = desconhecido = pendência, nunca zero inventado.

FILTROS DUROS (reprova em um, está fora)
  bounty_min >= 1 (paga dinheiro em Low) · cadastro_gratis · servico_gratis
  · !exige_convite · superficie_web · fricção que não exija cartão/documento/telefone
    estrangeiro · programa ainda não trabalhado (regra 19: pasta em bounty/)

RANQUEAMENTO (100 pontos)
  25 poucos relatórios em 90 dias · 20 programa novo · 20 tabela de bounty BAIXA
  15 resposta rápida do time · 7 wildcard · 6 cadastro sem fricção · 5 fila viva
   (último relatório resolvido) · 2 safe harbor

FLAGS
  -in <arquivo>   JSON de entrada (padrão: stdin)
  -dir <caminho>  diretório bounty/: cada subpasta vira handle já trabalhado (regra 19)
  -excluir <l>    handles já trabalhados, separados por vírgula
  -todos          mostra também os reprovados
  -json           NDJSON no stdout (contrato de EVENTOS.md)
  -exemplo        imprime um JSON de entrada de exemplo e sai
  -h              esta ajuda

EXEMPLOS
  %s -exemplo > candidatos.json
  %s -in candidatos.json -dir ./bounty
  %s -in candidatos.json -excluir notion,kong -todos
  cat candidatos.json | %s -dir ./bounty -json | tee logs/01-h1pick.ndjson
`, ferramenta, versao, ferramenta, ferramenta, ferramenta, ferramenta)
}

func main() {
	fs := flag.NewFlagSet(ferramenta, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = uso
	in := fs.String("in", "", "arquivo JSON de entrada (padrão: stdin)")
	dir := fs.String("dir", "", "diretório bounty/: cada subpasta é um handle já trabalhado")
	excluir := fs.String("excluir", "", "handles já trabalhados, separados por vírgula")
	todos := fs.Bool("todos", false, "mostra também os reprovados")
	jsonOut := fs.Bool("json", false, "saída NDJSON")
	verExemplo := fs.Bool("exemplo", false, "imprime JSON de entrada de exemplo")
	ajuda := fs.Bool("h", false, "ajuda")

	if err := fs.Parse(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n\n", ferramenta, err)
		uso()
		os.Exit(2)
	}
	if *ajuda {
		uso()
		return
	}
	if *verExemplo {
		fmt.Println(exemplo)
		return
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "%s: argumento inesperado %q (a entrada vem por -in ou stdin)\n\n", ferramenta, fs.Arg(0))
		uso()
		os.Exit(2)
	}

	inicio := time.Now()
	emiteBegin(*jsonOut, inicio)

	dados, err := leEntrada(*in)
	if err != nil {
		falha(*jsonOut, inicio, err)
	}
	var cands []candidato
	if err := json.Unmarshal(dados, &cands); err != nil {
		falha(*jsonOut, inicio, fmt.Errorf("JSON inválido: %v (use -exemplo para ver o formato)", err))
	}
	if len(cands) == 0 {
		falha(*jsonOut, inicio, fmt.Errorf("nenhum candidato na entrada"))
	}

	trabalhados, err := handlesTrabalhados(*dir, *excluir)
	if err != nil {
		falha(*jsonOut, inicio, err)
	}

	res := make([]avaliacao, 0, len(cands))
	for _, c := range cands {
		if strings.TrimSpace(c.Handle) == "" {
			falha(*jsonOut, inicio, fmt.Errorf("candidato sem campo \"handle\""))
		}
		if trabalhados[strings.ToLower(strings.TrimSpace(c.Handle))] {
			sim := true
			c.JaTrabalhado = &sim
		}
		res = append(res, avalia(c))
	}
	ordena(res)
	pos := 0
	for i := range res {
		if res[i].Status != stReprovado {
			pos++
			res[i].Posicao = pos
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		n := 0
		for _, a := range res {
			if a.Status == stReprovado && !*todos {
				continue
			}
			_ = enc.Encode(a)
			n++
		}
		emiteEnd(true, n, inicio, nil)
		return
	}
	imprime(res, *todos)
}

func handlesTrabalhados(dir, excluir string) (map[string]bool, error) {
	set := map[string]bool{}
	for _, h := range strings.Split(excluir, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			set[h] = true
		}
	}
	if strings.TrimSpace(dir) == "" {
		return set, nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("-dir %q: %v", dir, err)
	}
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		set[strings.ToLower(e.Name())] = true
	}
	return set, nil
}

func ordena(res []avaliacao) {
	rank := map[string]int{stAprovado: 0, stPendente: 1, stReprovado: 2}
	sort.SliceStable(res, func(i, j int) bool {
		if rank[res[i].Status] != rank[res[j].Status] {
			return rank[res[i].Status] < rank[res[j].Status]
		}
		if res[i].Score != res[j].Score {
			return res[i].Score > res[j].Score
		}
		return res[i].Handle < res[j].Handle
	})
}

func leEntrada(caminho string) ([]byte, error) {
	if caminho == "" || caminho == "-" {
		st, _ := os.Stdin.Stat()
		if st != nil && st.Mode()&os.ModeCharDevice != 0 {
			return nil, fmt.Errorf("sem entrada: use -in <arquivo> ou mande o JSON pelo stdin")
		}
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(caminho)
}

func imprime(res []avaliacao, todos bool) {
	fmt.Printf("%-4s %-24s %6s  %-9s %s\n", "#", "handle", "nota", "status", "resumo")
	fmt.Println(strings.Repeat("-", 96))
	for _, a := range res {
		if a.Status == stReprovado && !todos {
			continue
		}
		p := "-"
		if a.Posicao > 0 {
			p = fmt.Sprintf("%d", a.Posicao)
		}
		resumo := strings.Join(a.Detalhe, " · ")
		if a.Status == stReprovado {
			resumo = a.Motivos[0]
		}
		fmt.Printf("%-4s %-24s %6.1f  %-9s %s\n", p, a.Handle, a.Score, a.Status, resumo)
		for _, m := range a.Motivos[min(len(a.Motivos), 1):] {
			fmt.Printf("     %-24s %6s  %-9s %s\n", "", "", "", "reprova: "+m)
		}
		for _, m := range a.Pendencias {
			fmt.Printf("     %-24s %6s  %-9s %s\n", "", "", "", "verificar: "+m)
		}
		for _, m := range a.Alertas {
			fmt.Printf("     %-24s %6s  %-9s %s\n", "", "", "", "atenção: "+m)
		}
	}
	fmt.Println()
	fmt.Println("nota alta = pouca concorrência (poucos relatórios, programa novo, bounty baixo).")
	fmt.Println("pendente = falta verificar algo na página do programa antes de decidir.")
	if !todos {
		n := 0
		for _, a := range res {
			if a.Status == stReprovado {
				n++
			}
		}
		if n > 0 {
			fmt.Printf("%d reprovado(s) omitido(s) — use -todos para ver o motivo de cada um.\n", n)
		}
	}
}

func emiteBegin(on bool, inicio time.Time) {
	if !on {
		return
	}
	linha(map[string]any{
		"kind": "begin", "tool": ferramenta, "v": 1,
		"argv": os.Args[1:], "start": inicio.UTC().Format(time.RFC3339),
	})
}

func emiteEnd(ok bool, count int, inicio time.Time, err error) {
	m := map[string]any{
		"kind": "end", "tool": ferramenta, "ok": ok, "count": count,
		"dur_ms": time.Since(inicio).Milliseconds(),
	}
	if err != nil {
		m["err"] = err.Error()
	}
	linha(m)
}

func linha(m map[string]any) {
	b, _ := json.Marshal(m)
	fmt.Println(string(b))
}

func falha(jsonOut bool, inicio time.Time, err error) {
	if jsonOut {
		emiteEnd(false, 0, inicio, err)
	} else {
		fmt.Fprintf(os.Stderr, "%s: %v\n", ferramenta, err)
	}
	os.Exit(1)
}
