package main

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

type Analista struct {
	cfg       *Config
	cli       *Cliente
	trilhos   *Trilhos
	catalogo  []string
	tarefaCfg Tarefa
	saida     *Saida

	instrucao string

	memoria []Lembrete

	grav *Gravador

	respostas []ParRespondido
}

func NovoAnalista(cfg *Config, trilhos *Trilhos, catalogo []string, saida *Saida) (*Analista, error) {
	cli, err := NovoCliente(cfg)
	if err != nil {
		return nil, err
	}
	cli.ComAviso(func(msg string) { saida.Log(msg, "aviso") })
	return &Analista{cfg: cfg, cli: cli, trilhos: trilhos, catalogo: catalogo, saida: saida}, nil
}

func (a *Analista) ComInstrucao(t string) *Analista {
	a.instrucao = strings.TrimSpace(t)
	return a
}

func (a *Analista) ComGravador(g *Gravador) *Analista {
	a.grav = g
	return a
}

func comoJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("null")
	}
	return b
}

func (a *Analista) ComRespostas(r []ParRespondido) *Analista {
	var vivas []ParRespondido
	for _, p := range r {
		p.Pergunta = strings.TrimSpace(p.Pergunta)
		p.Resposta = strings.TrimSpace(p.Resposta)
		if p.Pergunta == "" || p.Resposta == "" {
			continue
		}
		vivas = append(vivas, p)
	}
	a.respostas = vivas
	return a
}

func (a *Analista) ferramentas() []string { return a.trilhos.Ferramentas() }

type Proximo struct {
	Ferramenta string   `json:"ferramenta"`
	Args       []string `json:"args"`
	Porque     string   `json:"porque"`
	Recusado   string   `json:"recusado,omitempty"`
}

type Veredito struct {
	Status           string    `json:"status"`
	Confianca        float64   `json:"confianca"`
	Porque           string    `json:"porque"`
	Impacto          string    `json:"impacto"`
	SevSugerida      string    `json:"sev_sugerida"`
	CWE              string    `json:"cwe"`
	CVSS             string    `json:"cvss"`
	Faltam           []string  `json:"faltam"`
	ControleNegativo string    `json:"controle_negativo"`
	Proximos         []Proximo `json:"proximos"`

	Segredo *Segredo `json:"segredo,omitempty"`
}

type Segredo struct {
	Onde     string `json:"onde"`
	OQueAbre string `json:"o_que_abre"`
	Validado string `json:"validado"`
}

var statusValidos = map[string]bool{
	"confirmado": true, "provavel": true, "duvidoso": true, "falso-positivo": true,
}

var sevValidas = map[string]bool{
	"info": true, "low": true, "med": true, "high": true, "crit": true,
}

var validacoesValidas = map[string]bool{
	"validado": true, "nao-validado": true, "nao-verificavel": true,
}

var forcaStatus = map[string]int{
	"falso-positivo": 0, "duvidoso": 1, "provavel": 2, "confirmado": 3,
}

var forcaSev = map[string]int{
	"": 0, "info": 1, "low": 2, "med": 3, "high": 4, "crit": 5,
}

const tetoSevSemMedicao = "low"

const tetoSevCredencialVazada = "high"

func (a *Analista) Validar(ctx context.Context, achado, contexto string) (*Veredito, error) {
	a.tarefaCfg = a.cfg.Tarefas["validar"]
	if a.tarefaCfg.Desligada {
		return nil, fmt.Errorf("tarefa `validar` desligada no config")
	}
	res, err := a.cli.PerguntarRota(ctx, "validar", "validar", a.personalidade(), a.promptValidar(achado, contexto), sevMaxima(achado))
	if err != nil {
		return nil, err
	}
	var v Veredito
	if err := decodificar(res.Texto, &v); err != nil {
		return nil, err
	}
	a.conferirVeredito(&v, achado)
	a.saida.Veredito(&v, res)
	a.grav.Gravar(Chamada{
		Tarefa: "validar", Entrada: achado, Contexto: contexto,
		RespostaCrua: res.Texto, Decidido: comoJSON(v),
		Backend: res.Backend, Modelo: res.Modelo, DurMS: res.DurMS,
	})
	return &v, nil
}

func (a *Analista) conferirVeredito(v *Veredito, achado string) {
	if !statusValidos[v.Status] {
		v.Porque = fmt.Sprintf("[status %q não é do vocabulário; rebaixado] %s", v.Status, v.Porque)
		v.Status = "duvidoso"
		v.Confianca = 0
	}
	if !sevValidas[v.SevSugerida] {
		v.SevSugerida = ""
	}
	if v.Confianca < 0 || v.Confianca > 1 {
		v.Confianca = 0
	}
	a.tetoDoSegredo(v, achado)
	v.Proximos = a.filtrarProximos(v.Proximos)
}

func (a *Analista) tetoDoSegredo(v *Veredito, achado string) {
	if v.Segredo == nil && !ehAchadoDeSegredo(achado) {
		return
	}
	val := ""
	if v.Segredo != nil {
		val = strings.ToLower(strings.TrimSpace(v.Segredo.Validado))
	}
	if !validacoesValidas[val] {
		val = "nao-validado"
	}
	incompleto := val == "validado" && !segredoTemOsTresCampos(v.Segredo)
	if incompleto {
		val = "nao-validado"
	}
	if v.Segredo != nil {
		v.Segredo.Validado = val
	}
	if val == "validado" || medicaoJaNosDados(achado) || provaDaFerramentaEmissora(achado) {
		return
	}
	if ehCredencialSecretaPorDesenho(achado) {
		tetoDaCredencialVazada(v)
		return
	}
	tetoStatus, motivo := "duvidoso", "segredo não validado"
	if val == "nao-verificavel" {
		tetoStatus, motivo = "provavel", "segredo não verificável daqui"
	}
	if incompleto {
		motivo = `segredo dito validado sem "onde" e "o que abre": tratado como não validado`
	}
	var mudou []string
	if forcaSev[v.SevSugerida] > forcaSev[tetoSevSemMedicao] {
		mudou = append(mudou, fmt.Sprintf("severidade %s→%s", v.SevSugerida, tetoSevSemMedicao))
		v.SevSugerida = tetoSevSemMedicao
	}
	if forcaStatus[v.Status] > forcaStatus[tetoStatus] {
		mudou = append(mudou, fmt.Sprintf("status %s→%s", v.Status, tetoStatus))
		v.Status = tetoStatus
	}
	if len(mudou) == 0 && !incompleto {
		return
	}
	nota := motivo
	if len(mudou) > 0 {
		nota = motivo + ": " + strings.Join(mudou, ", ")
	}
	v.Porque = fmt.Sprintf("[%s] %s", nota, v.Porque)
}

func tetoDaCredencialVazada(v *Veredito) {
	if forcaSev[v.SevSugerida] <= forcaSev[tetoSevCredencialVazada] {
		return
	}
	v.Porque = fmt.Sprintf("[credencial secreta vazada sem medição de impacto: severidade %s→%s] %s",
		v.SevSugerida, tetoSevCredencialVazada, v.Porque)
	v.SevSugerida = tetoSevCredencialVazada
}

func segredoTemOsTresCampos(s *Segredo) bool {
	return s != nil && campoMedido(s.Onde) && campoMedido(s.OQueAbre)
}

var placeholdersDeCampo = map[string]bool{
	"-": true, "--": true, "---": true, "...": true, "…": true, "?": true,
	"??": true, "n/a": true, "na": true, "n.a": true, "nd": true, "n/d": true,
	"nd/na": true, "tbd": true, "todo": true, "xxx": true, "none": true,
	"null": true, "nil": true, "vazio": true, "(vazio)": true,
	"unknown": true, "desconhecido": true, "desconhecida": true,
	"nao sei": true, "não sei": true, "nao sei ainda": true,
	"não sei ainda": true, "nao informado": true, "não informado": true,
	"no bundle": true, "no bundle js": true, "no bundle.js": true,
	"bundle": true, "idem": true, "ver acima": true, "a ver": true,
	"a definir": true, "sem info": true, "sem informacao": true,
	"sem informação": true,
}

const aparasDePlaceholder = " .!?-–—…:;"

func campoMedido(s string) bool {
	t := strings.Trim(strings.ToLower(strings.TrimSpace(s)), aparasDePlaceholder)
	if len([]rune(t)) < 3 || placeholdersDeCampo[t] {
		return false
	}
	if repeticaoDeUmaRuna(t) {
		return false
	}
	return temLetraOuDigito(t)
}

func repeticaoDeUmaRuna(t string) bool {
	r := []rune(t)
	for _, c := range r[1:] {
		if c != r[0] {
			return false
		}
	}
	return len(r) > 0
}

func temLetraOuDigito(t string) bool {
	for _, c := range t {
		if unicode.IsLetter(c) || unicode.IsDigit(c) {
			return true
		}
	}
	return false
}

var camposDeValorDoSegredo = []string{"secret", "password", "valor", "value", "plain", "chave"}

type achadoEstrutural struct {
	kind     string
	ftype    string
	veredito string
	valid    bool
	valores  []string
}

func lerAchadoEstrutural(achado string) (achadoEstrutural, bool) {
	var m map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(achado)), &m) != nil {
		return achadoEstrutural{}, false
	}
	e := achadoEstrutural{
		kind:     textoDoCampo(m["kind"]),
		ftype:    textoDoCampo(m["ftype"]),
		veredito: textoDoCampo(m["veredito"]),
	}
	if b, ok := m["valid"].(bool); ok {
		e.valid = b
	}
	for _, c := range camposDeValorDoSegredo {
		if s := textoDoCampo(m[c]); s != "" {
			e.valores = append(e.valores, s)
		}
	}
	return e, true
}

func textoDoCampo(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

var ftypesDeCredencialSecreta = []string{
	"supabase-service-role", "jwt-segredo-fraco", "login-fraco",
	"credencial-fraca", "mysql-sem-senha",
	"lfi-chave-privada", "lfi-credencial", "git-segredo-historico",
	"svn-segredo", "segredo-em-resposta-api", "segredo-vazado",
}

func ftypeDeCredencialSecreta(ftype string) bool {
	f := strings.ToLower(strings.TrimSpace(ftype))
	if f == "" {
		return false
	}
	for _, ft := range ftypesDeCredencialSecreta {
		if strings.Contains(f, ft) {
			return true
		}
	}
	return false
}

var reCredencialAWS = regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)

var marcasDeValorSecreto = []string{
	"service_role",
	"sk_live_", "rk_live_",
	"sb_secret_",
	"private key-----",
	"ghp_", "gho_", "ghu_", "ghs_", "github_pat_",
	"glpat-",
	"xoxb-", "xoxp-", "xoxs-",
	"shpat_", "dop_v1_", "sk-ant-api03-",
}

var literaisDeDocumentacao = []string{
	"AKIAIOSFODNN7EXAMPLE",
	"ASIAIOSFODNN7EXAMPLE",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	"AIzaSyDdVgKwhZl0sTTTTTTTTTTTTTTTTTTTTT",
	"sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc",
	"xoxb-" + "000000000000-000000000000-000000000000000000000000",
}

func ehLiteralDeDocumentacao(v string) bool {
	for _, lit := range literaisDeDocumentacao {
		if strings.Contains(v, lit) {
			return true
		}
	}
	return false
}

func valorSecretoPorFormato(valores []string) bool {
	for _, v := range valores {
		if v == "" || ehLiteralDeDocumentacao(v) {
			continue
		}
		for _, k := range reCredencialAWS.FindAllString(v, -1) {
			if !strings.Contains(strings.ToUpper(k), "EXAMPLE") {
				return true
			}
		}
		baixo := strings.ToLower(v)
		for _, marca := range marcasDeValorSecreto {
			if strings.Contains(baixo, marca) {
				return true
			}
		}
	}
	return false
}

func ehCredencialSecretaPorDesenho(achado string) bool {
	e, ok := lerAchadoEstrutural(achado)
	if !ok {
		return false
	}
	if strings.EqualFold(e.kind, "cred") {
		return true
	}
	if ftypeDeCredencialSecreta(e.ftype) {
		return true
	}
	return valorSecretoPorFormato(e.valores)
}

func provaDaFerramentaEmissora(achado string) bool {
	e, ok := lerAchadoEstrutural(achado)
	if !ok {
		return false
	}
	return ftypeDeCredencialSecreta(e.ftype)
}

func medicaoJaNosDados(achado string) bool {
	e, ok := lerAchadoEstrutural(achado)
	if !ok {
		return false
	}
	if e.valid {
		return true
	}
	return strings.EqualFold(e.veredito, "viva")
}

var marcasDeSegredo = []string{
	"segredo", "credencial", "chave-privada", "senha", "service-role",
	"api-key", "apikey", "login-fraco", "supabase-exposto",
}

func ehAchadoDeSegredo(achado string) bool {
	var m struct {
		Kind  string `json:"kind"`
		FType string `json:"ftype"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(achado)), &m) != nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(m.Kind), "cred") {
		return true
	}
	f := strings.ToLower(m.FType)
	for _, marca := range marcasDeSegredo {
		if strings.Contains(f, marca) {
			return true
		}
	}
	return false
}

type Acao struct {
	Ferramenta string   `json:"ferramenta"`
	Args       []string `json:"args"`
	Alvo       string   `json:"alvo"`
	Porque     string   `json:"porque"`
	Espera     string   `json:"espera"`
	Prioridade int      `json:"prioridade"`
	Recusado   string   `json:"recusado,omitempty"`
}

type PedidoOrcamento struct {
	Pedir  string `json:"pedir"`
	Porque string `json:"porque"`
}

type Veto struct {
	Alvo       string `json:"alvo"`
	Regra      string `json:"regra"`
	Ferramenta string `json:"ferramenta"`
	Porque     string `json:"porque"`
}

type Escolha struct {
	Acoes     []Acao            `json:"acoes"`
	Vetos     []Veto            `json:"vetar"`
	Perguntas []Pergunta        `json:"perguntas"`
	Faltas    []FaltaFerramenta `json:"falta"`
	Wordlists []Wordlist        `json:"wordlists"`
	Trocas    []TrocaWordlist   `json:"trocar_wordlist"`
	Orcamento *PedidoOrcamento  `json:"orcamento"`
	PorqueNao []struct {
		Ferramenta string `json:"ferramenta"`
		Porque     string `json:"porque"`
	} `json:"porque_nao"`
}

const maxVetosPorConsulta = 3

func (a *Analista) vetosValidos(in []Veto) []Veto {
	var out []Veto
	for _, v := range in {
		v.Alvo = strings.TrimSpace(v.Alvo)
		v.Regra = strings.TrimSpace(v.Regra)
		v.Ferramenta = strings.TrimSpace(v.Ferramenta)
		v.Porque = strings.TrimSpace(v.Porque)
		if v.Alvo == "" && v.Regra == "" && v.Ferramenta == "" {
			a.saida.Recusa("(veto)", nil, "veto sem alvo, regra nem ferramenta — pararia a corrida inteira")
			continue
		}
		if v.Porque == "" {
			a.saida.Recusa("(veto)", nil, "veto sem motivo — a trilha precisa dizer o que deixou de ser feito e por quê")
			continue
		}
		if len(out) >= maxVetosPorConsulta {
			a.saida.Recusa("(veto)", nil, fmt.Sprintf("mais de %d vetos numa consulta só — o excedente foi descartado", maxVetosPorConsulta))
			break
		}
		out = append(out, v)
	}
	return out
}

func (a *Analista) Escolher(ctx context.Context, estado, jaFeito string) (*Escolha, error) {
	a.tarefaCfg = a.cfg.Tarefas["escolher"]
	if a.tarefaCfg.Desligada {
		return nil, fmt.Errorf("tarefa `escolher` desligada no config")
	}
	res, err := a.cli.Perguntar(ctx, "escolher", a.personalidade(), a.promptEscolher(estado, jaFeito))
	if err != nil {
		return nil, err
	}
	var e Escolha
	if err := decodificar(res.Texto, &e); err != nil {
		return nil, err
	}
	a.conferirEscolha(&e)
	a.saida.Escolha(&e, res)
	a.grav.Gravar(Chamada{
		Tarefa: "escolher", Entrada: estado, Contexto: jaFeito,
		RespostaCrua: res.Texto, Decidido: comoJSON(e),
		Backend: res.Backend, Modelo: res.Modelo, DurMS: res.DurMS,
	})
	return &e, nil
}

func (a *Analista) conferirEscolha(e *Escolha) {
	var mantidas []Acao
	for _, ac := range e.Acoes {
		args, motivo := a.trilhos.Conferir(ac.Ferramenta, ac.Args)
		if motivo != "" {
			ac.Recusado = motivo
			a.saida.Recusa(ac.Ferramenta, ac.Args, motivo)
			continue
		}
		ac.Args = args
		mantidas = append(mantidas, ac)
	}
	e.Acoes = mantidas
	e.Vetos = a.vetosValidos(e.Vetos)
	e.Perguntas = a.perguntasValidas(e.Perguntas)
	e.Faltas = a.faltasValidas(e.Faltas)
	e.Wordlists = a.wordlistsValidas(e.Wordlists)
	e.Trocas = a.trocasValidas(e.Trocas)
}

type Teste struct {
	Titulo           string   `json:"titulo"`
	Hipotese         string   `json:"hipotese"`
	Classe           string   `json:"classe"`
	Como             string   `json:"como"`
	Comando          []string `json:"comando"`
	Manual           string   `json:"manual"`
	ConfirmaSe       string   `json:"confirma_se"`
	ControleNegativo string   `json:"controle_negativo"`
	Risco            string   `json:"risco"`
	Recusado         string   `json:"recusado,omitempty"`
}

type Proposta struct {
	Testes []Teste `json:"testes"`
}

func (a *Analista) Propor(ctx context.Context, achado, contexto string) (*Proposta, error) {
	a.tarefaCfg = a.cfg.Tarefas["propor"]
	if a.tarefaCfg.Desligada {
		return nil, fmt.Errorf("tarefa `propor` desligada no config")
	}
	res, err := a.cli.Perguntar(ctx, "propor", a.personalidade(), a.promptPropor(achado, contexto))
	if err != nil {
		return nil, err
	}
	var p Proposta
	if err := decodificar(res.Texto, &p); err != nil {
		return nil, err
	}
	p.Testes = a.testesValidos(p.Testes)
	a.saida.Proposta(&p, res)
	a.grav.Gravar(Chamada{
		Tarefa: "propor", Entrada: achado, Contexto: contexto,
		RespostaCrua: res.Texto, Decidido: comoJSON(p),
		Backend: res.Backend, Modelo: res.Modelo, DurMS: res.DurMS,
	})
	return &p, nil
}

func (a *Analista) testesValidos(testes []Teste) []Teste {
	for i := range testes {
		t := &testes[i]
		if len(t.Comando) == 0 {
			continue
		}
		nome, pedidos := t.Comando[0], t.Comando[1:]
		args, motivo := a.trilhos.Conferir(nome, pedidos)
		if motivo != "" {
			t.Recusado = motivo
			t.Manual = strings.TrimSpace(t.Manual + "\n(comando automático recusado: " + motivo + ")")
			t.Comando = nil
			a.saida.Recusa(nome, pedidos, motivo)
			continue
		}
		t.Comando = append([]string{nome}, args...)
	}
	return testes
}

func (a *Analista) filtrarProximos(in []Proximo) []Proximo {
	var out []Proximo
	for _, p := range in {
		args, motivo := a.trilhos.Conferir(p.Ferramenta, p.Args)
		if motivo != "" {
			p.Recusado = motivo
			a.saida.Recusa(p.Ferramenta, p.Args, motivo)
			out = append(out, Proximo{Ferramenta: p.Ferramenta, Porque: p.Porque, Recusado: motivo})
			continue
		}
		p.Args = args
		out = append(out, p)
	}
	return out
}

func decodificar(texto string, destino any) error {
	t := strings.TrimSpace(texto)
	if t == "" {
		return fmt.Errorf("a IA respondeu vazio")
	}
	if i := strings.Index(t, "```"); i >= 0 {
		resto := t[i+3:]
		if j := strings.IndexByte(resto, '\n'); j >= 0 {
			resto = resto[j+1:]
		}
		if k := strings.Index(resto, "```"); k >= 0 {
			resto = resto[:k]
		}
		t = strings.TrimSpace(resto)
	}
	if i := strings.IndexByte(t, '{'); i > 0 {
		t = t[i:]
	}
	if j := strings.LastIndexByte(t, '}'); j >= 0 && j < len(t)-1 {
		t = t[:j+1]
	}
	if err := json.Unmarshal([]byte(t), destino); err != nil {
		return fmt.Errorf("a IA não devolveu JSON válido (%w); veio: %s", err, primeirasLinhas(texto, 4))
	}
	return nil
}

type Documento struct {
	Meta   map[string]any   `json:"meta"`
	Secoes []map[string]any `json:"secoes"`
}

func (a *Analista) Relatorio(ctx context.Context, fatos, trilha, meta string) (*Documento, error) {
	a.tarefaCfg = a.cfg.Tarefas["relatorio"]
	if a.tarefaCfg.Desligada {
		return nil, fmt.Errorf("tarefa `relatorio` desligada no config")
	}
	res, err := a.cli.Perguntar(ctx, "relatorio", a.personalidade(), a.promptRelatorio(fatos, trilha, meta))
	if err != nil {
		return nil, err
	}
	var d Documento
	if err := decodificar(res.Texto, &d); err != nil {
		return nil, err
	}
	if len(d.Secoes) == 0 {
		return nil, fmt.Errorf("a IA devolveu um documento sem seções")
	}
	a.saida.Documento(&d, res)
	return &d, nil
}
