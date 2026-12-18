package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const ajuda = `deteccao — gera o pacote de detecção a partir da trilha de uma corrida

  deteccao <motor-resultado.json> [opções]
  deteccao -conferir <raiz do programas/>

opções
  -out <pasta>      onde escrever (padrão: <pasta da corrida>/deteccao)
  -cliente <nome>   nome que vai no cabeçalho dos arquivos e no evento MISP
  -origem <ip>      o IP de onde o teste saiu. Ele é o indicador mais útil do
                    pacote e o único que o motor não tem como saber: informe-o
                    e ele entra na lista; omita e a lista diz que falta
  -janela <texto>   a janela autorizada, como ela está no contrato
                    (ex.: "2026-11-17 09:00 a 18:00 BRT")
  -conferir <raiz>  volta ao fonte do arsenal e checa se o catálogo ainda é
                    verdade. Não gera nada. Sai com 1 se algo divergiu

o que sai
  <out>/README.md                   o que é, como carregar, e o que NÃO é
  <out>/sigma/*.yml                 regras para o SIEM
  <out>/suricata/arsenal.rules      regras para o sensor de rede
  <out>/attack/navigator-layer.json camada do MITRE ATT&CK Navigator
  <out>/ioc/indicadores.csv         indicadores, um por linha
  <out>/ioc/misp-event.json         os mesmos, em evento MISP
  <out>/cobertura.json              o que a corrida fez x o que o pacote cobre
`

type opcoes struct {
	resultado string
	out       string
	cliente   string
	origem    string
	janela    string
	conferir  string
}

func main() {
	o, err := parse(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "deteccao: %v\n\n%s", err, ajuda)
		os.Exit(2)
	}
	if o.conferir != "" {
		os.Exit(conferirCatalogo(o.conferir, os.Stdout))
	}
	if err := gerar(o); err != nil {
		fmt.Fprintf(os.Stderr, "deteccao: %v\n", err)
		os.Exit(1)
	}
}

func parse(argv []string) (*opcoes, error) {
	o := &opcoes{}
	prox := func(i *int, nome string) (string, error) {
		*i++
		if *i >= len(argv) {
			return "", fmt.Errorf("%s exige um valor", nome)
		}
		return argv[*i], nil
	}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		var err error
		switch {
		case a == "-h" || a == "--help" || a == "-ajuda":
			fmt.Print(ajuda)
			os.Exit(0)
		case a == "-out":
			o.out, err = prox(&i, a)
		case a == "-cliente":
			o.cliente, err = prox(&i, a)
		case a == "-origem":
			o.origem, err = prox(&i, a)
		case a == "-janela":
			o.janela, err = prox(&i, a)
		case a == "-conferir":
			o.conferir, err = prox(&i, a)
		case strings.HasPrefix(a, "-"):
			return nil, fmt.Errorf("opção %q desconhecida", a)
		default:
			if o.resultado != "" {
				return nil, fmt.Errorf("mais de um arquivo de corrida (%q e %q)", o.resultado, a)
			}
			o.resultado = a
		}
		if err != nil {
			return nil, err
		}
	}
	if o.conferir != "" {
		return o, nil
	}
	if o.resultado == "" {
		return nil, fmt.Errorf("falta o motor-resultado.json da corrida")
	}
	if o.out == "" {
		o.out = filepath.Join(filepath.Dir(o.resultado), "deteccao")
	}
	return o, nil
}

func gerar(o *opcoes) error {
	c, err := LerCorrida(o.resultado)
	if err != nil {
		return err
	}
	usos := c.Usos()

	var cobertos, naoCobertos []Uso
	var uas []uaComFonte
	var imitadores []uaComFonte
	var marcas []marcaComFonte
	var tecnicas []Tecnica
	familias := map[string]bool{}
	vistoUA, vistaMarca := map[string]bool{}, map[string]bool{}

	for _, u := range usos {
		a, ok := AssinaturaDe(u.Ferramenta)
		if !ok {
			naoCobertos = append(naoCobertos, u)
			continue
		}
		cobertos = append(cobertos, u)
		familias[a.Familia] = true
		tecnicas = append(tecnicas, a.Tecnicas...)
		for _, ua := range a.UA {
			if ua == "" || vistoUA[ua] {
				continue
			}
			vistoUA[ua] = true
			if a.UAImitaNavegador {
				imitadores = append(imitadores, uaComFonte{ua: ua, fonte: a.Fonte})
				continue
			}
			uas = append(uas, uaComFonte{ua: ua, fonte: a.Fonte})
		}
		for _, m := range a.Marcas {
			ch := m.Onde + "|" + m.Valor
			if vistaMarca[ch] || comRegraPropria[m.Valor] {
				continue
			}
			vistaMarca[ch] = true
			marcas = append(marcas, marcaComFonte{
				valor: m.Valor, onde: m.Onde, fonte: m.Fonte, nota: m.Nota, regex: m.Regex})
		}
	}
	sort.Slice(uas, func(i, j int) bool { return uas[i].ua < uas[j].ua })
	sort.Slice(imitadores, func(i, j int) bool { return imitadores[i].ua < imitadores[j].ua })
	sort.Slice(marcas, func(i, j int) bool {
		if marcas[i].onde != marcas[j].onde {
			return marcas[i].onde < marcas[j].onde
		}
		return marcas[i].valor < marcas[j].valor
	})

	if len(cobertos) == 0 {
		return fmt.Errorf("nenhuma das %d ferramenta(s) desta corrida tem assinatura no catálogo — "+
			"um pacote vazio pareceria dizer que a corrida não deixou rastro. Acrescente ao catalogo.go", len(usos))
	}

	reqMedidas, listasDesconhecidas := 0, 0
	for _, u := range cobertos {
		for _, w := range u.Wordlists {
			if n := LinhasDaWordlist(w); n > 0 {
				reqMedidas += n
			} else {
				listasDesconhecidas++
			}
		}
	}
	fuzzCompletou := c.FuzzTerminou()

	if err := os.MkdirAll(filepath.Join(o.out, "sigma"), 0o755); err != nil {
		return err
	}
	for _, d := range []string{"suricata", "attack", "ioc"} {
		if err := os.MkdirAll(filepath.Join(o.out, d), 0o755); err != nil {
			return err
		}
	}

	var escritos []string
	grava := func(rel, conteudo string) error {
		p := filepath.Join(o.out, rel)
		if err := os.WriteFile(p, []byte(conteudo), 0o644); err != nil {
			return err
		}
		escritos = append(escritos, rel)
		return nil
	}

	regras := []RegraSigma{SigmaDeUA(uas), SigmaDeMarcas(marcas)}
	if familias[FamFuzzConteudo] || familias[FamFuzzVhost] {
		regras = append(regras, SigmaDeFuzz(reqMedidas, fuzzCompletou))
	}
	if familias[FamBruteForce] {
		regras = append(regras, SigmaDeBrute())
	}
	if familias[FamSegredo] {
		for _, u := range cobertos {
			if u.Ferramenta == "gitdump" {
				regras = append(regras, SigmaDeGit())
				break
			}
		}
	}
	for _, r := range regras {
		if r.Arquivo == "" {
			continue
		}
		if err := grava(r.Arquivo, r.YAML); err != nil {
			return err
		}
	}

	if err := grava("suricata/arsenal.rules",
		Suricata(uas, marcas, familias[FamPortscan])); err != nil {
		return err
	}

	nomeLayer := "Pentest autorizado — técnicas exercidas"
	if o.cliente != "" {
		nomeLayer = "Pentest autorizado — " + o.cliente
	}
	layer := LayerATTACK(nomeLayer, tecnicas, fmt.Sprintf(
		"Técnicas exercidas na corrida de %s, derivadas das %d ação(ões) registradas em %s. "+
			"Score 100 = mapeamento de alta confiança; 50 = a revisar antes de entregar.",
		c.Inicio, len(c.Etapas), filepath.Base(c.Arquivo)))
	b, err := json.MarshalIndent(layer, "", "  ")
	if err != nil {
		return err
	}
	if err := grava("attack/navigator-layer.json", string(b)+"\n"); err != nil {
		return err
	}

	ind := Indicadores(uas, marcas, o.origem, cobertos)
	if err := grava("ioc/indicadores.csv", CSVDeIndicadores(ind)); err != nil {
		return err
	}
	ev, err := json.MarshalIndent(EventoMISP(ind, o.cliente, o.janela, c), "", "  ")
	if err != nil {
		return err
	}
	if err := grava("ioc/misp-event.json", string(ev)+"\n"); err != nil {
		return err
	}

	if err := grava("README.md", leiaMe(o, c, cobertos, naoCobertos, uas, imitadores, marcas,
		reqMedidas, listasDesconhecidas, fuzzCompletou)); err != nil {
		return err
	}

	cob := map[string]any{
		"gerado_em":              time.Now().Format(time.RFC3339),
		"corrida":                c.Arquivo,
		"corrida_inicio":         c.Inicio,
		"corrida_fim":            c.Fim,
		"acoes":                  len(c.Etapas),
		"ferramentas_usadas":     len(usos),
		"cobertas":               nomes(cobertos),
		"nao_cobertas":           nomes(naoCobertos),
		"familias":               chavesOrdenadas(familias),
		"etapas_sem_comando":     c.SemComando(),
		"dicionarios_entradas":   reqMedidas,
		"fuzz_terminou":          fuzzCompletou,
		"ua_que_imita_navegador": nomesDeUA(imitadores),
		"listas_nao_lidas":       listasDesconhecidas,
		"arquivos":               escritos,
	}
	cb, err := json.MarshalIndent(cob, "", "  ")
	if err != nil {
		return err
	}
	if err := grava("cobertura.json", string(cb)+"\n"); err != nil {
		return err
	}

	fmt.Printf("pacote de detecção em %s\n", o.out)
	fmt.Printf("  %d ferramenta(s) com assinatura, %d sem\n", len(cobertos), len(naoCobertos))
	fmt.Printf("  %d regra(s) Sigma, %d indicador(es)\n", len(regras)-vazias(regras), len(ind))
	if len(naoCobertos) > 0 {
		fmt.Printf("  sem assinatura no catálogo: %s\n", strings.Join(nomes(naoCobertos), ", "))
	}
	if o.origem == "" {
		fmt.Printf("  [!] sem -origem: o indicador mais útil do pacote (o IP de onde o teste saiu) ficou de fora\n")
	}
	if n := c.SemComando(); n > 0 {
		fmt.Printf("  [!] %d etapa(s) da corrida não executaram (ferramenta ausente): elas não deixaram rastro e não geraram regra\n", n)
	}
	return nil
}

var comRegraPropria = map[string]bool{"/.git/": true}

func vazias(rs []RegraSigma) int {
	n := 0
	for _, r := range rs {
		if r.Arquivo == "" {
			n++
		}
	}
	return n
}

func nomesDeUA(us []uaComFonte) []string {
	out := make([]string, 0, len(us))
	for _, u := range us {
		out = append(out, u.ua)
	}
	return out
}

func nomes(us []Uso) []string {
	out := make([]string, 0, len(us))
	for _, u := range us {
		out = append(out, u.Ferramenta)
	}
	return out
}

func chavesOrdenadas(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
