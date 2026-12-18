package main

import (
	"encoding/csv"
	"strings"
	"time"
)

type Indicador struct {
	Tipo   string
	Valor  string
	Onde   string
	Porque string
	Fonte  string
	ToIDS  bool
}

func Indicadores(uas []uaComFonte, marcas []marcaComFonte, origem string, usos []Uso) []Indicador {
	var out []Indicador
	if origem != "" {
		out = append(out, Indicador{
			Tipo: "ip-src", Valor: origem,
			Onde:   "qualquer log com IP de origem",
			Porque: "o endereço de onde o teste autorizado saiu; é o filtro que responde \"o que mais veio dali?\"",
			Fonte:  "informado por quem operou (-origem)",
			ToIDS:  false,
		})
	}
	for _, u := range uas {
		out = append(out, Indicador{
			Tipo: "user-agent", Valor: u.ua,
			Onde:   "log de servidor web, proxy, WAF",
			Porque: "User-Agent literal de uma ferramenta do arsenal",
			Fonte:  u.fonte,
			ToIDS:  false,
		})
	}
	for _, m := range marcas {
		if m.valor == "" {
			continue
		}
		onde := "URI e corpo da requisição"
		if m.onde == "resposta" {
			onde = "corpo da resposta"
		}
		bloqueavel := strings.Contains(m.valor, "13*37") ||
			strings.Contains(m.valor, "1234*5678") ||
			strings.Contains(m.valor, "${IFS}") ||
			strings.Contains(m.valor, "() { :; };")
		out = append(out, Indicador{
			Tipo: "pattern-in-traffic", Valor: m.valor,
			Onde: onde, Porque: primeira(m.nota, "cadeia que a sonda de injeção envia"),
			Fonte: m.fonte, ToIDS: bloqueavel,
		})
	}
	for _, u := range usos {
		for _, w := range u.Wordlists {
			n := LinhasDaWordlist(w)
			porque := "dicionário usado por " + u.Ferramenta
			if n > 0 {
				porque += ": " + itoa(n) + " entradas, que é o número de requisições que a varredura gerou"
			} else {
				porque += " (não legível nesta máquina: o volume não pôde ser medido)"
			}
			out = append(out, Indicador{
				Tipo: "other", Valor: w, Onde: "para calibrar o limiar de volume do seu SIEM",
				Porque: porque, Fonte: "argv da corrida", ToIDS: false,
			})
		}
	}
	return out
}

func CSVDeIndicadores(ind []Indicador) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"tipo", "valor", "onde_procurar", "por_que", "fonte", "pode_virar_bloqueio"})
	for _, i := range ind {
		bloq := "nao"
		if i.ToIDS {
			bloq = "sim"
		}
		_ = w.Write([]string{i.Tipo, i.Valor, i.Onde, i.Porque, i.Fonte, bloq})
	}
	w.Flush()
	return b.String()
}

func EventoMISP(ind []Indicador, cliente, janela string, c *Corrida) map[string]any {
	info := "Pentest autorizado — indicadores do arsenal utilizado"
	if cliente != "" {
		info = "Pentest autorizado em " + cliente + " — indicadores do arsenal utilizado"
	}
	var atributos []map[string]any
	for _, i := range ind {
		if i.Tipo == "other" {
			continue
		}
		atributos = append(atributos, map[string]any{
			"type":     i.Tipo,
			"category": categoriaMISP(i.Tipo),
			"value":    i.Valor,
			"to_ids":   i.ToIDS,
			"comment":  i.Porque + " [" + i.Fonte + "]",
		})
	}
	nota := "Atividade de teste de intrusão AUTORIZADO. Os indicadores servem para caçar e " +
		"para validar detecção, não para bloqueio automático: a próxima janela contratada " +
		"quebraria sozinha. Só os payloads de prova saem com to_ids=true, porque são " +
		"maliciosos em qualquer contexto."
	if janela != "" {
		nota = "Janela autorizada: " + janela + ". " + nota
	}
	return map[string]any{
		"Event": map[string]any{
			"info":            info,
			"date":            primeiraData(c.Inicio),
			"threat_level_id": "4",
			"analysis":        "2",
			"distribution":    "0",
			"Attribute":       atributos,
			"Tag": []map[string]any{
				{"name": "pentest:authorized"},
				{"name": "tlp:amber"},
				{"name": `misp-galaxy:mitre-attack-pattern="see navigator-layer.json"`},
			},
			"Comment": nota,
		},
	}
}

func categoriaMISP(tipo string) string {
	switch tipo {
	case "ip-src":
		return "Network activity"
	case "user-agent":
		return "Network activity"
	case "pattern-in-traffic":
		return "Payload delivery"
	}
	return "Other"
}

func primeira(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func primeiraData(rfc string) string {
	if t, err := time.Parse(time.RFC3339, rfc); err == nil {
		return t.Format("2006-01-02")
	}
	return time.Now().Format("2006-01-02")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	if neg {
		return "-" + string(d)
	}
	return string(d)
}
