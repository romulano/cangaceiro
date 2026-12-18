package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const toolName = "analista"

type Saida struct {
	json  bool
	w     io.Writer
	texto io.Writer
	n     int
	ini   time.Time
}

func NovaSaida(comJSON bool) *Saida {
	s := &Saida{json: comJSON, w: os.Stdout, texto: os.Stdout, ini: time.Now()}
	if comJSON {
		s.texto = os.Stderr
	}
	return s
}

func (s *Saida) linha(v map[string]any) {
	if !s.json {
		return
	}
	v["tool"] = toolName
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	fmt.Fprintln(s.w, string(b))
}

func (s *Saida) Begin(argv []string) {
	s.linha(map[string]any{
		"kind": "begin", "v": 1, "argv": argv, "start": s.ini.UTC().Format(time.RFC3339),
	})
}

func (s *Saida) End(ok bool, erro string) {
	m := map[string]any{
		"kind": "end", "ok": ok, "count": s.n,
		"dur_ms": time.Since(s.ini).Milliseconds(),
	}
	if erro != "" {
		m["err"] = erro
	}
	s.linha(m)
}

func (s *Saida) Log(msg, nivel string) {
	s.linha(map[string]any{"kind": "log", "msg": msg, "lvl": nivel})
	if !s.json {
		fmt.Fprintln(s.texto, "[*] "+msg)
	}
}

func (s *Saida) Veredito(v *Veredito, r *Resposta) {
	s.n++
	m := map[string]any{
		"kind": "veredito", "status": v.Status, "confianca": v.Confianca,
		"porque": v.Porque, "impacto": v.Impacto, "sev": v.SevSugerida,
		"cwe": v.CWE, "cvss": v.CVSS, "faltam": v.Faltam,
		"controle_negativo": v.ControleNegativo, "proximos": v.Proximos,
		"backend": r.Backend, "modelo": r.Modelo, "dur_ms": r.DurMS,
	}
	anotarRota(m, r)
	if v.Segredo != nil {
		m["segredo"] = v.Segredo
	}
	s.linha(m)
	if s.json {
		return
	}
	f := s.texto
	fmt.Fprintf(f, "\n%s  %s", marcaStatus(v.Status), strings.ToUpper(v.Status))
	if v.Confianca > 0 {
		fmt.Fprintf(f, "  (confiança %.0f%%)", v.Confianca*100)
	}
	fmt.Fprintf(f, "\n\n%s\n", quebrar(v.Porque, 76, "  "))
	if v.Impacto != "" {
		fmt.Fprintf(f, "\n  impacto:  %s\n", quebrar(v.Impacto, 66, "            ")[12:])
	}
	if v.Segredo != nil {
		fmt.Fprintf(f, "\n  segredo:\n")
		fmt.Fprintf(f, "    de onde:    %s\n", ouNaoDito(v.Segredo.Onde))
		fmt.Fprintf(f, "    o que abre: %s\n", ouNaoDito(v.Segredo.OQueAbre))
		fmt.Fprintf(f, "    validado:   %s\n", ouNaoDito(v.Segredo.Validado))
	}
	if v.SevSugerida != "" {
		fmt.Fprintf(f, "  severidade sugerida: %s", v.SevSugerida)
		if v.CWE != "" {
			fmt.Fprintf(f, "  ·  %s", v.CWE)
		}
		fmt.Fprintln(f)
	}
	if v.CVSS != "" {
		fmt.Fprintf(f, "  CVSS: %s\n", v.CVSS)
	}
	if v.ControleNegativo != "" {
		fmt.Fprintf(f, "\n  controle negativo que fecharia a prova:\n%s\n",
			quebrar(v.ControleNegativo, 72, "    "))
	}
	if len(v.Faltam) > 0 {
		fmt.Fprintf(f, "\n  falta provar:\n")
		for _, x := range v.Faltam {
			fmt.Fprintf(f, "    - %s\n", x)
		}
	}
	if len(v.Proximos) > 0 {
		fmt.Fprintf(f, "\n  próximo passo:\n")
		for _, p := range v.Proximos {
			if p.Recusado != "" {
				fmt.Fprintf(f, "    ✗ %s — %s\n", p.Ferramenta, p.Recusado)
				continue
			}
			fmt.Fprintf(f, "    $ %s %s\n      %s\n", p.Ferramenta, strings.Join(p.Args, " "), p.Porque)
		}
	}
	fmt.Fprintf(f, "\n  (%s%s, %dms)\n", r.Backend, sufixoModelo(r.Modelo), r.DurMS)
}

func ouNaoDito(x string) string {
	if strings.TrimSpace(x) == "" {
		return "(não informado)"
	}
	return x
}

func (s *Saida) Escolha(e *Escolha, r *Resposta) {
	for _, w := range e.Wordlists {
		s.n++
		s.linha(map[string]any{
			"kind": "wordlist", "nome": w.Nome, "palavras": w.Palavras,
			"porque": w.Porque, "backend": r.Backend, "modelo": r.Modelo,
		})
	}
	for _, t := range e.Trocas {
		s.n++
		s.linha(map[string]any{
			"kind": "troca_wordlist", "ferramenta": t.Ferramenta, "listas": t.Listas,
			"modo": ouSubstituir(t.Modo), "porque": t.Porque,
			"backend": r.Backend, "modelo": r.Modelo,
		})
	}
	for _, a := range e.Acoes {
		s.n++
		s.linha(map[string]any{
			"kind": "sugestao", "ferramenta": a.Ferramenta, "args": a.Args,
			"alvo": a.Alvo, "porque": a.Porque, "espera": a.Espera,
			"prioridade": a.Prioridade, "backend": r.Backend, "modelo": r.Modelo,
		})
	}
	for _, v := range e.Vetos {
		s.n++
		s.linha(map[string]any{
			"kind": "veto", "alvo": v.Alvo, "regra": v.Regra,
			"ferramenta": v.Ferramenta, "porque": v.Porque,
			"backend": r.Backend, "modelo": r.Modelo,
		})
	}
	for _, f := range e.Faltas {
		s.n++
		s.linha(map[string]any{
			"kind": "falta_ferramenta", "nome": f.Nome, "porque": f.Porque,
			"faz": f.Faz, "alvo": f.Alvo, "porta": f.Porta,
			"backend": r.Backend, "modelo": r.Modelo,
		})
	}
	for _, q := range e.Perguntas {
		s.linha(map[string]any{
			"kind": "pergunta", "texto": q.Texto, "porque": q.Porque,
			"opcoes": q.Opcoes, "chute": q.Chute,
			"backend": r.Backend, "modelo": r.Modelo,
		})
	}
	if s.json {
		return
	}
	f := s.texto
	for _, x := range e.Faltas {
		fmt.Fprintf(f, "\n⚒ FALTA A FERRAMENTA %s  (%s:%d)\n", x.Nome, x.Alvo, x.Porta)
		fmt.Fprintf(f, "   porque: %s\n   faz:    %s\n", x.Porque, x.Faz)
	}
	for _, q := range e.Perguntas {
		fmt.Fprintf(f, "\n? PERGUNTA AO OPERADOR\n   %s\n", q.Texto)
		fmt.Fprintf(f, "   destrava: %s\n", q.Porque)
		if len(q.Opcoes) > 0 {
			fmt.Fprintf(f, "   opções:   %s\n", strings.Join(q.Opcoes, " | "))
		}
		fmt.Fprintf(f, "   sem resposta, assume: %s\n", q.Chute)
	}
	if len(e.Acoes) == 0 && len(e.Vetos) == 0 && len(e.Wordlists) == 0 && len(e.Trocas) == 0 {
		fmt.Fprintf(f, "\nnenhuma ação proposta.\n")
	}
	for _, v := range e.Vetos {
		fmt.Fprintf(f, "\n⊘ PARAR %s\n   porque: %s\n", alcanceDoVeto(v), v.Porque)
	}
	for _, w := range e.Wordlists {
		fmt.Fprintf(f, "\n≡ WORDLIST ia:%s (%d palavras)\n   porque: %s\n", w.Nome, len(w.Palavras), w.Porque)
	}
	for _, t := range e.Trocas {
		fmt.Fprintf(f, "\n≡ TROCAR LISTA de %s (%s): %s\n   porque: %s\n",
			t.Ferramenta, ouSubstituir(t.Modo), strings.Join(t.Listas, ", "), t.Porque)
	}
	for i, a := range e.Acoes {
		fmt.Fprintf(f, "\n%d. $ %s %s\n", i+1, a.Ferramenta, strings.Join(a.Args, " "))
		fmt.Fprintf(f, "   porque: %s\n", a.Porque)
		if a.Espera != "" {
			fmt.Fprintf(f, "   espera: %s\n", a.Espera)
		}
	}
	for _, n := range e.PorqueNao {
		fmt.Fprintf(f, "\n   – %s: %s\n", n.Ferramenta, n.Porque)
	}
	fmt.Fprintf(f, "\n(%s%s, %dms)\n", r.Backend, sufixoModelo(r.Modelo), r.DurMS)
}

func alcanceDoVeto(v Veto) string {
	var p []string
	if v.Alvo != "" {
		p = append(p, "alvo "+v.Alvo)
	}
	if v.Regra != "" {
		p = append(p, "regra "+v.Regra)
	}
	if v.Ferramenta != "" {
		p = append(p, "ferramenta "+v.Ferramenta)
	}
	return strings.Join(p, " + ")
}

func (s *Saida) Proposta(p *Proposta, r *Resposta) {
	for _, t := range p.Testes {
		s.n++
		s.linha(map[string]any{
			"kind": "teste", "titulo": t.Titulo, "hipotese": t.Hipotese,
			"classe": t.Classe, "como": t.Como, "cmd": t.Comando, "manual": t.Manual,
			"confirma_se": t.ConfirmaSe, "controle_negativo": t.ControleNegativo,
			"risco": t.Risco, "recusado": t.Recusado,
			"backend": r.Backend, "modelo": r.Modelo,
		})
	}
	if s.json {
		return
	}
	f := s.texto
	if len(p.Testes) == 0 {
		fmt.Fprintf(f, "\nnenhum teste proposto.\n")
	}
	for i, t := range p.Testes {
		fmt.Fprintf(f, "\n%d. %s\n", i+1, t.Titulo)
		if t.Classe != "" || t.Risco != "" {
			fmt.Fprintf(f, "   [%s · risco %s]\n", t.Classe, t.Risco)
		}
		if t.Hipotese != "" {
			fmt.Fprintf(f, "   hipótese: %s\n", t.Hipotese)
		}
		if t.Como != "" {
			fmt.Fprintf(f, "%s\n", quebrar(t.Como, 72, "   "))
		}
		if len(t.Comando) > 0 {
			fmt.Fprintf(f, "   $ %s\n", strings.Join(t.Comando, " "))
		}
		if t.Manual != "" {
			fmt.Fprintf(f, "   à mão: %s\n", t.Manual)
		}
		if t.ConfirmaSe != "" {
			fmt.Fprintf(f, "   confirma se: %s\n", t.ConfirmaSe)
		}
		if t.ControleNegativo != "" {
			fmt.Fprintf(f, "   controle negativo: %s\n", t.ControleNegativo)
		}
	}
	fmt.Fprintf(f, "\n(%s%s, %dms)\n", r.Backend, sufixoModelo(r.Modelo), r.DurMS)
}

func (s *Saida) Documento(d *Documento, r *Resposta) {
	s.n++
	achados := 0
	for _, sec := range d.Secoes {
		if lista, ok := sec["achados"].([]any); ok {
			achados += len(lista)
		}
	}
	s.linha(map[string]any{
		"kind": "documento", "meta": d.Meta, "secoes": d.Secoes,
		"n_secoes": len(d.Secoes), "n_achados": achados,
		"backend": r.Backend, "modelo": r.Modelo, "dur_ms": r.DurMS,
	})
	if s.json {
		return
	}
	f := s.texto
	fmt.Fprintf(f, "\ndocumento gerado: %d seção(ões), %d achado(s)\n", len(d.Secoes), achados)
	for _, sec := range d.Secoes {
		titulo, _ := sec["titulo"].(string)
		n := ""
		if lista, ok := sec["achados"].([]any); ok && len(lista) > 0 {
			n = fmt.Sprintf("  (%d achados)", len(lista))
		}
		fmt.Fprintf(f, "  - %s%s\n", titulo, n)
	}
	fmt.Fprintf(f, "\n(%s%s, %dms)\n", r.Backend, sufixoModelo(r.Modelo), r.DurMS)
}

func (s *Saida) Auditoria(gate string, a *Auditoria, r *Resposta) {
	for _, d := range a.Decisoes {
		s.n++
		m := map[string]any{
			"kind": "decisao", "gate": gate, "verbo": d.Verbo, "porque": d.Porque,
		}
		for k, v := range map[string]any{
			"chave": d.Chave, "alvo": d.Alvo, "regra": d.Regra,
			"ferramenta": d.Ferramenta, "sev": d.Sev,
		} {
			if v.(string) != "" {
				m[k] = v
			}
		}
		if d.Cluster != nil {
			m["cluster"] = *d.Cluster
		}
		if len(d.Argv) > 0 {
			m["argv"] = d.Argv
		}
		if d.Peso != 0 {
			m["peso"] = d.Peso
		}
		if d.Reverter {
			m["reverter"] = true
		}
		if r != nil {
			m["modelo"] = r.Modelo
			anotarRota(m, r)
		}
		s.linha(m)
		if !s.json {
			fmt.Fprintf(s.texto, "  → [%s] %s: %s\n", gate, d.Verbo, d.Porque)
		}
	}
	if a.Nota != "" {
		s.linha(map[string]any{"kind": "nota", "gate": gate, "msg": a.Nota})
	}
}

func (s *Saida) Recusa(ferramenta string, args []string, motivo string) {
	s.linha(map[string]any{
		"kind": "recusa", "ferramenta": ferramenta, "args": args, "motivo": motivo,
	})
	if !s.json {
		fmt.Fprintf(s.texto, "  ✗ recusado: %s %s — %s\n", ferramenta, strings.Join(args, " "), motivo)
	}
}

func marcaStatus(s string) string {
	switch s {
	case "confirmado":
		return "✓"
	case "provavel":
		return "~"
	case "falso-positivo":
		return "✗"
	}
	return "?"
}

func sufixoModelo(m string) string {
	if m == "" {
		return ""
	}
	return "/" + m
}

func quebrar(s string, largura int, prefixo string) string {
	palavras := strings.Fields(s)
	var linhas []string
	atual := prefixo
	for _, p := range palavras {
		if len(atual)+1+len(p) > largura && strings.TrimSpace(atual) != "" {
			linhas = append(linhas, atual)
			atual = prefixo + p
			continue
		}
		if strings.TrimSpace(atual) == "" {
			atual += p
		} else {
			atual += " " + p
		}
	}
	if strings.TrimSpace(atual) != "" {
		linhas = append(linhas, atual)
	}
	return strings.Join(linhas, "\n")
}

func (s *Saida) Forja(f *Ferramenta, r *Resposta) {
	m := map[string]any{
		"kind": "forja", "nome": f.Nome, "servico": f.Servico,
		"porque": f.Porque, "espera": f.Espera, "eventos": f.Eventos,
		"argv": f.Argv, "esforco_min": f.EsforcoMin, "ganho": f.Ganho,
		"sev": f.Sev, "go_mod": f.GoMod, "codigo": f.Codigo,
		"teste_imagem": f.TesteImg, "teste_porta": f.TestePort,
		"teste_env": f.TesteEnv, "codigo_bytes": len(f.Codigo),
	}
	if f.TesteImgCorrigida != "" {
		m["teste_imagem_corrigida"] = f.TesteImgCorrigida
	}
	if f.TestePreparo != "" {
		m["teste_preparo"] = f.TestePreparo
	}
	s.linha(m)
}

func anotarRota(m map[string]any, r *Resposta) {
	if r == nil || r.ModeloNome == "" {
		return
	}
	m["modelo_nome"] = r.ModeloNome
	if r.Escalado {
		m["escalado"] = true
	}
	if r.MotivoRota != "" {
		m["motivo_rota"] = r.MotivoRota
	}
	if len(r.Queda) > 0 {
		m["queda"] = r.Queda
	}
}
