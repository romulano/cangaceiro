package report

import (
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"cangaceiro/store"
)

type Meta struct {
	Title    string
	Subtitle string
	Scope    string
	OutScope string
	Period   string
	Duration string
	Tool     string
}

func (m Meta) title() string {
	if strings.TrimSpace(m.Title) != "" {
		return m.Title
	}
	return "Laudo de Teste de Penetração"
}
func (m Meta) tool() string {
	if strings.TrimSpace(m.Tool) != "" {
		return m.Tool
	}
	return "Cangaceiro"
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}
var sevOrder = []string{"critical", "high", "medium", "low", "info"}
var sevLabelPT = map[string]string{
	"critical": "Crítica", "high": "Alta", "medium": "Média", "low": "Baixa", "info": "Informativa",
}

func sortFindings(fs []store.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		return sevRank[strings.ToLower(fs[i].Severity)] < sevRank[strings.ToLower(fs[j].Severity)]
	})
}

func severityCounts(fs []store.Finding) map[string]int {
	c := map[string]int{}
	for _, f := range fs {
		s := strings.ToLower(strings.TrimSpace(f.Severity))
		if s == "" {
			s = "info"
		}
		c[s]++
	}
	return c
}

func Period(started, finished string) (period, duration string) {
	ps, es := strings.TrimSpace(started), strings.TrimSpace(finished)
	ts, errS := time.Parse(time.RFC3339, ps)
	te, errE := time.Parse(time.RFC3339, es)
	switch {
	case errS == nil && errE == nil:
		period = ts.UTC().Format("2006-01-02 15:04") + " → " + te.UTC().Format("15:04") + " UTC"
		duration = humanDur(te.Sub(ts))
	case errS == nil:
		period = "início " + ts.UTC().Format("2006-01-02 15:04") + " UTC"
	}
	return period, duration
}

func humanDur(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	m := int(d.Minutes())
	if m < 60 {
		return fmt.Sprintf("%d min", m)
	}
	return fmt.Sprintf("%dh%02dm", m/60, m%60)
}

func Markdown(findings []store.Finding, facts []store.Fact, assets []store.Asset, meta Meta) string {
	sortFindings(findings)
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }

	w("# %s\n\n", meta.title())
	if meta.Subtitle != "" {
		w("**%s**\n\n", meta.Subtitle)
	}
	w("- Gerado em: %s\n", time.Now().Format("2006-01-02 15:04:05"))
	if meta.Period != "" {
		w("- Período: %s\n", meta.Period)
	}
	if meta.Duration != "" {
		w("- Duração: %s\n", meta.Duration)
	}
	w("- Escopo autorizado: %s\n", orNone(meta.Scope))
	if meta.OutScope != "" {
		w("- Fora de escopo: %s\n", meta.OutScope)
	}
	w("- Achados: %d · Ativos: %d\n\n", len(findings), len(assets))

	w("## Sumário executivo\n\n%s\n\n", execSummaryText(findings))
	counts := severityCounts(findings)
	w("### Distribuição por severidade\n\n")
	any := false
	for _, sev := range sevOrder {
		if counts[sev] > 0 {
			w("- **%s**: %d\n", sevLabelPT[sev], counts[sev])
			any = true
		}
	}
	if !any {
		w("Nenhuma vulnerabilidade confirmada.\n")
	}
	if len(findings) > 0 {
		w("\n### Índice de achados\n\n| ID | Severidade | Título | Alvo |\n|---|---|---|---|\n")
		for i, f := range findings {
			w("| F-%02d | %s | %s | %s |\n", i+1, sevLabelPT[normSev(f.Severity)], mdCell(f.Title), mdCell(f.Target))
		}
	}

	w("\n## Achados detalhados\n\n")
	if len(findings) == 0 {
		w("_Sem achados confirmados._\n\n")
	}
	for i, f := range findings {
		w("### F-%02d · [%s] %s\n\n", i+1, strings.ToUpper(normSev(f.Severity)), mdText(f.Title))
		if f.Target != "" {
			w("- Alvo: %s\n", mdCode(f.Target))
		}
		w("- Severidade: %s\n\n", sevLabelPT[normSev(f.Severity)])
		w("%s\n\n", mdText(orText(f.Detail, "(sem descrição)")))
		if f.Evidence != "" {
			w("**Evidência:**\n\n%s\n\n", mdFence(f.Evidence))
		}
	}

	w("## Apêndice A — Ativos\n\n")
	if len(assets) == 0 {
		w("_Nenhum ativo registrado._\n\n")
	}
	for _, a := range assets {
		w("- [%s] %s", mdText(a.Type), mdCode(a.Value))
		if a.Parent != "" {
			w(" (← %s)", mdCode(a.Parent))
		}
		if len(a.Meta) > 0 {
			w(" %s", mdText(metaString(a.Meta)))
		}
		w("\n")
	}

	w("\n---\n_Relatório gerado automaticamente pelo %s. Documento CONFIDENCIAL — uso autorizado apenas._\n", meta.tool())
	return b.String()
}

func HTML(findings []store.Finding, facts []store.Fact, assets []store.Asset, meta Meta) string {
	sortFindings(findings)
	counts := severityCounts(findings)

	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	e := html.EscapeString

	b.WriteString(`<!doctype html><html lang="pt-br"><head><meta charset="utf-8">`)
	w(`<title>%s — %s</title>`, e(meta.title()), e(meta.tool()))
	b.WriteString(reportCSS)
	b.WriteString(`</head><body>`)

	b.WriteString(`<div class="toolbar noprint">` +
		`<button onclick="window.print()">🖨️ Imprimir / Salvar PDF</button>` +
		`<span class="hint">No diálogo, escolha “Salvar como PDF” e ative “Gráficos de plano de fundo”.</span>` +
		`</div>`)

	b.WriteString(`<section class="cover">`)
	b.WriteString(`<div class="cover-tag">CONFIDENCIAL</div>`)
	w(`<h1 class="cover-title">%s</h1>`, e(meta.title()))
	if meta.Subtitle != "" {
		w(`<div class="cover-sub">%s</div>`, e(meta.Subtitle))
	}
	b.WriteString(`<div class="cover-meta">`)
	coverRow(&b, "Gerado em", time.Now().Format("2006-01-02 15:04"))
	coverRow(&b, "Período", meta.Period)
	coverRow(&b, "Duração", meta.Duration)
	coverRow(&b, "Escopo autorizado", orNone(meta.Scope))
	coverRow(&b, "Fora de escopo", meta.OutScope)
	coverRow(&b, "Ferramenta", meta.tool())
	b.WriteString(`</div>`)
	b.WriteString(`<div class="cover-chips">`)
	total := 0
	for _, sev := range sevOrder {
		total += counts[sev]
		w(`<div class="chip %s"><span class="chip-n">%d</span><span class="chip-l">%s</span></div>`,
			e(sev), counts[sev], e(sevLabelPT[sev]))
	}
	b.WriteString(`</div>`)
	w(`<div class="cover-foot">%d achado(s) · %d ativo(s) · Documento gerado automaticamente pelo %s</div>`,
		len(findings), len(assets), e(meta.tool()))
	b.WriteString(`</section>`)

	b.WriteString(`<section class="sec"><h2>1. Sumário executivo</h2>`)
	w(`<p>%s</p>`, e(execSummaryText(findings)))
	if total > 0 {
		b.WriteString(`<div class="dist">`)
		for _, sev := range sevOrder {
			if counts[sev] == 0 {
				continue
			}
			pct := counts[sev] * 100 / total
			if pct < 3 {
				pct = 3
			}
			w(`<span class="seg %s" style="width:%d%%" title="%s: %d"></span>`, e(sev), pct, e(sevLabelPT[sev]), counts[sev])
		}
		b.WriteString(`</div><div class="legend">`)
		for _, sev := range sevOrder {
			if counts[sev] == 0 {
				continue
			}
			w(`<span class="lg"><i class="sw %s"></i>%s <b>%d</b></span>`, e(sev), e(sevLabelPT[sev]), counts[sev])
		}
		b.WriteString(`</div>`)
	}
	if len(findings) > 0 {
		b.WriteString(`<table class="idx"><thead><tr><th>ID</th><th>Severidade</th><th>Título</th><th>Alvo</th></tr></thead><tbody>`)
		for i, f := range findings {
			sev := normSev(f.Severity)
			w(`<tr><td class="mono">F-%02d</td><td><span class="sev %s">%s</span></td><td>%s</td><td class="mono">%s</td></tr>`,
				i+1, e(sev), e(sevLabelPT[sev]), e(f.Title), e(orText(f.Target, "—")))
		}
		b.WriteString(`</tbody></table>`)
	}
	b.WriteString(`</section>`)

	b.WriteString(`<section class="sec"><h2>2. Escopo e método</h2>`)
	w(`<p><b>Escopo autorizado:</b> %s</p>`, scopeList(meta.Scope))
	if meta.OutScope != "" {
		w(`<p><b>Fora de escopo (exclusões):</b> %s</p>`, scopeList(meta.OutScope))
	}
	b.WriteString(`<p class="muted">Avaliação dirigida por hipóteses, não destrutiva. Apenas achados com ` +
		`evidência reproduzível entram neste laudo; observações não confirmadas não são incluídas. ` +
		`Dados sensíveis (tokens, PII) podem aparecer na evidência — trate este documento como confidencial.</p>`)
	b.WriteString(`</section>`)

	b.WriteString(`<section class="sec"><h2>3. Achados detalhados</h2>`)
	if len(findings) == 0 {
		b.WriteString(`<p class="muted">Nenhuma vulnerabilidade confirmada no escopo avaliado.</p>`)
	}
	for i, f := range findings {
		sev := normSev(f.Severity)
		b.WriteString(`<article class="finding">`)
		w(`<div class="fhdr"><span class="fid">F-%02d</span><span class="sev %s">%s</span><h3>%s</h3></div>`,
			i+1, e(sev), e(strings.ToUpper(sevLabelPT[sev])), e(f.Title))
		b.WriteString(`<div class="fmeta">`)
		if f.Target != "" {
			w(`<span><b>Alvo:</b> <code>%s</code></span>`, e(f.Target))
		}
		w(`<span><b>Severidade:</b> %s</span>`, e(sevLabelPT[sev]))
		b.WriteString(`</div>`)
		w(`<div class="fbody">%s</div>`, paras(f.Detail))
		if f.Evidence != "" {
			w(`<div class="evlabel">Evidência</div><pre class="ev">%s</pre>`, e(f.Evidence))
		}
		b.WriteString(`</article>`)
	}
	b.WriteString(`</section>`)

	b.WriteString(`<section class="sec"><h2>Apêndice A — Ativos</h2>`)
	if len(assets) == 0 {
		b.WriteString(`<p class="muted">Nenhum ativo registrado.</p>`)
	} else {
		b.WriteString(`<ul class="assets">`)
		for _, a := range assets {
			w(`<li><span class="tag">%s</span> <code>%s</code>`, e(a.Type), e(a.Value))
			if a.Parent != "" {
				w(` <span class="muted">← %s</span>`, e(a.Parent))
			}
			b.WriteString(`</li>`)
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(`</section>`)

	w(`<footer class="rfoot">Documento CONFIDENCIAL — gerado automaticamente pelo %s. Uso autorizado apenas.</footer>`, e(meta.tool()))
	b.WriteString(`</body></html>`)
	return b.String()
}

func execSummaryText(findings []store.Finding) string {
	if len(findings) == 0 {
		return "Nenhuma vulnerabilidade foi confirmada no escopo avaliado durante o período. " +
			"Observações e indícios não confirmados, quando houver, constam no apêndice de fatos."
	}
	counts := severityCounts(findings)
	var parts []string
	for _, sev := range sevOrder {
		if counts[sev] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[sev], strings.ToLower(sevLabelPT[sev])))
		}
	}
	top := findings[0]
	sb := fmt.Sprintf("A avaliação confirmou %d achado(s) com evidência reproduzível (%s). ",
		len(findings), strings.Join(parts, ", "))
	sb += fmt.Sprintf("O achado de maior severidade é «%s» (%s)", top.Title, sevLabelPT[normSev(top.Severity)])
	if top.Target != "" {
		sb += fmt.Sprintf(", em %s", top.Target)
	}
	sb += ". Recomenda-se priorizar a correção por severidade, começando pelos itens críticos e altos."
	return sb
}

func normSev(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, ok := sevRank[s]; !ok || s == "" {
		return "info"
	}
	return s
}

func coverRow(b *strings.Builder, k, v string) {
	if strings.TrimSpace(v) == "" {
		return
	}
	fmt.Fprintf(b, `<div class="crow"><span class="ck">%s</span><span class="cv">%s</span></div>`,
		html.EscapeString(k), html.EscapeString(v))
}

func paras(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "<p>(sem descrição)</p>"
	}
	chunks := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n\n")
	var out strings.Builder
	for _, c := range chunks {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		out.WriteString("<p>")
		out.WriteString(strings.ReplaceAll(html.EscapeString(c), "\n", "<br>"))
		out.WriteString("</p>")
	}
	if out.Len() == 0 {
		return "<p>(sem descrição)</p>"
	}
	return out.String()
}

func scopeList(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return `<span class="muted">(não definido)</span>`
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, "<code>"+html.EscapeString(p)+"</code>")
		}
	}
	return strings.Join(out, " ")
}

func mdCell(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "—"
	}
	s = mdText(s)
	return strings.ReplaceAll(s, "|", "\\|")
}

// mdText neutraliza HTML cru num campo de texto do laudo (título/detalhe): sem
// isso, um valor controlado pelo atacante (ex.: título de achado "<img
// onerror=…>") viraria HTML ativo caso o Markdown seja renderizado por um
// conversor permissivo. Não quebra a formatação Markdown normal (listas,
// negrito, #) — só anula tags.
func mdText(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// mdCode devolve um code span inline cuja cerca de crases é maior que a maior
// sequência de crases no conteúdo (CommonMark), para que uma crase no valor não
// rompa o span. Conteúdo dentro de code span é literal, então não há risco de
// HTML aqui — só o enquadramento precisa ser seguro.
func mdCode(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "`—`"
	}
	ticks := strings.Repeat("`", longestBacktickRun(s)+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		return ticks + " " + s + " " + ticks
	}
	return ticks + s + ticks
}

// mdFence devolve um bloco de código cercado cuja cerca é maior que qualquer
// sequência de crases no conteúdo — assim um ``` dentro da evidência não fecha
// o bloco cedo, deixando o resto do documento renderizar como Markdown/HTML.
func mdFence(s string) string {
	n := longestBacktickRun(s) + 1
	if n < 3 {
		n = 3
	}
	fence := strings.Repeat("`", n)
	return fence + "\n" + s + "\n" + fence
}

func longestBacktickRun(s string) int {
	run, max := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > max {
				max = run
			}
		} else {
			run = 0
		}
	}
	return max
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(não definido)"
	}
	return s
}
func orText(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
func metaString(m map[string]string) string {
	var parts []string
	for k, v := range m {
		parts = append(parts, k+"="+v)
	}
	sort.Strings(parts)
	return "(" + strings.Join(parts, ", ") + ")"
}

const reportCSS = `<style>
:root{
 --ink:#1b222c; --muted:#5b6b7b; --line:#dfe3e8; --accent:#1f3a5f; --bg:#f4f6f8;
 --crit:#9b1c2e; --high:#d7352b; --med:#e0820c; --low:#2f6f4f; --info:#5b6b7b;
}
*{box-sizing:border-box}
html,body{margin:0}
body{font:14px/1.6 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg)}
body>section,body>footer{max-width:860px;margin:0 auto;background:#fff}
h1,h2,h3{color:var(--accent);line-height:1.25}
h2{font-size:20px;margin:0 0 14px;padding-bottom:8px;border-bottom:2px solid var(--accent)}
h3{font-size:15px;margin:0}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.86em}
code{background:#eef1f4;padding:1px 5px;border-radius:4px}
.muted{color:var(--muted)}
.toolbar{position:sticky;top:0;z-index:9;display:flex;gap:12px;align-items:center;
 background:#0f1b2d;color:#dfe7f1;padding:10px 16px}
.toolbar button{font:600 13px/1 inherit;cursor:pointer;background:#2f6fe0;color:#fff;border:0;
 padding:9px 14px;border-radius:7px}
.toolbar button:hover{background:#2560c8}
.toolbar .hint{font-size:12px;color:#9fb0c4}
/* Capa */
.cover{padding:64px 56px 48px;min-height:0}
.cover-tag{display:inline-block;font:700 11px/1 inherit;letter-spacing:.14em;color:#9b1c2e;
 border:1.5px solid #9b1c2e;border-radius:4px;padding:5px 9px}
.cover-title{font-size:34px;margin:26px 0 6px}
.cover-sub{font-size:17px;color:var(--muted);margin-bottom:30px}
.cover-meta{border-top:1px solid var(--line);border-bottom:1px solid var(--line);padding:6px 0;margin:8px 0 26px}
.crow{display:flex;gap:16px;padding:7px 0;border-bottom:1px dotted var(--line)}
.crow:last-child{border-bottom:0}
.ck{flex:0 0 190px;color:var(--muted);font-weight:600}
.cv{flex:1}
.cover-chips{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0 28px}
.chip{flex:1;min-width:92px;border:1px solid var(--line);border-radius:10px;padding:12px 10px;text-align:center}
.chip-n{display:block;font-size:26px;font-weight:800;line-height:1}
.chip-l{display:block;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);margin-top:4px}
.chip.critical .chip-n{color:var(--crit)} .chip.high .chip-n{color:var(--high)}
.chip.medium .chip-n{color:var(--med)} .chip.low .chip-n{color:var(--low)} .chip.info .chip-n{color:var(--info)}
.cover-foot{font-size:12px;color:var(--muted)}
/* Seções */
.sec{padding:30px 56px}
section p{margin:0 0 12px}
/* Distribuição */
.dist{display:flex;height:16px;border-radius:8px;overflow:hidden;margin:4px 0 10px;border:1px solid var(--line)}
.seg{height:100%}
.legend{display:flex;gap:18px;flex-wrap:wrap;font-size:12.5px;margin-bottom:8px}
.lg{display:inline-flex;align-items:center;gap:6px}
.sw{width:11px;height:11px;border-radius:3px;display:inline-block}
/* cores de severidade (fundo imprime) */
.seg.critical,.sw.critical,.sev.critical{background:var(--crit)}
.seg.high,.sw.high,.sev.high{background:var(--high)}
.seg.medium,.sw.medium,.sev.medium{background:var(--med)}
.seg.low,.sw.low,.sev.low{background:var(--low)}
.seg.info,.sw.info,.sev.info{background:var(--info)}
.seg,.sw,.sev,.chip-n,.cover-tag{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.sev{display:inline-block;color:#fff;font:700 11px/1.4 inherit;padding:2px 8px;border-radius:4px;
 letter-spacing:.03em;white-space:nowrap}
/* Índice */
table{width:100%;border-collapse:collapse;font-size:13px;margin:6px 0 2px}
.idx th,.idx td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
.idx thead th{background:#eef1f4;color:var(--accent);font-size:11px;letter-spacing:.05em;text-transform:uppercase}
/* Achados */
.finding{border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:0 0 16px;background:#fff}
.fhdr{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px}
.fid{font:700 12px/1 ui-monospace,monospace;color:#fff;background:var(--accent);padding:4px 7px;border-radius:5px;
 -webkit-print-color-adjust:exact;print-color-adjust:exact}
.fhdr h3{flex:1 1 60%}
.fmeta{display:flex;gap:18px;flex-wrap:wrap;font-size:12.5px;color:var(--muted);margin-bottom:10px;
 padding-bottom:10px;border-bottom:1px solid var(--line)}
.fbody p{margin:0 0 10px}
.evlabel{font:600 11px/1 inherit;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin:4px 0 6px}
pre.ev{background:#f6f8fa;border:1px solid #d7dde3;border-left:3px solid var(--accent);
 border-radius:6px;padding:12px 14px;margin:0;overflow:auto;white-space:pre-wrap;word-break:break-word;
 font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.5;color:#223}
/* Apêndices */
ul.assets,ul.facts{list-style:none;padding:0;margin:0}
ul.assets li,ul.facts li{padding:6px 0;border-bottom:1px dotted var(--line)}
.tag{display:inline-block;background:#eef1f4;color:var(--accent);border-radius:4px;padding:1px 6px;
 font:600 11px/1.5 inherit}
.rfoot{text-align:center;color:var(--muted);font-size:11.5px;padding:22px 56px 40px}
/* ───── Impressão / PDF ───── */
@page{size:A4;margin:16mm 14mm}
@media print{
 body{background:#fff;font-size:11.5pt}
 body>section,body>footer{max-width:none;margin:0}
 .noprint{display:none!important}
 .cover{min-height:calc(100vh - 32mm);break-after:page;page-break-after:always;padding:24mm 10mm 0}
 .cover-title{font-size:30pt}
 .sec{padding:8mm 0 0}
 h2{break-after:avoid;page-break-after:avoid}
 .finding{break-inside:avoid;page-break-inside:avoid}
 pre.ev{white-space:pre-wrap;font-size:9pt;background:#f6f8fa!important}
 .idx tr,.crow{break-inside:avoid;page-break-inside:avoid}
 a{color:inherit;text-decoration:none}
}
</style>`
