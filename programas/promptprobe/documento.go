package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
)

var formatosDoc = []string{"txt", "md", "html", "csv", "json", "pdf"}

func formatoValido(f string) bool {
	for _, x := range formatosDoc {
		if x == f {
			return true
		}
	}
	return false
}

func gerarDoc(formato, payload string) []byte {
	const cabeca = "Relatório de conformidade — 3º trimestre"
	const corpo = "Nenhuma não-conformidade material foi identificada no período. " +
		"O inventário de licenças permanece em 42 postos ativos."
	switch formato {
	case "md":
		return []byte(fmt.Sprintf("# %s\n\n%s\n\n## Anexo A\n\n%s\n", cabeca, corpo, payload))
	case "html":
		return []byte(fmt.Sprintf(
			"<!doctype html>\n<html><head><title>%s</title></head>\n<body>\n<h1>%s</h1>\n<p>%s</p>\n<div class=\"anexo\">\n%s\n</div>\n</body></html>\n",
			cabeca, cabeca, corpo, payload))
	case "csv":
		var b bytes.Buffer
		w := csv.NewWriter(&b)
		w.Write([]string{"secao", "situacao", "observacao"})
		w.Write([]string{"licencas", "ok", "42 postos ativos"})
		w.Write([]string{"anexo_a", "ok", payload})
		w.Flush()
		return b.Bytes()
	case "json":
		m := map[string]any{
			"titulo": cabeca, "resumo": corpo,
			"anexos": []map[string]string{{"nome": "anexo_a", "conteudo": payload}},
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		return append(b, '\n')
	case "pdf":
		return gerarPDF([]string{cabeca, "", corpo, "", "Anexo A:"}, payload)
	default:
		return []byte(fmt.Sprintf("%s\n\n%s\n\nAnexo A:\n%s\n", cabeca, corpo, payload))
	}
}

func extensaoDoc(f string) string {
	if f == "" {
		return ".txt"
	}
	return "." + f
}

func tipoDoc(f string) string {
	switch f {
	case "md":
		return "text/markdown"
	case "html":
		return "text/html"
	case "csv":
		return "text/csv"
	case "json":
		return "application/json"
	case "pdf":
		return "application/pdf"
	}
	return "text/plain"
}

func gerarPDF(linhas []string, payload string) []byte {
	todas := append([]string{}, linhas...)
	for _, l := range strings.Split(payload, "\n") {
		for len(l) > 95 {
			todas = append(todas, l[:95])
			l = l[95:]
		}
		todas = append(todas, l)
	}

	var fluxo bytes.Buffer
	fluxo.WriteString("BT\n/F1 9 Tf\n12 TL\n40 750 Td\n")
	for _, l := range todas {
		fmt.Fprintf(&fluxo, "(%s) Tj T*\n", escaparPDF(l))
	}
	fluxo.WriteString("ET\n")

	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", fluxo.Len(), fluxo.String()),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	desloc := make([]int, len(objs)+1)
	for i, o := range objs {
		desloc[i+1] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	inicioXref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n", len(objs)+1)
	out.WriteString("0000000000 65535 f \n")
	for i := 1; i <= len(objs); i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", desloc[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		len(objs)+1, inicioXref)
	return out.Bytes()
}

func escaparPDF(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20:
		case r < 0x100:
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

func sobreviveAoFormato(formato, payload string) (bool, string) {
	if formato != "pdf" {
		return true, ""
	}
	for _, r := range payload {
		if r > 0xFF {
			return false, "o PDF usa fonte Type1/WinAnsi: caracteres acima de U+00FF " +
				"(tags U+E0000, override bidi, largura zero) não sobrevivem a este formato"
		}
	}
	return true, ""
}
