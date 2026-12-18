package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

type calibragem struct {
	HeadRef    string
	HeadSha    string
	Nonce1     int
	HeadStatus int
	Nonce2     int
	ConfigOK   bool
	Config     string
	SmartHTTP  bool
}

var reHeadRef = regexp.MustCompile(`^ref:\s+(refs/\S+)\s*$`)

func hexAleatorio(n int) string {
	b := make([]byte, (n+1)/2)
	rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

func calibrar(c *cliente) (*calibragem, string, error) {
	cal := &calibragem{}

	n1 := hexAleatorio(16)
	r1, err := c.get(n1)
	if err != nil {
		return nil, "", fmt.Errorf("o alvo não respondeu ao nonce de calibração: %w", err)
	}
	cal.Nonce1 = r1.status
	emitHTTP(r1)
	n2 := "objects/" + hexAleatorio(2) + "/" + hexAleatorio(38)
	r2, err := c.get(n2)
	if err != nil {
		return nil, "", fmt.Errorf("o alvo não respondeu ao nonce de calibração: %w", err)
	}
	cal.Nonce2 = r2.status
	emitHTTP(r2)
	if r1.ok() || r2.ok() {
		qual := n1
		st := r1.status
		if !r1.ok() {
			qual, st = n2, r2.status
		}
		return cal, "dotfile-superficie-nao-confiavel", fmt.Errorf(
			"o alvo devolve %d para %s — um caminho de 16 hex aleatórios que não pode existir. "+
				"Isto é catch-all/fallback de SPA: cada \"objeto\" baixado seria o index.html, "+
				"e o dump viraria uma pasta de HTML. Nada foi baixado", st, c.url(qual))
	}

	rh, err := c.get("HEAD")
	if err != nil {
		return cal, "", fmt.Errorf("HEAD: %w", err)
	}
	emitHTTP(rh)
	cal.HeadStatus = rh.status
	if !rh.ok() {
		return cal, "", fmt.Errorf("%s respondeu %d: não há .git exposto aqui (o nonce de controle também deu %d, então o servidor não está mentindo — o arquivo é que não está lá)",
			rh.url, rh.status, cal.Nonce1)
	}
	corpo := strings.TrimSpace(string(rh.corpo))
	switch {
	case reHeadRef.MatchString(corpo):
		cal.HeadRef = reHeadRef.FindStringSubmatch(corpo)[1]
	case ehHash(strings.ToLower(corpo)):
		cal.HeadSha = strings.ToLower(corpo)
	default:
		return cal, "dotfile-superficie-nao-confiavel", fmt.Errorf(
			"o que está sendo servido em %s não é um repositório: o corpo não é \"ref: refs/…\" nem 40 hex, é %q (%d bytes, %s)",
			rh.url, previa(rh.corpo, 60), len(rh.corpo), rh.ctype)
	}

	rc, err := c.get("config")
	if err == nil {
		emitHTTP(rc)
		if rc.ok() {
			cal.Config = string(rc.corpo)
			if strings.Contains(cal.Config, "repositoryformatversion") {
				cal.ConfigOK = true
			} else if pareceHTML(rc.corpo) {
				return cal, "dotfile-superficie-nao-confiavel", fmt.Errorf(
					"%s respondeu 200 com HTML em vez de configuração de repositório — o alvo está servindo página para caminho de arquivo", rc.url)
			}
		}
	}

	rs, err := c.get("info/refs?service=git-upload-pack")
	if err == nil {
		emitHTTP(rs)
		if rs.ok() && strings.Contains(string(rs.corpo[:min(len(rs.corpo), 200)]), "# service=git-upload-pack") {
			cal.SmartHTTP = true
		}
	}
	return cal, "", nil
}

func pareceHTML(b []byte) bool {
	t := strings.ToLower(strings.TrimSpace(string(b[:min(len(b), 512)])))
	return strings.HasPrefix(t, "<!doctype") || strings.HasPrefix(t, "<html") ||
		strings.Contains(t, "<head>") || strings.Contains(t, "<body")
}

func previa(b []byte, n int) string {
	s := strings.TrimSpace(string(b))
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

func emitHTTP(r *resposta) {
	if r == nil {
		return
	}
	e := evt{"url": r.url, "status": r.status, "len": len(r.corpo)}
	if r.ctype != "" {
		e["ctype"] = r.ctype
	}
	if r.ms > 0 {
		e["ms"] = r.ms
	}
	emit("http", e)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
