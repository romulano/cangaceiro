package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Hit struct {
	Nonce  string
	Linha  string
	SrcIP  string
	UA     string
	Hdrs   map[string]string
	T      time.Time
	Hop    string
	Origem string
}

type fonteHits interface {
	novos() []Hit
	descricao() string
}

func correlacionar(linha, host string, hdrs map[string]string) string {
	var b strings.Builder
	b.WriteString(linha)
	b.WriteString("\n")
	b.WriteString(host)
	b.WriteString("\n")
	chaves := make([]string, 0, len(hdrs))
	for k := range hdrs {
		chaves = append(chaves, k)
	}
	sort.Strings(chaves)
	for _, k := range chaves {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(hdrs[k])
		b.WriteString("\n")
	}
	return reNonce.FindString(b.String())
}

func hopDoCaminho(linha string) string {
	campos := strings.Fields(linha)
	alvo := ""
	if len(campos) >= 2 {
		alvo = campos[1]
	}
	switch {
	case strings.HasPrefix(alvo, "/h1/"):
		return "h1"
	case strings.HasPrefix(alvo, "/h2/"):
		return "h2"
	case strings.HasPrefix(alvo, "/rebind/"):
		return "rebind"
	}
	return "direto"
}

type fonteDir struct {
	dir   string
	vista map[string]bool
	mu    sync.Mutex
}

func novaFonteDir(dir string) *fonteDir {
	return &fonteDir{dir: dir, vista: map[string]bool{}}
}

func (f *fonteDir) descricao() string { return "diretório de hits " + f.dir }

func (f *fonteDir) novos() []Hit {
	f.mu.Lock()
	defer f.mu.Unlock()
	entradas, err := os.ReadDir(f.dir)
	if err != nil {
		return nil
	}
	nomes := make([]string, 0, len(entradas))
	for _, e := range entradas {
		if e.IsDir() || f.vista[e.Name()] || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		nomes = append(nomes, e.Name())
	}
	sort.Strings(nomes)
	var out []Hit
	for _, n := range nomes {
		f.vista[n] = true
		b, err := os.ReadFile(filepath.Join(f.dir, n))
		if err != nil {
			continue
		}
		if h, ok := parseHitArquivo(string(b)); ok {
			h.Origem = n
			out = append(out, h)
		}
	}
	return out
}

func parseHitArquivo(s string) (Hit, bool) {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	cabeca, resto, _ := strings.Cut(s, "\n\n")
	hdrsTexto, _, _ := strings.Cut(resto, "\n\n")
	linhas := strings.Split(cabeca, "\n")
	if len(linhas) == 0 || strings.TrimSpace(linhas[0]) == "" {
		return Hit{}, false
	}
	h := Hit{Linha: strings.TrimSpace(linhas[0]), Hdrs: map[string]string{}, T: time.Now()}
	host := ""
	for _, l := range linhas[1:] {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "host":
			host = v
		case "remote":
			h.SrcIP = soHost(v)
		case "time":
			if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
				h.T = t
			}
		}
	}
	for _, l := range strings.Split(hdrsTexto, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k == "" {
			continue
		}
		h.Hdrs[k] = v
		if strings.EqualFold(k, "user-agent") {
			h.UA = v
		}
	}
	h.Hdrs["Host"] = host
	h.Nonce = correlacionar(h.Linha, host, h.Hdrs)
	h.Hop = hopDoCaminho(h.Linha)
	return h, h.Nonce != ""
}

type registroOob struct {
	Seq       int64             `json:"seq"`
	Time      string            `json:"time"`
	Remote    string            `json:"remote"`
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	Query     string            `json:"query"`
	Proto     string            `json:"proto"`
	Host      string            `json:"host"`
	UserAgent string            `json:"user_agent"`
	Headers   map[string]string `json:"headers"`
}

type fonteNDJSON struct {
	arq string
	off int64
	mu  sync.Mutex
}

func novaFonteNDJSON(arq string) *fonteNDJSON { return &fonteNDJSON{arq: arq} }

func (f *fonteNDJSON) descricao() string { return "NDJSON do oobcatch em " + f.arq }

func (f *fonteNDJSON) novos() []Hit {
	f.mu.Lock()
	defer f.mu.Unlock()
	fh, err := os.Open(f.arq)
	if err != nil {
		return nil
	}
	defer fh.Close()
	if _, err := fh.Seek(f.off, 0); err != nil {
		return nil
	}
	var out []Hit
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lidos := int64(0)
	for sc.Scan() {
		linha := sc.Bytes()
		lidos += int64(len(linha)) + 1
		var r registroOob
		if json.Unmarshal(linha, &r) != nil || r.Method == "" {
			continue
		}
		alvo := r.Path
		if r.Query != "" {
			alvo += "?" + r.Query
		}
		h := Hit{
			Linha: r.Method + " " + alvo + " " + r.Proto,
			SrcIP: soHost(r.Remote), UA: r.UserAgent,
			Hdrs: map[string]string{}, T: time.Now(), Origem: fmt.Sprintf("ndjson#%d", r.Seq),
		}
		for k, v := range r.Headers {
			h.Hdrs[k] = v
		}
		h.Hdrs["Host"] = r.Host
		if t, err := time.Parse(time.RFC3339Nano, r.Time); err == nil {
			h.T = t
		}
		h.Nonce = correlacionar(h.Linha, r.Host, h.Hdrs)
		h.Hop = hopDoCaminho(h.Linha)
		if h.Nonce != "" {
			out = append(out, h)
		}
	}
	f.off += lidos
	return out
}

func soHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func abrirFonte(caminho string) (fonteHits, error) {
	st, err := os.Stat(caminho)
	if err != nil {
		return nil, fmt.Errorf("-oob-log %s: %v", caminho, err)
	}
	if st.IsDir() {
		return novaFonteDir(caminho), nil
	}
	return novaFonteNDJSON(caminho), nil
}

type fonteMulti struct{ fontes []fonteHits }

func (f *fonteMulti) descricao() string {
	var d []string
	for _, x := range f.fontes {
		d = append(d, x.descricao())
	}
	return strings.Join(d, " + ")
}

func (f *fonteMulti) novos() []Hit {
	var out []Hit
	for _, x := range f.fontes {
		out = append(out, x.novos()...)
	}
	return out
}
