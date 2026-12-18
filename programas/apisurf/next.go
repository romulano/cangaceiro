package main

import (
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

const (
	classInexistente = "404-inexistente"
	classDigest      = "digest"
	classDado        = "dado"
	classSemDado     = "200-sem-dado"
	classErroRede    = "erro-rede"
)

const ctypeAcao = "text/plain;charset=UTF-8"

var (
	reFlightLinha = regexp.MustCompile(`(?m)^([0-9a-f]+):(E?)(.*)$`)
	reNaoAchou    = regexp.MustCompile(`(?i)server action not found`)
)

type leituraFlight struct {
	Classe  string
	Chaves  []string
	Digest  string
	Amostra string
}

func classificarResposta(r resposta) leituraFlight {
	if r.Err != nil {
		return leituraFlight{Classe: classErroRede, Amostra: r.Err.Error()}
	}
	corpo := r.Corpo
	if reNaoAchou.MatchString(corpo) {
		return leituraFlight{Classe: classInexistente, Amostra: "Server action not found."}
	}
	linhas := reFlightLinha.FindAllStringSubmatch(corpo, -1)
	if len(linhas) == 0 {
		return leituraFlight{Classe: classInexistente, Amostra: primeiros(corpo, 60)}
	}
	var chaves []string
	digest := ""
	temDado := false
	amostra := ""
	for _, l := range linhas {
		crua := strings.TrimSpace(l[3])
		if crua == "" {
			continue
		}
		var v any
		dec := json.NewDecoder(strings.NewReader(crua))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			continue
		}
		obj, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if d, ok := obj["digest"]; ok {
			digest = strings.TrimSpace(fmtAny(d))
		}
		if l[2] == "E" || soErro(obj) {
			continue
		}
		for k := range obj {
			chaves = append(chaves, k)
		}
		if temSubstancia(obj) {
			temDado = true
			if amostra == "" {
				amostra = primeiros(crua, 160)
			}
		}
	}
	sort.Strings(chaves)
	chaves = unicos(chaves)
	switch {
	case temDado:
		return leituraFlight{Classe: classDado, Chaves: chaves, Digest: digest, Amostra: amostra}
	case digest != "" && len(chaves) == 0:
		return leituraFlight{Classe: classDigest, Digest: digest, Amostra: "digest " + digest}
	case len(chaves) > 0:
		return leituraFlight{Classe: classSemDado, Chaves: chaves, Digest: digest,
			Amostra: "flight sem dado: " + strings.Join(chaves, ",")}
	case digest != "":
		return leituraFlight{Classe: classDigest, Digest: digest, Amostra: "digest " + digest}
	}
	return leituraFlight{Classe: classSemDado, Amostra: primeiros(corpo, 60)}
}

func soErro(obj map[string]any) bool {
	if len(obj) == 0 {
		return false
	}
	for k := range obj {
		switch strings.ToLower(k) {
		case "digest", "error", "message", "stack", "name":
		default:
			return false
		}
	}
	return true
}

func temSubstancia(obj map[string]any) bool {
	var vale func(v any, prof int) bool
	vale = func(v any, prof int) bool {
		if prof > 6 {
			return false
		}
		switch t := v.(type) {
		case []any:
			return len(t) > 0
		case map[string]any:
			if len(t) == 0 {
				return false
			}
			for _, vv := range t {
				if vale(vv, prof+1) {
					return true
				}
			}
			return false
		case string:
			return strings.TrimSpace(t) != ""
		case json.Number:
			return true
		case float64:
			return true
		}
		return false
	}
	for k, v := range obj {
		if strings.EqualFold(k, "digest") {
			continue
		}
		if vale(v, 0) {
			return true
		}
	}
	return false
}

func invocarAcao(ctx context.Context, cl *cliente, base, rota, id, args string, ident []hdrKV) (resposta, leituraFlight) {
	hdrs := []hdrKV{
		{"Next-Action", id},
		{"Content-Type", ctypeAcao},
		{"Accept", "text/x-component"},
	}
	hdrs = append(hdrs, ident...)
	if args == "" {
		args = "[]"
	}
	r := cl.fazer(ctx, "POST", juntarURL(base, rota), hdrs, args)
	return r, classificarResposta(r)
}

func buscarRSC(ctx context.Context, cl *cliente, base, rota string, ident []hdrKV) resposta {
	hdrs := []hdrKV{{"RSC", "1"}}
	hdrs = append(hdrs, ident...)
	return cl.fazer(ctx, "GET", juntarURL(base, rota), hdrs, "")
}

var formatosMiddleware = []string{
	"middleware",
	"src/middleware",
	"middleware:middleware:middleware:middleware:middleware",
}

func fmtAny(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func unicos(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	out := s[:1]
	for _, v := range s[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}

func intersecao(prev, veio []string) []string {
	set := map[string]bool{}
	for _, v := range veio {
		set[v] = true
	}
	var out []string
	for _, p := range prev {
		if set[p] {
			out = append(out, p)
		}
	}
	return out
}
