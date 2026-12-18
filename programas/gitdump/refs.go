package main

import (
	"regexp"
	"strings"
)

type semente struct {
	Hash    string
	Origem  string
	Alcance string
}

var refsCandidatos = []string{
	"refs/heads/main", "refs/heads/master", "refs/heads/dev", "refs/heads/develop",
	"refs/heads/development", "refs/heads/staging", "refs/heads/stage", "refs/heads/prod",
	"refs/heads/production", "refs/heads/release", "refs/heads/test", "refs/heads/testing",
	"refs/heads/homolog", "refs/heads/hotfix", "refs/heads/feature", "refs/heads/legacy",
	"refs/remotes/origin/HEAD", "refs/remotes/origin/main", "refs/remotes/origin/master",
	"refs/remotes/origin/dev", "refs/remotes/origin/develop",
	"refs/stash", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD",
}

var reRefLinha = regexp.MustCompile(`^([0-9a-f]{40})\s+(\S+)$`)

func parsePackedRefs(s string) map[string]string {
	out := map[string]string{}
	ultimo := ""
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "^") {
			h := strings.TrimSpace(l[1:])
			if ehHash(h) && ultimo != "" {
				out[ultimo+"^{}"] = h
			}
			continue
		}
		if m := reRefLinha.FindStringSubmatch(l); m != nil {
			out[m[2]] = m[1]
			ultimo = m[2]
		}
	}
	return out
}

func parseInfoRefs(s string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		campos := strings.Fields(strings.TrimSpace(l))
		if len(campos) == 2 && ehHash(campos[0]) {
			out[campos[1]] = campos[0]
		}
	}
	return out
}

type linhaReflog struct {
	Antigo string
	Novo   string
	Quem   string
	Email  string
	Msg    string
}

func parseReflog(s string) []linhaReflog {
	var out []linhaReflog
	for _, l := range strings.Split(s, "\n") {
		if len(l) < 82 {
			continue
		}
		antigo, novo := strings.ToLower(l[:40]), strings.ToLower(l[41:81])
		if !ehHash(antigo) || !ehHash(novo) {
			continue
		}
		resto := l[82:]
		msg := ""
		if i := strings.IndexByte(resto, '\t'); i >= 0 {
			msg = resto[i+1:]
			resto = resto[:i]
		}
		nome, email, _ := parseAssinatura(resto)
		out = append(out, linhaReflog{Antigo: antigo, Novo: novo, Quem: nome, Email: email, Msg: msg})
	}
	return out
}

var reNomePack = regexp.MustCompile(`pack-[0-9a-f]{40}`)

func parseInfoPacks(s string) []string {
	var out []string
	vistos := map[string]bool{}
	for _, m := range reNomePack.FindAllString(s, -1) {
		if !vistos[m] {
			vistos[m] = true
			out = append(out, m)
		}
	}
	return out
}

func normalizarPack(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(s, ".pack")
	s = strings.TrimSuffix(s, ".idx")
	if m := reNomePack.FindString(s); m != "" {
		return m
	}
	return s
}
