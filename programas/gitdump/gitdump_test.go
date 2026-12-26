package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type objBruto struct {
	tipo  string
	dados []byte
}

type repoFalso struct {
	objs     map[string]objBruto
	arquivos map[string][]byte
	soPack   map[string]bool
}

func novoRepoFalso() *repoFalso {
	return &repoFalso{objs: map[string]objBruto{}, arquivos: map[string][]byte{},
		soPack: map[string]bool{}}
}

func (r *repoFalso) por(tipo string, dados []byte) string {
	h := hashObjeto(tipo, dados)
	r.objs[h] = objBruto{tipo: tipo, dados: dados}
	return h
}

func (r *repoFalso) blob(s string) string { return r.por("blob", []byte(s)) }

type entArv struct {
	modo string
	nome string
	hash string
}

func (r *repoFalso) arvore(ents []entArv) string {
	chave := func(e entArv) string {
		if e.modo == "40000" {
			return e.nome + "/"
		}
		return e.nome
	}
	sort.Slice(ents, func(i, j int) bool { return chave(ents[i]) < chave(ents[j]) })
	var b bytes.Buffer
	for _, e := range ents {
		fmt.Fprintf(&b, "%s %s", e.modo, e.nome)
		b.WriteByte(0)
		raw, _ := hex.DecodeString(e.hash)
		b.Write(raw)
	}
	return r.por("tree", b.Bytes())
}

func (r *repoFalso) commit(tree string, pais []string, autor, email string, quando time.Time, msg string) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "tree %s\n", tree)
	for _, p := range pais {
		fmt.Fprintf(&b, "parent %s\n", p)
	}
	ts := fmt.Sprintf("%d -0300", quando.Unix())
	fmt.Fprintf(&b, "author %s <%s> %s\n", autor, email, ts)
	fmt.Fprintf(&b, "committer %s <%s> %s\n", autor, email, ts)
	fmt.Fprintf(&b, "\n%s\n", msg)
	return r.por("commit", b.Bytes())
}

var reObjeto = regexp.MustCompile(`^objects/([0-9a-f]{2})/([0-9a-f]{38})$`)

func (r *repoFalso) servidorVulneravel() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p := strings.TrimPrefix(req.URL.Path, "/")
		if p == "" || p == "index.html" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><title>Painel</title><body>ok</body></html>")
			return
		}
		if !strings.HasPrefix(p, ".git/") {
			http.NotFound(w, req)
			return
		}
		rel := strings.TrimPrefix(p, ".git/")
		if m := reObjeto.FindStringSubmatch(rel); m != nil {
			h := m[1] + m[2]
			o, ok := r.objs[h]
			if !ok || r.soPack[h] {
				http.NotFound(w, req)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(comprimirObjeto(o.tipo, o.dados))
			return
		}
		if b, ok := r.arquivos[rel]; ok {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(b)
			return
		}
		http.NotFound(w, req)
	}))
}

func (r *repoFalso) servidorCorrigido() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		for _, seg := range strings.Split(req.URL.Path, "/") {
			if strings.HasPrefix(seg, ".") && seg != "" {
				http.NotFound(w, req)
				return
			}
		}
		p := strings.TrimPrefix(req.URL.Path, "/")
		if p == "" || p == "index.html" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><title>Painel</title><body>ok</body></html>")
			return
		}
		http.NotFound(w, req)
	}))
}

func servidorMentiroso() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><head><title>Painel</title></head><body>rota %s</body></html>", req.URL.Path)
	}))
}

const configVazado = `<?php
// painel interno
$db_host = "127.0.0.1";
$db_user = "painel";
$db_password = "S3nh4-d0-Banc0-2019";
define('AWS_ACCESS_KEY_ID', 'AKIA2E0K7NQXVJ4TQZ1B');
$debug = true;
`

const configLimpo = `<?php
// painel interno
$db_host = "127.0.0.1";
$db_user = "painel";
$db_password = getenv("DB_PASSWORD");
define('AWS_ACCESS_KEY_ID', getenv("AWS_ACCESS_KEY_ID"));
$debug = false;
`

const envExemplo = `# copie para .env e preencha
DB_PASSWORD=changeme
AWS_SECRET_ACCESS_KEY=<sua-chave-aqui>
API_TOKEN=${API_TOKEN}
`

const chavePrivada = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAYEAvnKp2mFakePlicaDeMentiraParaTesteDeFerramentaSomente
-----END OPENSSH PRIVATE KEY-----
`

const leiaMe = "# painel\n\nInterface interna. Documentação em docs/.\n"

type cenario struct {
	repo   *repoFalso
	c1     string
	c2     string
	c3     string
	tHEAD  string
	blobFP string
}

func montarCenario() *cenario {
	r := novoRepoFalso()
	base := time.Date(2024, 3, 11, 9, 0, 0, 0, time.FixedZone("", -3*3600))

	bVaz := r.blob(configVazado)
	bLimpo := r.blob(configLimpo)
	bReadme := r.blob(leiaMe)
	bExemplo := r.blob(envExemplo)
	bChave := r.blob(chavePrivada)

	arvApp1 := r.arvore([]entArv{{"100644", "config.php", bVaz}})
	arv1 := r.arvore([]entArv{
		{"40000", "app", arvApp1},
		{"100644", "README.md", bReadme},
	})
	c1 := r.commit(arv1, nil, "Ana Ribeiro", "ana@painel.local", base, "primeira versão do painel")

	arvApp2 := r.arvore([]entArv{{"100644", "config.php", bLimpo}})
	arv2 := r.arvore([]entArv{
		{"40000", "app", arvApp2},
		{"100644", "README.md", bReadme},
		{"100644", ".env.example", bExemplo},
	})
	c2 := r.commit(arv2, []string{c1}, "Ana Ribeiro", "ana@painel.local", base.Add(48*time.Hour),
		"remove credencial do config")

	arvDeploy := r.arvore([]entArv{{"100644", "id_rsa", bChave}})
	arv3 := r.arvore([]entArv{
		{"40000", "app", arvApp1},
		{"40000", "deploy", arvDeploy},
		{"100644", "README.md", bReadme},
	})
	c3 := r.commit(arv3, []string{c1}, "Bruno Sales", "bruno@painel.local", base.Add(24*time.Hour),
		"wip: chave de deploy (amended)")

	r.arquivos["HEAD"] = []byte("ref: refs/heads/main\n")
	r.arquivos["config"] = []byte("[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = git@interno.local:painel/painel.git\n")
	r.arquivos["refs/heads/main"] = []byte(c2 + "\n")
	r.arquivos["packed-refs"] = []byte("# pack-refs with: peeled fully-peeled sorted \n" + c2 + " refs/heads/main\n")
	r.arquivos["logs/HEAD"] = []byte(strings.Join([]string{
		zeros() + " " + c1 + " Ana Ribeiro <ana@painel.local> 1710158400 -0300\tcommit (initial): primeira versão do painel",
		c1 + " " + c3 + " Bruno Sales <bruno@painel.local> 1710244800 -0300\tcommit: wip: chave de deploy",
		c3 + " " + c2 + " Ana Ribeiro <ana@painel.local> 1710331200 -0300\tcommit (amend): remove credencial do config",
		"",
	}, "\n"))
	r.arquivos["index"] = indiceDIRC(2, []entradaIndex{
		{Caminho: ".env.example", Hash: bExemplo, Modo: 0o100644, Tam: uint32(len(envExemplo))},
		{Caminho: "README.md", Hash: bReadme, Modo: 0o100644, Tam: uint32(len(leiaMe))},
		{Caminho: "app/config.php", Hash: bLimpo, Modo: 0o100644, Tam: uint32(len(configLimpo))},
	})
	r.arquivos["COMMIT_EDITMSG"] = []byte("remove credencial do config\n")

	return &cenario{repo: r, c1: c1, c2: c2, c3: c3, tHEAD: arv2, blobFP: bExemplo}
}

func zeros() string { return strings.Repeat("0", 40) }

type linhaEvt map[string]any

func (l linhaEvt) s(k string) string {
	if v, ok := l[k].(string); ok {
		return v
	}
	return ""
}

func (l linhaEvt) n(k string) float64 {
	if v, ok := l[k].(float64); ok {
		return v
	}
	return -1
}

func capturar(t *testing.T, fn func()) []linhaEvt {
	t.Helper()
	var buf bytes.Buffer
	antesOut, antesW, antesEnc, antesN := jsonOut, jsonW, jsonEnc, jsonN
	jsonOut = true
	jsonW = bufio.NewWriter(&buf)
	jsonEnc = json.NewEncoder(jsonW)
	jsonN = 0
	defer func() {
		jsonOut, jsonW, jsonEnc, jsonN = antesOut, antesW, antesEnc, antesN
	}()
	fn()
	jsonW.Flush()

	var out []linhaEvt
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var e linhaEvt
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("linha NDJSON inválida %q: %v", l, err)
		}
		if e.s("tool") != toolName {
			t.Fatalf("linha sem tool=%s: %q", toolName, l)
		}
		if e.s("kind") == "" {
			t.Fatalf("linha sem kind: %q", l)
		}
		out = append(out, e)
	}
	return out
}

func doTipo(evs []linhaEvt, kind string) []linhaEvt {
	var out []linhaEvt
	for _, e := range evs {
		if e.s("kind") == kind {
			out = append(out, e)
		}
	}
	return out
}

func achados(evs []linhaEvt, ftype string) []linhaEvt {
	var out []linhaEvt
	for _, e := range doTipo(evs, "finding") {
		if e.s("ftype") == ftype {
			out = append(out, e)
		}
	}
	return out
}

func opcoesTeste(saida string) *opcoes {
	return &opcoes{rate: 0, max: 5000, conc: 4, timeout: 5 * time.Second,
		rangeMode: "auto", saida: saida, hist: true}
}

func TestAlvoVulneravelAchaOSegredoRemovido(t *testing.T) {
	cen := montarCenario()
	srv := cen.repo.servidorVulneravel()
	defer srv.Close()

	saidaDir := t.TempDir()
	op := opcoesTeste(saidaDir)
	base := srv.URL + "/.git/"

	var ok bool
	var msg string
	evs := capturar(t, func() { ok, msg = rodar(context.Background(), op, base) })
	if !ok {
		t.Fatalf("rodar devolveu falso: %q", msg)
	}

	exp := achados(evs, "git-exposed")
	if len(exp) != 1 {
		t.Fatalf("esperava 1 git-exposed, veio %d", len(exp))
	}
	if exp[0].s("sev") != "high" || exp[0].s("url") != base {
		t.Fatalf("git-exposed malformado: %+v", exp[0])
	}
	if len(exp[0]["cmds"].([]any)) == 0 {
		t.Fatal("git-exposed sem cmds: o achado não é acionável por máquina")
	}

	coms := doTipo(evs, "commit")
	if len(coms) != 3 {
		t.Fatalf("esperava 3 commits, veio %d", len(coms))
	}
	viu := map[string]linhaEvt{}
	for _, c := range coms {
		if c.s("tree") == "" || c.s("email") == "" {
			t.Fatalf("commit sem árvore/autor: %+v", c)
		}
		viu[c.s("hash")] = c
	}
	if viu[cen.c3].s("alcance") != "reflog" {
		t.Fatalf("o commit órfão devia vir pelo reflog, veio por %q", viu[cen.c3].s("alcance"))
	}
	orf := achados(evs, "git-commit-nao-referenciado")
	if len(orf) != 1 {
		t.Fatalf("esperava UM commit não referenciado (só o órfão), veio %d: %+v", len(orf), orf)
	}
	if orf[0].s("alvo") != cen.c3 {
		t.Fatalf("o não referenciado é %s, veio %s — commit no histórico de HEAD não pode ser marcado assim",
			curto(cen.c3), curto(orf[0].s("alvo")))
	}

	segs := achados(evs, "git-segredo-historico")
	if len(segs) < 3 {
		t.Fatalf("esperava >=3 segredos (senha, chave AWS, chave privada), veio %d", len(segs))
	}
	var senha linhaEvt
	for _, s := range segs {
		if strings.Contains(s.s("alvo"), "app/config.php") && strings.Contains(s.s("detail"), "atribuicao") {
			senha = s
		}
	}
	if senha == nil {
		t.Fatalf("não achou a senha de app/config.php entre %d achados", len(segs))
	}
	if senha.s("sev") != "crit" {
		t.Fatalf("segredo ausente de HEAD tem de ser crit, veio %q", senha.s("sev"))
	}
	if !strings.Contains(senha.s("detail"), "AUSENTE em HEAD") {
		t.Fatalf("o detalhe tem de dizer que HEAD está limpo: %q", senha.s("detail"))
	}
	if !strings.Contains(senha.s("detail"), "ana@painel.local") {
		t.Fatalf("o detalhe tem de dizer quem introduziu: %q", senha.s("detail"))
	}
	if !strings.Contains(senha.s("detail"), "S3nh"+"•") && !strings.Contains(senha.s("detail"), "•") {
		t.Fatalf("o valor tem de sair mascarado no detail: %q", senha.s("detail"))
	}

	creds := doTipo(evs, "cred")
	if len(creds) == 0 {
		t.Fatal("esperava credenciais")
	}
	for _, c := range creds {
		if v, ok := c["valid"].(bool); !ok || v {
			t.Fatalf("cred com valid diferente de false: %+v", c)
		}
		if c.s("secret") == "" {
			t.Fatalf("cred sem secret: %+v", c)
		}
	}
	var achouSenha bool
	for _, c := range creds {
		if c.s("secret") == "S3nh4-d0-Banc0-2019" {
			achouSenha = true
		}
	}
	if !achouSenha {
		t.Fatal("o valor íntegro da senha tem de sair no -json")
	}

	for _, s := range segs {
		if strings.Contains(s.s("alvo"), ".env.example") {
			t.Fatalf("falso positivo: .env.example virou achado (%+v)", s)
		}
	}
	for _, s := range segs {
		if strings.Contains(s.s("detail"), "getenv") {
			t.Fatalf("falso positivo: getenv() virou segredo (%+v)", s)
		}
	}

	cobs := doTipo(evs, "cobertura")
	if len(cobs) != 1 {
		t.Fatalf("esperava 1 cobertura, veio %d", len(cobs))
	}
	cob := cobs[0]
	if cob.s("alvo") != base || cob.s("oraculo") != "valido" || cob.s("motivo") == "" {
		t.Fatalf("cobertura malformada: %+v", cob)
	}
	if cob.n("testados") < 10 {
		t.Fatalf("cobertura com testados=%v — o dump não fechou", cob["testados"])
	}
	if _, ok := cob["nao_testados"]; !ok {
		t.Fatal("cobertura sem nao_testados")
	}
	if _, ok := cob["cegos"].([]any); !ok {
		t.Fatal("cobertura sem lista cegos")
	}

	arvore := filepath.Join(saidaDir, "arvore")
	nArq := 0
	filepath.Walk(arvore, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi != nil && !fi.IsDir() {
			nArq++
		}
		return nil
	})
	if nArq < 3 {
		t.Fatalf("esperava a árvore de HEAD em disco, achei %d arquivos", nArq)
	}
	bruto, err := os.ReadFile(filepath.Join(saidaDir, "objects", cen.c2[:2], cen.c2[2:]))
	if err != nil {
		t.Fatalf("o commit de HEAD não foi gravado no layout do Git: %v", err)
	}
	tipo, dados, err := inflarObjeto(bruto)
	if err != nil || tipo != "commit" || hashObjeto(tipo, dados) != cen.c2 {
		t.Fatalf("objeto gravado não volta a inflar/conferir: %v %q", err, tipo)
	}
}

func TestAlvoCorrigidoNaoAchaNada(t *testing.T) {
	cen := montarCenario()
	srv := cen.repo.servidorCorrigido()
	defer srv.Close()

	op := opcoesTeste(t.TempDir())
	base := srv.URL + "/.git/"

	var ok bool
	var msg string
	evs := capturar(t, func() { ok, msg = rodar(context.Background(), op, base) })
	if ok {
		t.Fatal("alvo corrigido não podia terminar como sucesso de dump")
	}
	if !strings.Contains(msg, "não há .git exposto") {
		t.Fatalf("o motivo tem de dizer que não há .git aqui, veio %q", msg)
	}
	for _, k := range []string{"finding", "cred", "commit", "loot", "user"} {
		if n := len(doTipo(evs, k)); n != 0 {
			t.Fatalf("alvo corrigido produziu %d eventos %q: %+v", n, k, doTipo(evs, k))
		}
	}
	if !strings.Contains(msg, "nonce de controle") {
		t.Fatalf("a mensagem tem de citar o controle: %q", msg)
	}
	cobs := doTipo(evs, "cobertura")
	if len(cobs) != 1 || cobs[0].s("oraculo") != "valido" {
		t.Fatalf("cobertura do alvo corrigido: %+v", cobs)
	}
	if cobs[0].n("nao_testados") != 0 || cobs[0].n("testados") != 1 {
		t.Fatalf("cobertura com contagem errada: %+v", cobs[0])
	}
}

func TestAlvoCorrigidoComSVNeDSStore(t *testing.T) {
	cen := montarCenario()
	srv := cen.repo.servidorCorrigido()
	defer srv.Close()

	op := opcoesTeste(t.TempDir())
	op.svn, op.dsstore = true, true
	evs := capturar(t, func() { rodar(context.Background(), op, srv.URL+"/.git/") })
	if n := len(doTipo(evs, "finding")); n != 0 {
		t.Fatalf("alvo corrigido com -svn/-dsstore produziu %d findings", n)
	}
}

func TestSuperficieQueResponde200ParaTudoPara(t *testing.T) {
	srv := servidorMentiroso()
	defer srv.Close()

	op := opcoesTeste(t.TempDir())
	base := srv.URL + "/.git/"
	var ok bool
	var msg string
	evs := capturar(t, func() { ok, msg = rodar(context.Background(), op, base) })
	if ok {
		t.Fatal("alvo que responde 200 para tudo não pode terminar em sucesso")
	}
	if len(achados(evs, "git-exposed")) != 0 {
		t.Fatal("catch-all virou git-exposed: é exatamente o falso positivo que o controle existe para impedir")
	}
	f := achados(evs, "dotfile-superficie-nao-confiavel")
	if len(f) != 1 {
		t.Fatalf("esperava o achado de superfície não confiável, veio %d", len(f))
	}
	if f[0].s("sev") != "info" {
		t.Fatalf("superfície não confiável é info, veio %q", f[0].s("sev"))
	}
	cobs := doTipo(evs, "cobertura")
	if len(cobs) != 1 || cobs[0].s("oraculo") != "invalido" {
		t.Fatalf("cobertura tinha de sair com oraculo=invalido: %+v", cobs)
	}
	if len(doTipo(evs, "commit")) != 0 || len(doTipo(evs, "cred")) != 0 {
		t.Fatal("nada podia ter sido dumpado de um alvo mentiroso")
	}
	if !strings.Contains(msg, "16 hex") {
		t.Fatalf("o motivo tem de explicar o nonce: %q", msg)
	}
}

func TestHEADComHTMLPara(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/.git/HEAD") {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<!doctype html><html><title>Painel</title><body>login</body></html>")
			return
		}
		http.NotFound(w, req)
	}))
	defer srv.Close()

	op := opcoesTeste(t.TempDir())
	var ok bool
	evs := capturar(t, func() { ok, _ = rodar(context.Background(), op, srv.URL+"/.git/") })
	if ok {
		t.Fatal("HEAD com HTML não pode virar dump")
	}
	if len(achados(evs, "git-exposed")) != 0 {
		t.Fatal("HEAD com HTML virou git-exposed")
	}
	if len(achados(evs, "dotfile-superficie-nao-confiavel")) != 1 {
		t.Fatal("faltou o achado explicando que a forma do HEAD não é de repositório")
	}
}

func TestObjetoComSHA1ErradoNaoPassa(t *testing.T) {
	r := novoRepoFalso()
	verdadeiro := r.blob("conteúdo de verdade")
	mentira := comprimirObjeto("blob", []byte("outra coisa qualquer"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Write(mentira)
	}))
	defer srv.Close()

	c := novoCliente(context.Background(), srv.URL+"/.git/", 0, nil, 5*time.Second, false, false)
	a := novoArmazem(c, "", 100)
	_, _, _, err := a.obter(verdadeiro)
	if err == nil {
		t.Fatal("aceitou objeto cujo SHA-1 não é o do endereço")
	}
	if !strings.Contains(err.Error(), "SHA-1 não confere") {
		t.Fatalf("motivo errado: %v", err)
	}
	if len(a.faltantes()) != 1 {
		t.Fatal("o objeto rejeitado tem de aparecer como faltante na cobertura")
	}
	if a.provaZlib {
		t.Fatal("um objeto rejeitado não pode contar como prova de zlib")
	}
}

func TestObjetoQueNaoInflaNaoPassa(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fmt.Fprint(w, "<!doctype html><html><body>404 bonito</body></html>")
	}))
	defer srv.Close()
	c := novoCliente(context.Background(), srv.URL+"/.git/", 0, nil, 5*time.Second, false, false)
	a := novoArmazem(c, "", 100)
	_, _, _, err := a.obter(strings.Repeat("ab", 20))
	if err == nil || !strings.Contains(err.Error(), "não é objeto Git") {
		t.Fatalf("HTML com 200 tinha de ser recusado: %v", err)
	}
}

func TestTetoDeObjetosPara(t *testing.T) {
	cen := montarCenario()
	srv := cen.repo.servidorVulneravel()
	defer srv.Close()

	op := opcoesTeste(t.TempDir())
	op.max = 3
	var evs []linhaEvt
	evs = capturar(t, func() { rodar(context.Background(), op, srv.URL+"/.git/") })
	cob := doTipo(evs, "cobertura")
	if len(cob) != 1 {
		t.Fatalf("esperava cobertura, veio %d", len(cob))
	}
	if cob[0].s("oraculo") != "cego" {
		t.Fatalf("com o teto batido o oráculo é cego, veio %q", cob[0].s("oraculo"))
	}
	if !strings.Contains(cob[0].s("motivo"), "-max 3") {
		t.Fatalf("o motivo tem de citar o teto: %q", cob[0].s("motivo"))
	}
}

func TestTres429SeguidosParam(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := novoCliente(context.Background(), srv.URL+"/.git/", 0, nil, 5*time.Second, false, false)
	for i := 0; i < 3; i++ {
		c.get(fmt.Sprintf("objects/aa/%038d", i))
	}
	if !c.parou() {
		t.Fatal("três 429 seguidos tinham de parar a corrida")
	}
	if _, err := c.get("HEAD"); err == nil {
		t.Fatal("depois de parar, nenhuma requisição nova pode sair")
	}
	if n != 3 {
		t.Fatalf("saíram %d requisições depois do freio", n)
	}
}

func TestRateNuncaPassaDoTeto(t *testing.T) {
	l := novoLimitador(20)
	t0 := time.Now()
	for i := 0; i < 5; i++ {
		if err := l.esperar(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(t0); d < 190*time.Millisecond {
		t.Fatalf("5 vagas a 20 req/s levaram %s — o teto não está sendo respeitado", d)
	}
}

func TestNormalizarBase(t *testing.T) {
	casos := map[string]string{
		"http://a.lab":                  "http://a.lab/.git/",
		"http://a.lab/":                 "http://a.lab/.git/",
		"a.lab":                         "http://a.lab/.git/",
		"http://a.lab/.git/":            "http://a.lab/.git/",
		"http://a.lab/app/.git":         "http://a.lab/app/.git/",
		"https://a.lab/x/.git/?q=1#top": "https://a.lab/x/.git/",
		"http://a.lab/sub":              "http://a.lab/sub/.git/",
	}
	for entrada, esperado := range casos {
		got, err := normalizarBase(entrada)
		if err != nil {
			t.Fatalf("%q: %v", entrada, err)
		}
		if got != esperado {
			t.Errorf("%q -> %q, esperava %q", entrada, got, esperado)
		}
	}
	if _, err := normalizarBase("http://"); err == nil {
		t.Error("URL sem host tinha de dar erro")
	}
}

func TestSoLeituraNoAlvo(t *testing.T) {
	c := novoCliente(context.Background(), "http://x/.git/", 0, nil, time.Second, false, false)
	if _, err := c.pedir("DELETE", "config", ""); err == nil {
		t.Fatal("gitdump não pode fazer nada além de GET/HEAD")
	}
}

func indiceDIRC(versao uint32, ents []entradaIndex) []byte {
	var b bytes.Buffer
	b.WriteString("DIRC")
	binary.Write(&b, binary.BigEndian, versao)
	binary.Write(&b, binary.BigEndian, uint32(len(ents)))
	anterior := ""
	for _, e := range ents {
		inicio := b.Len()
		fixo := make([]byte, 62)
		binary.BigEndian.PutUint32(fixo[24:28], e.Modo)
		binary.BigEndian.PutUint32(fixo[36:40], e.Tam)
		raw, _ := hex.DecodeString(e.Hash)
		copy(fixo[40:60], raw)
		tamNome := len(e.Caminho)
		if tamNome > 0x0FFF {
			tamNome = 0x0FFF
		}
		binary.BigEndian.PutUint16(fixo[60:62], uint16(tamNome))
		b.Write(fixo)
		if versao < 4 {
			b.WriteString(e.Caminho)
			total := (62 + len(e.Caminho) + 8) &^ 7
			for b.Len()-inicio < total {
				b.WriteByte(0)
			}
		} else {
			comum := 0
			for comum < len(anterior) && comum < len(e.Caminho) && anterior[comum] == e.Caminho[comum] {
				comum++
			}
			b.Write(codificarVarint(len(anterior) - comum))
			b.WriteString(e.Caminho[comum:])
			b.WriteByte(0)
		}
		anterior = e.Caminho
	}
	soma := sha1.Sum(b.Bytes())
	b.Write(soma[:])
	return b.Bytes()
}

func codificarVarint(v int) []byte {
	var buf [16]byte
	pos := len(buf) - 1
	buf[pos] = byte(v & 127)
	for v >>= 7; v > 0; v >>= 7 {
		v--
		pos--
		buf[pos] = byte(128 | (v & 127))
	}
	return buf[pos:]
}

func TestIndiceV2eV4DaoOsMesmosCaminhos(t *testing.T) {
	h := func(n byte) string { return strings.Repeat(fmt.Sprintf("%02x", n), 20) }
	longo := "a/" + strings.Repeat("x", 200)
	ents := []entradaIndex{
		{Caminho: longo, Hash: h(1), Modo: 0o100644, Tam: 10},
		{Caminho: "b.txt", Hash: h(2), Modo: 0o100644, Tam: 20},
		{Caminho: "src/app/config.php", Hash: h(3), Modo: 0o100644, Tam: 30},
		{Caminho: "src/app/config.php.bak", Hash: h(4), Modo: 0o100644, Tam: 40},
		{Caminho: "src/app/main.go", Hash: h(5), Modo: 0o100755, Tam: 50},
	}
	var v2, v4 *indexGit
	for _, versao := range []uint32{2, 4} {
		ix, err := parseIndex(indiceDIRC(versao, ents))
		if err != nil {
			t.Fatalf("v%d: %v", versao, err)
		}
		if !ix.TrailerOK {
			t.Fatalf("v%d: trailer SHA-1 não conferiu", versao)
		}
		if versao == 2 {
			v2 = ix
		} else {
			v4 = ix
		}
	}
	if len(v2.Entradas) != len(ents) || len(v4.Entradas) != len(ents) {
		t.Fatalf("v2=%d v4=%d entradas, esperava %d", len(v2.Entradas), len(v4.Entradas), len(ents))
	}
	for i := range ents {
		if v2.Entradas[i].Caminho != ents[i].Caminho {
			t.Errorf("v2 entrada %d: %q", i, v2.Entradas[i].Caminho)
		}
		if v4.Entradas[i].Caminho != ents[i].Caminho {
			t.Errorf("v4 entrada %d: %q ≠ %q", i, v4.Entradas[i].Caminho, ents[i].Caminho)
		}
		if v4.Entradas[i].Hash != ents[i].Hash {
			t.Errorf("v4 entrada %d: hash %q", i, v4.Entradas[i].Hash)
		}
	}
	if len(codificarVarint(len(longo))) != 2 {
		t.Fatalf("o caso do varint de vários bytes não foi exercitado")
	}
}

func TestIndiceRecusaLixo(t *testing.T) {
	if _, err := parseIndex([]byte("<!doctype html><html><body>nada aqui</body></html>")); err == nil {
		t.Fatal("HTML não pode parsear como índice")
	}
	if _, err := parseIndex([]byte("DIRC")); err == nil {
		t.Fatal("índice truncado tinha de dar erro")
	}
}

func TestExtensaoTREE(t *testing.T) {
	sha := strings.Repeat("ab", 20)
	raw, _ := hex.DecodeString(sha)
	var ext bytes.Buffer
	ext.WriteString("")
	ext.WriteByte(0)
	ext.WriteString("3 1\n")
	ext.Write(raw)
	ext.WriteString("app")
	ext.WriteByte(0)
	ext.WriteString("-1 0\n")

	base := indiceDIRC(2, []entradaIndex{{Caminho: "a.txt", Hash: sha, Modo: 0o100644}})
	corpo := base[:len(base)-20]
	var b bytes.Buffer
	b.Write(corpo)
	b.WriteString("TREE")
	binary.Write(&b, binary.BigEndian, uint32(ext.Len()))
	b.Write(ext.Bytes())
	soma := sha1.Sum(b.Bytes())
	b.Write(soma[:])

	ix, err := parseIndex(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(ix.ArvoresTREE) != 1 || ix.ArvoresTREE[0] != sha {
		t.Fatalf("extensão TREE: %+v", ix.ArvoresTREE)
	}
	if !ix.TrailerOK {
		t.Fatal("trailer")
	}
}

type entPack struct {
	tipo     string
	conteudo []byte
	forma    byte
	base     int
}

func varintTam(v int) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v > 0 {
			out = append(out, b|0x80)
			continue
		}
		return append(out, b)
	}
}

func fazerDelta(base, res []byte) []byte {
	comum := 0
	for comum < len(base) && comum < len(res) && base[comum] == res[comum] {
		comum++
	}
	var b bytes.Buffer
	b.Write(varintTam(len(base)))
	b.Write(varintTam(len(res)))
	if comum > 0 {
		b.WriteByte(0xff)
		var off [4]byte
		b.Write(off[:])
		b.WriteByte(byte(comum))
		b.WriteByte(byte(comum >> 8))
		b.WriteByte(byte(comum >> 16))
	}
	resto := res[comum:]
	for len(resto) > 0 {
		n := len(resto)
		if n > 127 {
			n = 127
		}
		b.WriteByte(byte(n))
		b.Write(resto[:n])
		resto = resto[n:]
	}
	return b.Bytes()
}

func comprimirZlib(b []byte) []byte {
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	zw.Write(b)
	zw.Close()
	return out.Bytes()
}

func montarPack(ents []entPack) (pack []byte, idx []byte, shas []string) {
	codigo := map[string]byte{"commit": 1, "tree": 2, "blob": 3, "tag": 4}
	var b bytes.Buffer
	b.WriteString("PACK")
	binary.Write(&b, binary.BigEndian, uint32(2))
	binary.Write(&b, binary.BigEndian, uint32(len(ents)))

	offsets := make([]int64, len(ents))
	crcs := make([]uint32, len(ents))
	shas = make([]string, len(ents))
	for i, e := range ents {
		off := int64(b.Len())
		offsets[i] = off
		shas[i] = hashObjeto(e.tipo, e.conteudo)
		carga := e.conteudo
		tipoNum := codigo[e.tipo]
		switch e.forma {
		case 6:
			carga = fazerDelta(ents[e.base].conteudo, e.conteudo)
			tipoNum = 6
		case 7:
			carga = fazerDelta(ents[e.base].conteudo, e.conteudo)
			tipoNum = 7
		}
		tam := len(carga)
		primeiro := byte(tipoNum<<4) | byte(tam&0x0f)
		tam >>= 4
		var cab []byte
		for tam > 0 {
			cab = append(cab, byte(tam&0x7f))
			tam >>= 7
		}
		if len(cab) > 0 {
			primeiro |= 0x80
			for i := range cab {
				if i < len(cab)-1 {
					cab[i] |= 0x80
				}
			}
		}
		b.WriteByte(primeiro)
		b.Write(cab)
		switch e.forma {
		case 6:
			b.Write(codificarVarint(int(off - offsets[e.base])))
		case 7:
			raw, _ := hex.DecodeString(shas[e.base])
			b.Write(raw)
		}
		b.Write(comprimirZlib(carga))
		crcs[i] = crc32.ChecksumIEEE(b.Bytes()[off:])
	}
	soma := sha1.Sum(b.Bytes())
	b.Write(soma[:])
	pack = b.Bytes()

	ordem := make([]int, len(ents))
	for i := range ordem {
		ordem[i] = i
	}
	sort.Slice(ordem, func(a, c int) bool { return shas[ordem[a]] < shas[ordem[c]] })
	var x bytes.Buffer
	x.Write(magicIdx)
	binary.Write(&x, binary.BigEndian, uint32(2))
	for i := 0; i < 256; i++ {
		n := 0
		for _, j := range ordem {
			if int(mustHex(shas[j])[0]) <= i {
				n++
			}
		}
		binary.Write(&x, binary.BigEndian, uint32(n))
	}
	for _, j := range ordem {
		x.Write(mustHex(shas[j]))
	}
	for _, j := range ordem {
		binary.Write(&x, binary.BigEndian, crcs[j])
	}
	for _, j := range ordem {
		binary.Write(&x, binary.BigEndian, uint32(offsets[j]))
	}
	x.Write(soma[:])
	somaIdx := sha1.Sum(x.Bytes())
	x.Write(somaIdx[:])
	return pack, x.Bytes(), shas
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestPackResolveDeltaEConfereCRC(t *testing.T) {
	baseTxt := strings.Repeat("linha de configuração antiga\n", 20)
	refDelta := baseTxt + "SENHA_ADMIN=Zx9-p4ssw0rd-do-lab\n"
	ofsDelta := baseTxt + "outra coisa\n"
	ents := []entPack{
		{tipo: "blob", conteudo: []byte(baseTxt), forma: 3},
		{tipo: "blob", conteudo: []byte(refDelta), forma: 7, base: 0},
		{tipo: "blob", conteudo: []byte(ofsDelta), forma: 6, base: 0},
	}
	pack, idxB, shas := montarPack(ents)
	idx, err := parseIdx(idxB)
	if err != nil {
		t.Fatal(err)
	}
	if idx.n != 3 {
		t.Fatalf("idx com %d objetos", idx.n)
	}
	p := novoPack("pack-teste", idx, &fonteMem{b: pack, nm: "pack-teste"})
	for i, sha := range shas {
		tipo, dados, err := p.Obter(sha)
		if err != nil {
			t.Fatalf("objeto %d (%s): %v", i, curto(sha), err)
		}
		if tipo != "blob" || string(dados) != string(ents[i].conteudo) {
			t.Fatalf("objeto %d veio errado (%d bytes)", i, len(dados))
		}
	}
	if p.CRCOK != 3 || p.CRCFalha != 0 {
		t.Fatalf("CRC32 do .idx: %d ok, %d falhas", p.CRCOK, p.CRCFalha)
	}
	if _, _, err := p.Obter(strings.Repeat("00", 20)); err == nil {
		t.Fatal("pack devolveu objeto que não tem")
	}
}

func TestPackRecusaConteudoTrocado(t *testing.T) {
	ents := []entPack{{tipo: "blob", conteudo: []byte("conteúdo A"), forma: 3}}
	pack, idxB, shas := montarPack(ents)
	idx, _ := parseIdx(idxB)
	pack[len(pack)-25] ^= 0xff
	p := novoPack("pack-teste", idx, &fonteMem{b: pack, nm: "pack-teste"})
	if _, _, err := p.Obter(shas[0]); err == nil {
		t.Fatal("pack corrompido devolveu objeto como se estivesse íntegro")
	}
}

func TestIdxTruncadoNoTrailerNaoDaPanic(t *testing.T) {
	ents := []entPack{{tipo: "blob", conteudo: []byte("conteúdo A"), forma: 3}}
	_, idxB, _ := montarPack(ents)
	cortado := idxB[:len(idxB)-20]
	if _, err := parseIdx(cortado); err == nil {
		t.Fatal("parseIdx aceitou um .idx truncado em vez de recusar")
	}
}

func TestDumpSoComPack(t *testing.T) {
	cen := montarCenario()
	r := cen.repo
	var ents []entPack
	ordem := []string{}
	for h, o := range r.objs {
		ents = append(ents, entPack{tipo: o.tipo, conteudo: o.dados, forma: 3})
		ordem = append(ordem, h)
		r.soPack[h] = true
	}
	pack, idxB, _ := montarPack(ents)
	nome := "pack-" + strings.Repeat("a1", 20)
	r.arquivos["objects/pack/"+nome+".idx"] = idxB
	r.arquivos["objects/info/packs"] = []byte("P " + nome + ".pack\n\n")

	var pedidosPack atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p := strings.TrimPrefix(req.URL.Path, "/")
		if p == ".git/objects/pack/"+nome+".pack" {
			pedidosPack.Add(1)
			http.ServeContent(w, req, nome+".pack", time.Time{}, bytes.NewReader(pack))
			return
		}
		if !strings.HasPrefix(p, ".git/") {
			http.NotFound(w, req)
			return
		}
		rel := strings.TrimPrefix(p, ".git/")
		if reObjeto.MatchString(rel) {
			http.NotFound(w, req)
			return
		}
		if b, ok := r.arquivos[rel]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, req)
	}))
	defer srv.Close()

	op := opcoesTeste(t.TempDir())
	var ok bool
	evs := capturar(t, func() { ok, _ = rodar(context.Background(), op, srv.URL+"/.git/") })
	if !ok {
		t.Fatal("o dump por packfile tinha de terminar em sucesso")
	}
	if n := len(doTipo(evs, "commit")); n != 3 {
		t.Fatalf("esperava 3 commits vindos do pack, veio %d", n)
	}
	segs := achados(evs, "git-segredo-historico")
	if len(segs) < 3 {
		t.Fatalf("o segredo do histórico tinha de sair do pack também: %d", len(segs))
	}
	if len(achados(evs, "git-repo-empacotado")) != 0 {
		t.Fatal("o pack foi lido: não podia declarar repositório inaccessível")
	}
	if n := pedidosPack.Load(); n > 2 {
		t.Fatalf("%d requisições ao .pack para um pack de %d bytes — o pedaço está sendo pedido em duplicata", n, len(pack))
	}
}

func TestRepositorioEmpacotadoSemNomeDoPack(t *testing.T) {
	cen := montarCenario()
	r := cen.repo
	for h := range r.objs {
		r.soPack[h] = true
	}
	delete(r.arquivos, "logs/HEAD")
	srv := r.servidorVulneravel()
	defer srv.Close()

	op := opcoesTeste(t.TempDir())
	var ok bool
	var msg string
	evs := capturar(t, func() { ok, msg = rodar(context.Background(), op, srv.URL+"/.git/") })
	if ok {
		t.Fatal("dump vazio não é sucesso")
	}
	if !strings.Contains(msg, "empacotado") {
		t.Fatalf("motivo: %q", msg)
	}
	emp := achados(evs, "git-repo-empacotado")
	if len(emp) != 1 {
		t.Fatalf("esperava o achado de repositório empacotado, veio %d", len(emp))
	}
	if !strings.Contains(emp[0].s("detail"), "NÃO significa repositório vazio") {
		t.Fatalf("detalhe: %q", emp[0].s("detail"))
	}
	cobs := doTipo(evs, "cobertura")
	if len(cobs) != 1 || cobs[0].s("oraculo") != "cego" {
		t.Fatalf("cobertura: %+v", cobs)
	}
	if len(achados(evs, "git-segredo-historico")) != 0 {
		t.Fatal("nenhum segredo podia ter sido afirmado")
	}
}

func wcdbFalso(pares map[string]string) []byte {
	var b bytes.Buffer
	b.WriteString("SQLite format 3\x00")
	b.Write(make([]byte, 84))
	for caminho, sha := range pares {
		b.WriteByte(0)
		b.WriteString(caminho)
		b.WriteString("normal")
		b.WriteString("file")
		b.WriteByte(0)
		b.WriteString("$sha1$" + sha)
		b.WriteByte(0)
	}
	return b.Bytes()
}

func TestSVNModernoProvaPeloSHA1(t *testing.T) {
	conteudo := "<?php\n$db_password = \"S3nh4-svn-2019\";\n"
	soma := sha1.Sum([]byte(conteudo))
	sha := hex.EncodeToString(soma[:])
	mentira := strings.Repeat("f", 40)

	wc := wcdbFalso(map[string]string{"trunk/config.php": sha, "trunk/index.php": mentira})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == "/.svn/wc.db":
			w.Write(wc)
		case req.URL.Path == "/.svn/pristine/"+sha[:2]+"/"+sha+".svn-base":
			fmt.Fprint(w, conteudo)
		case req.URL.Path == "/.svn/pristine/"+mentira[:2]+"/"+mentira+".svn-base":
			fmt.Fprint(w, "conteúdo que não corresponde ao checksum")
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()

	op := opcoesTeste("")
	op.svn = true
	c := novoCliente(context.Background(), srv.URL+"/.git/", 0, nil, 5*time.Second, false, false)
	d := novoDump(op, c, novoArmazem(c, "", 100))
	d.cal = &calibragem{}
	evs := capturar(t, func() { d.varrerSVN() })

	f := achados(evs, "svn-exposto")
	if len(f) != 1 {
		t.Fatalf("esperava 1 svn-exposto, veio %d", len(f))
	}
	if !strings.Contains(f[0].s("detail"), "1 versões íntegras") {
		t.Fatalf("só UM pristine podia ter sido provado: %q", f[0].s("detail"))
	}
	segs := achados(evs, "svn-segredo")
	if len(segs) != 1 {
		t.Fatalf("esperava o segredo do pristine provado, veio %d", len(segs))
	}
	creds := doTipo(evs, "cred")
	if len(creds) != 1 {
		t.Fatalf("esperava 1 cred, veio %d", len(creds))
	}
	if v, _ := creds[0]["valid"].(bool); v {
		t.Fatal("cred de .svn também sai com valid:false")
	}
	var citou bool
	for _, l := range d.linhasNaoTestado() {
		if strings.Contains(l, "NÃO é o do endereço") {
			citou = true
		}
	}
	if !citou {
		t.Fatalf("o pristine descartado tem de aparecer na cobertura: %+v", d.linhasNaoTestado())
	}
}

func TestSVNwcdbComHTMLNaoViraAchado(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!doctype html><html><body>Página não encontrada</body></html>")
	}))
	defer srv.Close()
	op := opcoesTeste("")
	op.svn = true
	c := novoCliente(context.Background(), srv.URL+"/.git/", 0, nil, 5*time.Second, false, false)
	d := novoDump(op, c, novoArmazem(c, "", 100))
	d.cal = &calibragem{}
	evs := capturar(t, func() { d.varrerSVN() })
	if n := len(doTipo(evs, "finding")); n != 0 {
		t.Fatalf("HTML com 200 em wc.db virou %d achados", n)
	}
}

func TestSVNAntigoProvaPeloMD5(t *testing.T) {
	conteudo := "AWS_ACCESS_KEY_ID=AKIA2E0K7NQXVJ4TQZ1B\n"
	soma := md5Hex(conteudo)
	entries := "10\n\ndir\n42\nhttp://svn.local/repo\n\x0cconfig.env\nfile\n\n\n" + soma + "\n2019-01-01T00:00:00.000000Z\n\x0c"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/.svn/entries":
			fmt.Fprint(w, entries)
		case "/.svn/text-base/config.env.svn-base":
			fmt.Fprint(w, conteudo)
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()
	op := opcoesTeste("")
	op.svn = true
	c := novoCliente(context.Background(), srv.URL+"/.git/", 0, nil, 5*time.Second, false, false)
	d := novoDump(op, c, novoArmazem(c, "", 100))
	d.cal = &calibragem{}
	evs := capturar(t, func() { d.varrerSVN() })
	f := achados(evs, "svn-exposto")
	if len(f) != 1 {
		t.Fatalf("esperava svn-exposto do formato antigo, veio %d", len(f))
	}
	if !strings.Contains(f[0].s("detail"), "MD5 conferindo") {
		t.Fatalf("detalhe: %q", f[0].s("detail"))
	}
	if len(achados(evs, "svn-segredo")) != 1 {
		t.Fatal("a chave AWS do text-base tinha de virar achado")
	}
}

func TestSVNAntigoRecusaMD5Diferente(t *testing.T) {
	entries := "10\n\ndir\n42\nhttp://svn.local/repo\n\x0cconfig.env\nfile\n\n\n" + strings.Repeat("0", 32) + "\n\x0c"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/.svn/entries":
			fmt.Fprint(w, entries)
		case "/.svn/text-base/config.env.svn-base":
			fmt.Fprint(w, "AWS_ACCESS_KEY_ID=AKIA2E0K7NQXVJ4TQZ1B\n")
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()
	op := opcoesTeste("")
	op.svn = true
	c := novoCliente(context.Background(), srv.URL+"/.git/", 0, nil, 5*time.Second, false, false)
	d := novoDump(op, c, novoArmazem(c, "", 100))
	d.cal = &calibragem{}
	evs := capturar(t, func() { d.varrerSVN() })
	if n := len(doTipo(evs, "finding")); n != 0 {
		t.Fatalf("conteúdo com MD5 diferente do entries virou %d achados", n)
	}
}

func TestExtrairWCDBNaoAfirmaCaminho(t *testing.T) {
	sha := strings.Repeat("ab", 20)
	b := wcdbFalso(map[string]string{"trunk/app/config.php": sha})
	shas, trechos := extrairWCDB(b)
	if len(shas) != 1 || shas[0] != sha {
		t.Fatalf("checksums: %+v", shas)
	}
	if len(trechos) == 0 {
		t.Fatal("nenhum trecho cru")
	}
	for _, tr := range trechos {
		if tr == "trunk/app/config.php" {
			t.Fatalf("o trecho %q é um caminho limpo por acaso do fixture; a ferramenta não pode depender disso", tr)
		}
	}
}

func md5Hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestCorpusDeFalsoPositivo(t *testing.T) {
	corpus := []string{
		`$db_password = getenv("DB_PASSWORD");`,
		`SECRET_KEY = os.environ['SECRET_KEY']`,
		`password: config.get("pw")`,
		`api_key = process.env.API_KEY`,
		`DB_PASSWORD=${DB_PASSWORD}`,
		`token = {{ vault_token }}`,
		`password = "changeme"`,
		`PASSWORD=your-password-here`,
		`token: <your-token-here>`,
		`AWS_SECRET_ACCESS_KEY=`,
		`"password": "",`,
		`secret_key = File.read("/etc/key")`,
		`client_secret: vault:secret/data/app#client_secret`,
		`db_password = "xxxxxxxxxxxx"`,
		`password: null`,
		`api_key = 123456`,
		`SECRET_KEY = import.meta.env.VITE_SECRET`,
		`password = "a senha fica no cofre da equipe"`,
	}
	for _, l := range corpus {
		if a := varrerSegredos("app/config.php", []byte(l)); len(a) > 0 {
			t.Errorf("FALSO POSITIVO em %q -> %+v", l, a)
		}
	}
	if a := varrerSegredos("app/.env.example", []byte(envExemplo)); len(a) > 0 {
		t.Errorf(".env.example virou achado: %+v", a)
	}
}

func TestVerdadeirosSaem(t *testing.T) {
	casos := []struct {
		linha string
		tipo  string
	}{
		{`$db_password = "S3nh4-d0-Banc0-2019";`, "atribuicao"},
		{`AWS_ACCESS_KEY_ID=AKIA2E0K7NQXVJ4TQZ1B`, "aws-access-key"},
		{`DATABASE_URL=mysql://painel:Pa$$-real-2020@10.0.0.5/painel`, "string-de-conexao"},
		{`token=ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8`, "token-github"},
		{`jwt: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`, "jwt"},
	}
	for _, c := range casos {
		ach := varrerSegredos("app/config.php", []byte(c.linha))
		achou := false
		for _, a := range ach {
			if a.Tipo == c.tipo {
				achou = true
			}
		}
		if !achou {
			t.Errorf("perdeu %s em %q -> %+v", c.tipo, c.linha, ach)
		}
	}
	if a := varrerSegredos("deploy/id_rsa", []byte(chavePrivada)); len(a) != 1 || a[0].Tipo != "chave-privada" {
		t.Errorf("chave privada: %+v", a)
	}
}

func TestMascararNaoVazaNoTerminal(t *testing.T) {
	if m := mascarar("S3nh4-d0-Banc0-2019"); strings.Contains(m, "d0-Banc0") {
		t.Fatalf("máscara vazou o miolo: %q", m)
	}
	if m := mascarar("curta"); m != "•••••" {
		t.Fatalf("segredo curto tem de sumir inteiro: %q", m)
	}
}

func TestBlobCifradoNaoViraSegredo(t *testing.T) {
	b := append([]byte{0}, []byte("GITCRYPT\x00")...)
	b = append(b, bytes.Repeat([]byte{0xde, 0xad}, 200)...)
	if !cifrado(b) {
		t.Fatal("não reconheceu blob do git-crypt")
	}
	if a := varrerSegredos("segredos.yml", b); len(a) != 0 {
		t.Fatalf("blob binário/cifrado não pode ser varrido: %+v", a)
	}
}

func TestParseReflogPegaCommitOrfao(t *testing.T) {
	a, b := strings.Repeat("1", 40), strings.Repeat("2", 40)
	l := a + " " + b + " Ana <ana@x.local> 1710244800 -0300\tcommit (amend): mensagem\tcom tab"
	ls := parseReflog(l + "\n" + "linha curta demais\n")
	if len(ls) != 1 {
		t.Fatalf("%+v", ls)
	}
	if ls[0].Antigo != a || ls[0].Novo != b {
		t.Fatalf("%+v", ls[0])
	}
	if ls[0].Email != "ana@x.local" {
		t.Fatalf("email: %q", ls[0].Email)
	}
	if ls[0].Msg != "commit (amend): mensagem\tcom tab" {
		t.Fatalf("só o PRIMEIRO tab separa: %q", ls[0].Msg)
	}
}

func TestParsePackedRefs(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	m := parsePackedRefs("# pack-refs with: peeled fully-peeled sorted \n" +
		a + " refs/heads/main\n" + b + " refs/tags/v1\n^" + strings.Repeat("c", 40) + "\n")
	if m["refs/heads/main"] != a || m["refs/tags/v1"] != b {
		t.Fatalf("%+v", m)
	}
	if m["refs/tags/v1^{}"] != strings.Repeat("c", 40) {
		t.Fatalf("tag anotada não foi resolvida: %+v", m)
	}
}

func TestNormalizarPack(t *testing.T) {
	nome := "pack-" + strings.Repeat("0", 40)
	for _, e := range []string{nome, nome + ".pack", nome + ".idx",
		"http://a.lab/.git/objects/pack/" + nome + ".pack", "objects/pack/" + nome + ".idx"} {
		if got := normalizarPack(e); got != nome {
			t.Errorf("%q -> %q", e, got)
		}
	}
}

func TestParseTreeERecusaLixo(t *testing.T) {
	r := novoRepoFalso()
	h := r.blob("x")
	arv := r.arvore([]entArv{{"100644", "a.txt", h}, {"40000", "sub", h}})
	ents, err := parseTree(r.objs[arv].dados)
	if err != nil || len(ents) != 2 {
		t.Fatalf("%v %+v", err, ents)
	}
	if !ents[1].ehDir() || ents[0].ehDir() {
		t.Fatalf("modo: %+v", ents)
	}
	if _, err := parseTree([]byte("<!doctype html>")); err == nil {
		t.Fatal("HTML não é árvore")
	}
}

func TestAlvoInalcancavelNaoViraFato(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	op := opcoesTeste("")
	var ok bool
	evs := capturar(t, func() { ok, _ = rodar(context.Background(), op, url+"/.git/") })
	if ok {
		t.Fatal("alvo inalcançável não é sucesso")
	}
	cobs := doTipo(evs, "cobertura")
	if len(cobs) != 1 || cobs[0].s("oraculo") != "cego" {
		t.Fatalf("cobertura de alvo inalcançável: %+v", cobs)
	}
	if len(doTipo(evs, "finding")) != 0 {
		t.Fatal("alvo inalcançável não produz achado")
	}
}

func TestCertificadoQueNaoValidaNaoParaACorrida(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/HEAD") {
			fmt.Fprint(w, "ref: refs/heads/master\n")
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := novoCliente(context.Background(), srv.URL+"/.git/", 0, nil, 5*time.Second, false, false)
	r, err := c.get("HEAD")
	if err != nil {
		t.Fatalf("o certificado não valida, mas o alvo respondeu: a corrida tinha de seguir — %v", err)
	}
	if !r.ok() || !strings.Contains(string(r.corpo), "refs/heads/master") {
		t.Fatalf("resposta inesperada depois da queda: status %d, corpo %q", r.status, r.corpo)
	}
	nota := c.notaTLS()
	if nota == "" {
		t.Fatal("a corrida saiu sem validar TLS e o relatório não diz — silêncio é o que não pode acontecer")
	}
	if !strings.Contains(nota, "queda automática") {
		t.Fatalf("a nota tem de declarar que a queda foi automática, veio %q", nota)
	}
	if _, err := c.get("config"); err != nil {
		t.Fatalf("depois da queda, as requisições seguintes têm de sair normalmente — %v", err)
	}
}

func TestSoCertificadoDerrubaAValidacao(t *testing.T) {
	c := novoCliente(context.Background(), "https://127.0.0.1:1/.git/", 0, nil, time.Second, false, false)
	if _, err := c.get("HEAD"); err == nil {
		t.Fatal("porta fechada tinha de devolver erro")
	}
	if c.notaTLS() != "" {
		t.Fatalf("recusa de conexão não é erro de certificado, mas a validação caiu: %q", c.notaTLS())
	}
	if c.cairParaInseguro(errors.New("dial tcp: connection refused")) {
		t.Fatal("erro que não é de certificado não pode desligar a validação")
	}
}
