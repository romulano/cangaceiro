package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
)

type labConta struct {
	sid, sub, email, user string
}

type labCliente struct {
	id       string
	ruri     string
	exato    bool
	tipos    map[string]bool
	exigeSt  bool
	confPKCE bool
	unico    bool
}

type labCode struct {
	cliente, ruri, desafio, metodo, state string
	conta                                 labConta
	usado                                 bool
}

type labAS struct {
	mu      sync.Mutex
	codes   map[string]*labCode
	tokens  map[string]labConta
	states  map[string]string
	cli     map[string]*labCliente
	contas  map[string]labConta
	emissor string
}

func aleatorio(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}

func temControle(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func labHostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func (c *labCliente) aceita(ruri string) bool {
	if ruri == c.ruri {
		return true
	}
	if c.exato {
		return false
	}
	u, err := url.Parse(c.ruri)
	if err != nil {
		return false
	}
	if strings.HasPrefix(ruri, u.Scheme+"://"+u.Host) {
		return true
	}
	h := labHostname(ruri)
	return h != "" && strings.HasSuffix(h, u.Hostname())
}

func (s *labAS) conta(r *http.Request) (labConta, bool) {
	ck, err := r.Cookie("sid")
	if err != nil {
		return labConta{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.contas[ck.Value]
	return c, ok
}

func erroJSON(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{
		"error": code, "error_description": desc, "campo": "redirect_uri",
	})
}

func erroNoCallback(w http.ResponseWriter, ruri, state, code string) {
	sep := "?"
	if strings.Contains(ruri, "?") {
		sep = "&"
	}
	loc := ruri + sep + "error=" + code
	if state != "" {
		loc += "&state=" + url.QueryEscape(state)
	}
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

func (s *labAS) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cid := q.Get("client_id")
	ruri := q.Get("redirect_uri")
	rt := q.Get("response_type")
	state := q.Get("state")

	s.mu.Lock()
	c := s.cli[cid]
	s.mu.Unlock()
	if c == nil {
		erroJSON(w, 400, "invalid_client", "client_id desconhecido neste laboratório")
		return
	}
	if ruri == "" || temControle(ruri) {
		erroJSON(w, 400, "invalid_redirect_uri", "redirect_uri ausente ou com byte de controle")
		return
	}
	if !c.aceita(ruri) {
		erroJSON(w, 400, "invalid_redirect_uri", "o redirect_uri não confere com o registrado")
		return
	}
	conta, logado := s.conta(r)
	if !logado {
		w.Header().Set("Location", "/login?volte="+url.QueryEscape(r.URL.String()))
		w.WriteHeader(http.StatusFound)
		return
	}
	if !c.tipos[rt] {
		erroNoCallback(w, ruri, state, "unsupported_response_type")
		return
	}
	if c.exigeSt && state == "" {
		erroNoCallback(w, ruri, state, "invalid_request")
		return
	}
	desafio, metodo := q.Get("code_challenge"), q.Get("code_challenge_method")
	if desafio != "" && metodo == "" {
		metodo = "plain"
	}
	if c.exato && desafio != "" && metodo != "S256" {
		erroNoCallback(w, ruri, state, "invalid_request")
		return
	}

	segredos := map[string]string{}
	if strings.Contains(rt, "code") {
		code := "cod_" + aleatorio(12)
		s.mu.Lock()
		s.codes[code] = &labCode{cliente: cid, ruri: ruri, desafio: desafio, metodo: metodo,
			state: state, conta: conta}
		if c.exato && state != "" {
			s.states[state] = conta.sid
		}
		s.mu.Unlock()
		segredos["code"] = code
	}
	for _, campo := range strings.Fields(rt) {
		if campo != "token" {
			continue
		}
		tok := "at_" + aleatorio(16)
		s.mu.Lock()
		s.tokens[tok] = conta
		s.mu.Unlock()
		segredos["access_token"] = tok
		segredos["token_type"] = "bearer"
		break
	}
	if strings.Contains(rt, "id_token") {
		segredos["id_token"] = s.idToken(conta, cid, q.Get("nonce"))
	}
	if state != "" {
		segredos["state"] = state
	}

	naQuery := rt == "code"
	var pares []string
	for _, k := range []string{"code", "access_token", "token_type", "id_token", "state"} {
		if v, ok := segredos[k]; ok {
			pares = append(pares, k+"="+url.QueryEscape(v))
		}
	}
	junto := strings.Join(pares, "&")
	loc := ruri
	if naQuery {
		sep := "?"
		if strings.Contains(ruri, "?") {
			sep = "&"
		}
		loc = ruri + sep + junto
	} else {
		sep := "#"
		if strings.Contains(ruri, "#") {
			sep = "&"
		}
		loc = ruri + sep + junto
	}
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

func (s *labAS) idToken(c labConta, aud, nonce string) string {
	cab := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	corpo, _ := json.Marshal(map[string]any{
		"iss": s.emissor, "aud": aud, "sub": c.sub, "email": c.email,
		"preferred_username": c.user, "nonce": nonce,
	})
	return cab + "." + base64.RawURLEncoding.EncodeToString(corpo) + ".naoassinado"
}

func (s *labAS) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		erroJSON(w, 405, "invalid_request", "o token_endpoint é POST")
		return
	}
	r.ParseForm()
	code := r.PostFormValue("code")
	ruri := r.PostFormValue("redirect_uri")
	cid := r.PostFormValue("client_id")
	ver := r.PostFormValue("code_verifier")

	s.mu.Lock()
	c := s.cli[cid]
	cd := s.codes[code]
	s.mu.Unlock()
	if c == nil {
		erroJSON(w, 400, "invalid_client", "client_id desconhecido")
		return
	}
	if cd == nil {
		erroJSON(w, 400, "invalid_grant", "code desconhecido")
		return
	}
	if c.unico && cd.usado {
		erroJSON(w, 400, "invalid_grant", "code já utilizado")
		return
	}
	if c.exato {
		if cd.cliente != cid {
			erroJSON(w, 400, "invalid_grant", "o code foi emitido para outro cliente")
			return
		}
		if ruri != cd.ruri {
			erroJSON(w, 400, "invalid_grant", "redirect_uri diferente do usado na autorização")
			return
		}
	} else if !c.aceita(ruri) {
		erroJSON(w, 400, "invalid_grant", "redirect_uri não reconhecido")
		return
	}
	if c.confPKCE && cd.desafio != "" {
		esperado := cd.desafio
		visto := ver
		if cd.metodo == "S256" {
			visto = desafioS256(ver)
		}
		if ver == "" || visto != esperado {
			erroJSON(w, 400, "invalid_grant", "code_verifier não confere com o code_challenge")
			return
		}
	}
	s.mu.Lock()
	cd.usado = true
	tok := "at_" + aleatorio(16)
	s.tokens[tok] = cd.conta
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"access_token": tok, "token_type": "Bearer", "expires_in": 3600,
		"scope": "openid profile email", "id_token": s.idToken(cd.conta, cid, ""),
	})
}

func (s *labAS) userinfo(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	c, ok := s.tokens[strings.TrimSpace(tok)]
	s.mu.Unlock()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		erroJSON(w, 401, "invalid_token", "sem access_token válido")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"sub": c.sub, "email": c.email, "preferred_username": c.user,
	})
}

func (s *labAS) metadata(base string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                base,
			"authorization_endpoint":                base + "/oauth/authorize",
			"token_endpoint":                        base + "/oauth/token",
			"userinfo_endpoint":                     base + "/oauth/userinfo",
			"jwks_uri":                              base + "/oauth/jwks",
			"response_types_supported":              []string{"code", "token", "id_token", "code id_token", "id_token token"},
			"response_modes_supported":              []string{"query", "fragment"},
			"grant_types_supported":                 []string{"authorization_code", "implicit"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		})
	}
}

func labMux(base, cb string) (http.Handler, string, string) {
	cbFrouxo := base + "/cb"
	if cb != "" {
		cbFrouxo = cb
	}
	cbCorreto := cbFrouxo + "-correto"

	ana := labConta{sid: "lab-ana", sub: "lab-ana-01", email: "ana@lab.invalid", user: "ana"}
	bob := labConta{sid: "lab-bob", sub: "lab-bob-02", email: "bob@lab.invalid", user: "bob"}

	s := &labAS{
		codes: map[string]*labCode{}, tokens: map[string]labConta{}, states: map[string]string{},
		contas: map[string]labConta{"lab-ana": ana, "lab-bob": bob}, emissor: base,
		cli: map[string]*labCliente{
			"cliente-frouxo": {id: "cliente-frouxo", ruri: cbFrouxo, exato: false,
				tipos: map[string]bool{"code": true, "token": true, "id_token": true,
					"id_token token": true, "code id_token": true, "code token": true}},
			"cliente-correto": {id: "cliente-correto", ruri: cbCorreto, exato: true,
				tipos: map[string]bool{"code": true}, exigeSt: true, confPKCE: true, unico: true},
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", s.metadata(base))
	mux.HandleFunc("/oauth/authorize", s.authorize)
	mux.HandleFunc("/oauth/token", s.token)
	mux.HandleFunc("/oauth/userinfo", s.userinfo)

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><title>entrar — lab</title>
<form method="post" action="/login"><input name="user"><input type="password" name="senha">
<button>entrar</button></form>`)
	})
	mux.HandleFunc("/cb", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><title>callback</title><p>callback do RP: %s</p>", r.URL.RawQuery)
	})
	mux.HandleFunc("/cb-correto", func(w http.ResponseWriter, r *http.Request) {
		st := r.URL.Query().Get("state")
		s.mu.Lock()
		dono, conhecido := s.states[st]
		s.mu.Unlock()
		ck, _ := r.Cookie("sid")
		sid := ""
		if ck != nil {
			sid = ck.Value
		}
		if !conhecido {
			http.Error(w, "state desconhecido nesta sessão", http.StatusBadRequest)
			return
		}
		if dono != sid {
			http.Error(w, "state emitido para outra sessão", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><title>callback</title><p>callback do RP correto: %s</p>", r.URL.RawQuery)
	})
	mux.HandleFunc("/painel", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!doctype html><title>painel</title><p>painel da conta</p>")
	})
	mux.HandleFunc("/ir", func(w http.ResponseWriter, r *http.Request) {
		n := r.URL.Query().Get("next")
		if n == "" || temControle(n) {
			http.Error(w, "next ausente", http.StatusBadRequest)
			return
		}
		if !strings.HasPrefix(n, "/") && !strings.Contains(n, "://") &&
			!strings.HasPrefix(n, "//") && !strings.HasPrefix(n, "\\") {
			http.Error(w, "next não parece uma URL", http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", n)
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/ir-correto", func(w http.ResponseWriter, r *http.Request) {
		n := r.URL.Query().Get("next")
		if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.HasPrefix(n, "/\\") {
			http.Error(w, "só caminho relativo", http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", n)
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "lab %s: caminho desconhecido %s\n", toolName, r.URL.Path)
	})

	return mux, cbFrouxo, cbCorreto
}

func servirLab(addr, cb string) error {
	base := "http://" + addr
	if strings.HasPrefix(addr, "0.0.0.0:") || strings.HasPrefix(addr, ":") {
		base = "http://127.0.0.1:" + addr[strings.LastIndexByte(addr, ':')+1:]
	}
	mux, cbFrouxo, cbCorreto := labMux(base, cb)

	fmt.Fprintf(os.Stderr, `%s -lab: Authorization Server de mentira em %s

  metadata   %s/.well-known/openid-configuration
  sessões    cookie sid=lab-ana  (a segunda conta é sid=lab-bob)

  cliente-frouxo   redirect_uri %s
                   casa por prefixo do host e por sufixo do domínio, não confere
                   o code_verifier, aceita o mesmo code duas vezes, implícito ligado
  cliente-correto  redirect_uri %s
                   comparação exata, exige state, confere o PKCE, code de uso único

  VULNERÁVEL
    %s -u '%s/oauth/authorize?client_id=cliente-frouxo&redirect_uri=%s&response_type=code&state=s1' \
      -c 'sid=lab-ana' -troca -userinfo -rate 20

  CORRIGIDO
    %s -u '%s/oauth/authorize?client_id=cliente-correto&redirect_uri=%s&response_type=code&state=s1' \
      -c 'sid=lab-ana' -troca -userinfo -rate 20

Ctrl+C encerra.
`, toolName, addr, base, cbFrouxo, cbCorreto, toolName, base, url.QueryEscape(cbFrouxo),
		toolName, base, url.QueryEscape(cbCorreto))

	return http.ListenAndServe(addr, mux)
}
