// Package integ é o cliente AO VIVO das integrações: o cangaceiro guarda só a conexão
// (URL + token + catálogo) e pergunta ao sistema externo na hora em que precisa.
package integ

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"cangaceiro/store"
)

const (
	maxBody      = 16 << 20
	maxSeenItems = 5000
)

// Hub conversa com as conexões cadastradas.
type Hub struct {
	Store  *store.IntegrationStore
	Client *http.Client
	// TTL do cache de consultas (evita martelar o sistema externo dentro de uma missão).
	TTL time.Duration

	mu    sync.Mutex
	cache map[string]cached
	seen  map[string]store.IntegrationItem
	order []string
	once  sync.Once
}

type cached struct {
	at    time.Time
	items []store.IntegrationItem
}

func New(st *store.IntegrationStore) *Hub {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Vai DIRETO: a integração é infraestrutura do operador, não tráfego do alvo —
	// não passa pelo proxy de gravação nem pela VPN da tarefa.
	tr.Proxy = nil
	tr.DialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	return &Hub{
		Store:  st,
		Client: &http.Client{Timeout: 20 * time.Second, Transport: tr},
		TTL:    60 * time.Second,
		cache:  map[string]cached{},
		seen:   map[string]store.IntegrationItem{},
	}
}

// NormalizeURL valida http(s), tira o fragmento (#/...) e a barra final.
func NormalizeURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("URL inválida: informe http(s)://host[:porta]/caminho-base")
	}
	u.Fragment, u.RawFragment = "", ""
	u.RawQuery = ""
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

func (h *Hub) get(ctx context.Context, c store.IntegrationConn, path string, params map[string]string) (store.IntegrationResponse, error) {
	var resp store.IntegrationResponse
	u := strings.TrimRight(c.URL, "/") + path
	if len(params) > 0 {
		v := url.Values{}
		keys := make([]string, 0, len(params))
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v.Set(k, params[k])
		}
		u += "?" + v.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return resp, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cangaceiro-integracao/"+store.IntegrationSchemaVersion)
	setAuth(req, c.Token)
	r, err := h.Client.Do(req)
	if err != nil {
		return resp, fmt.Errorf("não conectou em %s: %v", u, err)
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return resp, fmt.Errorf("falha lendo %s: %v", u, err)
	}
	if len(body) > maxBody {
		return resp, fmt.Errorf("%s devolveu mais de 16 MiB", u)
	}
	switch {
	case r.StatusCode == http.StatusNotFound:
		return resp, errNotFound{fmt.Sprintf("%s → 404: a URL não implementa esta rota do contrato (a URL base está certa?)", u)}
	case r.StatusCode == http.StatusUnauthorized || r.StatusCode == http.StatusForbidden:
		return resp, fmt.Errorf("%s → %d: token recusado ou ausente", u, r.StatusCode)
	case r.StatusCode != http.StatusOK:
		return resp, fmt.Errorf("%s → HTTP %d: %s", u, r.StatusCode, snippet(body))
	}
	if t := bytes.TrimSpace(body); len(t) > 0 && t[0] == '<' {
		return resp, fmt.Errorf("%s devolveu HTML, não o JSON do contrato — é a página da interface? Informe a URL BASE da API de integração (a que responde /catalogo e /itens)", u)
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return resp, fmt.Errorf("%s: JSON fora do contrato: %v", u, err)
	}
	if err := resp.CheckSchema(); err != nil {
		return resp, err
	}
	return resp, nil
}

type errNotFound struct{ msg string }

func (e errNotFound) Error() string { return e.msg }

func snippet(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// setAuth: "Header: valor" manda esse cabeçalho; "Bearer x"/"Basic x" vai como está;
// qualquer outra coisa vira "Authorization: Bearer <token>".
func setAuth(req *http.Request, token string) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	if i := strings.Index(token, ":"); i > 0 && !strings.ContainsAny(token[:i], " \t") {
		req.Header.Set(strings.TrimSpace(token[:i]), strings.TrimSpace(token[i+1:]))
		return
	}
	low := strings.ToLower(token)
	if strings.HasPrefix(low, "bearer ") || strings.HasPrefix(low, "basic ") {
		req.Header.Set("Authorization", token)
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
}

var reSlug = regexp.MustCompile(`[^a-z0-9._-]+`)

func slugFromURL(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "integracao"
	}
	s := strings.Trim(reSlug.ReplaceAllString(strings.ToLower(p.Host+p.Path), "-"), "-.")
	if s == "" {
		s = "integracao"
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

// ConnectReq é o que o operador informa na aba.
type ConnectReq struct {
	URL        string `json:"url"`
	Token      string `json:"token"`
	ClearToken bool   `json:"limpar_token"`
	ID         string `json:"id"`
	Name       string `json:"nome"`
}

// Connect testa a URL (GET /catalogo) e só então salva a conexão.
func (h *Hub) Connect(ctx context.Context, in ConnectReq) (store.IntegrationConn, error) {
	u, err := NormalizeURL(in.URL)
	if err != nil {
		return store.IntegrationConn{}, err
	}
	id := strings.ToLower(strings.TrimSpace(in.ID))
	var cur store.IntegrationConn
	var have bool
	if id != "" {
		cur, have = h.Store.Get(id)
	} else if cur, have = h.Store.FindByURL(u); have {
		id = cur.ID
	}
	token := in.Token
	if token == "" && have && !in.ClearToken {
		token = cur.Token
	}
	probe := store.IntegrationConn{URL: u, Token: token, Mode: store.IntegrationModeRoutes}
	resp, err := h.get(ctx, probe, "/catalogo", nil)
	var docItems []store.IntegrationItem
	if err != nil {
		// sem /catalogo: a própria URL pode ser um DOCUMENTO ÚNICO com todos os itens
		probe.Mode = store.IntegrationModeDocument
		doc, derr := h.get(ctx, probe, "", nil)
		if derr != nil || (len(doc.Items) == 0 && doc.Item == nil) {
			if strings.Contains(in.URL, "#") {
				err = fmt.Errorf("%v — o link informado tem \"#…\": é uma página da interface, não a API de integração", err)
			} else if derr == nil {
				err = fmt.Errorf("%v; a própria URL respondeu JSON, mas sem \"itens\" — não é um documento de integração", err)
			}
			return store.IntegrationConn{}, err
		}
		resp = doc
		err = nil
	}
	if id == "" {
		id = strings.ToLower(strings.TrimSpace(resp.Source.ID))
	}
	if !store.ValidConnID(id) {
		id = slugFromURL(u)
	}
	if !store.ValidConnID(id) {
		return store.IntegrationConn{}, errors.New("id da integração inválido: use minúsculas, dígitos, '.', '_' ou '-'")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" && have {
		name = cur.Name
	}
	if name == "" {
		name = firstNonEmpty(resp.Source.Name, id)
	}
	var cat []store.IntegrationCatalogEntry
	if probe.Mode == store.IntegrationModeDocument {
		docItems = prepareAll(resp, id)
		cat = store.BuildCatalog(docItems, id)
	} else {
		cat = store.NormalizeCatalog(resp.Catalog, id)
	}
	c := store.IntegrationConn{
		ID: id, Name: name, URL: u, Token: token, Mode: probe.Mode,
		Kind: resp.Source.Kind, Description: resp.Source.Description,
		Catalog: cat, LastCheck: time.Now().Format(time.RFC3339), LastOK: true,
		LastStatus: catalogStatus(cat, probe.Mode),
	}
	saved, err := h.Store.Save(c)
	if err != nil {
		return saved, err
	}
	h.dropCache(id)
	if probe.Mode == store.IntegrationModeDocument {
		h.storeDoc(id, docItems)
	}
	return saved, nil
}

// prepareAll normaliza os itens de uma resposta (e o item único, se houver).
func prepareAll(resp store.IntegrationResponse, connID string) []store.IntegrationItem {
	src := resp.Items
	if resp.Item != nil {
		src = append(src, *resp.Item)
	}
	var out []store.IntegrationItem
	for _, it := range src {
		if strings.TrimSpace(it.Title) == "" {
			continue
		}
		it.Prepare(connID, resp.DefaultTags)
		out = append(out, it)
	}
	return out
}

func (h *Hub) storeDoc(connID string, items []store.IntegrationItem) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cache[connID+"\x00doc"] = cached{time.Now(), items}
	for _, it := range items {
		h.rememberLocked(it)
	}
}

func catalogStatus(cat []store.IntegrationCatalogEntry, mode string) string {
	how := "rotas /catalogo + /itens"
	if mode == store.IntegrationModeDocument {
		how = "documento único (filtrado pelo cangaceiro)"
	}
	if len(cat) == 0 {
		return "conectado (" + how + ") · catálogo vazio (o sistema não declarou nenhum framework/linguagem)"
	}
	var names []string
	for _, e := range cat {
		n := e.Name()
		if e.Count > 0 {
			n += fmt.Sprintf(" (%d)", e.Count)
		}
		names = append(names, n)
	}
	return fmt.Sprintf("conectado (%s) · cobre %s", how, strings.Join(names, ", "))
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// Refresh relê o catálogo de uma conexão (botão "testar" e o ciclo automático).
func (h *Hub) Refresh(ctx context.Context, id string) error {
	c, ok := h.Store.Get(id)
	if !ok {
		return fmt.Errorf("integração %q não existe", id)
	}
	path := "/catalogo"
	if c.Mode == store.IntegrationModeDocument {
		path = ""
	}
	resp, err := h.get(ctx, c, path, nil)
	if err != nil {
		h.Store.SetStatus(id, false, "erro: "+err.Error(), nil, nil)
		return err
	}
	h.dropCache(id)
	var cat []store.IntegrationCatalogEntry
	if c.Mode == store.IntegrationModeDocument {
		items := prepareAll(resp, id)
		cat = store.BuildCatalog(items, id)
		h.storeDoc(id, items)
	} else {
		cat = store.NormalizeCatalog(resp.Catalog, id)
	}
	h.Store.SetStatus(id, true, catalogStatus(cat, c.Mode), cat, &resp.Source)
	return nil
}

// StartAuto relê os catálogos das conexões ligadas periodicamente.
func (h *Hub) StartAuto(every time.Duration) {
	if every <= 0 {
		return
	}
	h.once.Do(func() {
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for range t.C {
				for _, c := range h.Store.Enabled() {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					_ = h.Refresh(ctx, c.ID)
					cancel()
				}
			}
		}()
	})
}

func (h *Hub) dropCache(connID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k := range h.cache {
		if strings.HasPrefix(k, connID+"\x00") {
			delete(h.cache, k)
		}
	}
}

// Catalog junta os catálogos das conexões ligadas (sem rede).
func (h *Hub) Catalog() []store.IntegrationCatalogEntry {
	if h == nil || h.Store == nil {
		return nil
	}
	var lists [][]store.IntegrationCatalogEntry
	for _, c := range h.Store.Enabled() {
		lists = append(lists, c.Catalog)
	}
	return store.MergeCatalogs(lists...)
}

// Active: há ao menos uma conexão ligada com algo no catálogo.
func (h *Hub) Active() bool { return len(h.Catalog()) > 0 }

func (h *Hub) CatalogText() string { return store.CatalogText(h.Catalog()) }

func (h *Hub) Detect(text string) []store.Detection { return store.DetectIn(text, h.Catalog()) }

// relevant: a conexão declara no catálogo o framework/linguagem pedido?
// Catálogo vazio = não sabemos, pergunta assim mesmo.
func relevant(c store.IntegrationConn, q store.IntegrationQuery) bool {
	if len(c.Catalog) == 0 || (q.Framework == "" && q.Language == "") {
		return true
	}
	for _, e := range c.Catalog {
		if q.Framework != "" && e.Framework != "" && store.NamesMatch(e.Framework, q.Framework) {
			return true
		}
		if q.Language != "" && store.NamesMatch(e.Language, q.Language) {
			return true
		}
	}
	return false
}

// Lookup pergunta AO VIVO a cada conexão ligada e relevante, filtra localmente com as
// mesmas regras e devolve ordenado. warnings traz as conexões que falharam.
func (h *Hub) Lookup(ctx context.Context, q store.IntegrationQuery) (items []store.IntegrationItem, warnings []string) {
	items = []store.IntegrationItem{}
	if h == nil || h.Store == nil {
		return items, nil
	}
	type res struct {
		items []store.IntegrationItem
		err   error
		conn  string
	}
	var conns []store.IntegrationConn
	for _, c := range h.Store.Enabled() {
		if relevant(c, q) {
			conns = append(conns, c)
		}
	}
	out := make(chan res, len(conns))
	for _, c := range conns {
		go func(c store.IntegrationConn) {
			its, err := h.fetchItems(ctx, c, q)
			out <- res{its, err, c.ID}
		}(c)
	}
	score := map[string]int{}
	for range conns {
		r := <-out
		if r.err != nil {
			warnings = append(warnings, fmt.Sprintf("integração %s indisponível: %v", r.conn, r.err))
			h.Store.SetStatus(r.conn, false, "erro na consulta: "+r.err.Error(), nil, nil)
			continue
		}
		for _, it := range r.items {
			if ok, sc := q.Match(&it); ok {
				score[it.ID] = sc
				items = append(items, it)
			}
		}
	}
	sort.Strings(warnings)
	store.SortIntegrationItems(items, score)
	if q.Limit > 0 && len(items) > q.Limit {
		items = items[:q.Limit]
	}
	return items, warnings
}

func (h *Hub) fetchItems(ctx context.Context, c store.IntegrationConn, q store.IntegrationQuery) ([]store.IntegrationItem, error) {
	if c.Mode == store.IntegrationModeDocument {
		return h.fetchDoc(ctx, c)
	}
	params := q.Params()
	keys := make([]string, 0, len(params))
	for k, v := range params {
		keys = append(keys, k+"="+v)
	}
	sort.Strings(keys)
	ck := c.ID + "\x00" + strings.Join(keys, "&")
	h.mu.Lock()
	if e, ok := h.cache[ck]; ok && time.Since(e.at) < h.TTL {
		h.mu.Unlock()
		return e.items, nil
	}
	h.mu.Unlock()

	resp, err := h.get(ctx, c, "/itens", params)
	if err != nil {
		return nil, err
	}
	var its []store.IntegrationItem
	if resp.Item != nil {
		resp.Items = append(resp.Items, *resp.Item)
	}
	for _, it := range resp.Items {
		if strings.TrimSpace(it.Title) == "" {
			continue
		}
		it.Prepare(c.ID, resp.DefaultTags)
		its = append(its, it)
	}
	h.mu.Lock()
	h.cache[ck] = cached{time.Now(), its}
	for _, it := range its {
		h.rememberLocked(it)
	}
	h.mu.Unlock()
	return its, nil
}

// fetchDoc (modo documento): baixa o envelope inteiro no máximo 1x por TTL, por conexão
// (não por consulta) — o filtro é sempre local.
func (h *Hub) fetchDoc(ctx context.Context, c store.IntegrationConn) ([]store.IntegrationItem, error) {
	ck := c.ID + "\x00doc"
	h.mu.Lock()
	if e, ok := h.cache[ck]; ok && time.Since(e.at) < h.TTL {
		h.mu.Unlock()
		return e.items, nil
	}
	h.mu.Unlock()
	resp, err := h.get(ctx, c, "", nil)
	if err != nil {
		return nil, err
	}
	items := prepareAll(resp, c.ID)
	h.storeDoc(c.ID, items)
	return items, nil
}

func (h *Hub) rememberLocked(it store.IntegrationItem) {
	if _, ok := h.seen[it.ID]; !ok {
		h.order = append(h.order, it.ID)
	}
	h.seen[it.ID] = it
	for len(h.order) > maxSeenItems {
		delete(h.seen, h.order[0])
		h.order = h.order[1:]
	}
}

// Seen devolve um item já visto numa consulta recente (sem rede).
func (h *Hub) Seen(id string) (store.IntegrationItem, bool) {
	if h == nil {
		return store.IntegrationItem{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	it, ok := h.seen[strings.TrimSpace(id)]
	return it, ok
}

// Get acha um item pelo id curto (visto numa consulta) ou por "<conexão>:<id_externo>",
// indo ao sistema externo em GET <url>/itens/<id_externo> quando preciso.
func (h *Hub) Get(ctx context.Context, id string) (store.IntegrationItem, error) {
	id = strings.TrimSpace(id)
	if it, ok := h.Seen(id); ok {
		return it, nil
	}
	h.mu.Lock()
	for _, it := range h.seen {
		if it.ExternalID == id {
			h.mu.Unlock()
			return it, nil
		}
	}
	h.mu.Unlock()
	connID, ext, ok := strings.Cut(id, ":")
	if !ok || connID == "" || ext == "" {
		return store.IntegrationItem{}, fmt.Errorf("item %q não está entre os consultados recentemente — refaça action=lookup (ou use <integração>:<id_externo>)", id)
	}
	c, found := h.Store.Get(connID)
	if !found || !c.Enabled {
		return store.IntegrationItem{}, fmt.Errorf("integração %q não existe ou está desligada", connID)
	}
	if c.Mode == store.IntegrationModeDocument {
		items, err := h.fetchDoc(ctx, c)
		if err != nil {
			return store.IntegrationItem{}, err
		}
		for _, it := range items {
			if it.ExternalID == ext {
				return it, nil
			}
		}
		return store.IntegrationItem{}, fmt.Errorf("%s não tem o item %q", connID, ext)
	}
	resp, err := h.get(ctx, c, "/itens/"+url.PathEscape(ext), nil)
	if err != nil {
		return store.IntegrationItem{}, err
	}
	var it store.IntegrationItem
	switch {
	case resp.Item != nil:
		it = *resp.Item
	case len(resp.Items) > 0:
		it = resp.Items[0]
	default:
		return store.IntegrationItem{}, fmt.Errorf("%s não devolveu o item %q", connID, ext)
	}
	it.Prepare(c.ID, resp.DefaultTags)
	h.mu.Lock()
	h.rememberLocked(it)
	h.mu.Unlock()
	return it, nil
}
