package ponte

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"cangaceiro/store"
)

// API é a porta de leitura para serviços externos. Escuta em endereço próprio, com token
// próprio por serviço, e não serve nada do painel.
type API struct {
	Fonte    Fonte
	Servicos *store.PonteStore
	Log      io.Writer

	// Uma missão grande custa memória e CPU: monta uma por vez, sem disputar com a missão em curso.
	vez     chan struct{}
	mu      sync.Mutex
	escutas []Escuta
}

// Escuta é um endereço configurado. Erro vazio = no ar.
type Escuta struct {
	Endereco string `json:"endereco"`
	Erro     string `json:"erro"`
}

const (
	esperaVez  = 20 * time.Second
	novaEscuta = 15 * time.Second
)

func Nova(f Fonte, s *store.PonteStore, log io.Writer) *API {
	return &API{Fonte: f, Servicos: s, Log: log, vez: make(chan struct{}, 1)}
}

var errOcupado = errors.New("outra missão está sendo montada; tente de novo")

// Montar devolve o dossiê, um por vez.
func (a *API) Montar(ctx context.Context, id string) (*Dossie, error) {
	t := time.NewTimer(esperaVez)
	defer t.Stop()
	select {
	case a.vez <- struct{}{}:
		defer func() { <-a.vez }()
		return a.Fonte.Dossie(id)
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, errOcupado
	}
}

func (a *API) Rotas() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/saude", func(w http.ResponseWriter, r *http.Request) {
		responder(w, 200, map[string]any{"ok": true, "contrato": VersaoContrato})
	})
	mux.HandleFunc("GET /v1/missoes", a.comToken(func(w http.ResponseWriter, r *http.Request, servico string) {
		a.registrar(servico, "")
		responder(w, 200, map[string]any{"contrato": VersaoContrato, "missoes": a.Fonte.Listar()})
	}))
	mux.HandleFunc("GET /v1/missoes/{id}", a.comToken(func(w http.ResponseWriter, r *http.Request, servico string) {
		id := r.PathValue("id")
		d, err := a.Montar(r.Context(), id)
		if err != nil {
			st, cod := Codigo(err)
			if st == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "10")
			}
			falhar(w, st, cod, err.Error())
			return
		}
		a.registrar(servico, id)
		responder(w, 200, d)
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			falhar(w, 405, "metodo_invalido", "esta API é só de leitura: use GET")
			return
		}
		falhar(w, 404, "rota_inexistente", "rota inexistente")
	})
	return mux
}

func (a *API) registrar(servico, missao string) {
	if err := a.Servicos.Registrar(servico, missao); err != nil {
		fmt.Fprintln(a.Log, "ponte: não registrei o acesso:", err)
	}
}

func (a *API) comToken(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tk, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if ok {
			if id, achou := a.Servicos.Autenticar(tk); achou {
				h(w, r, id)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		falhar(w, 401, "nao_autorizado", "token ausente, inválido ou revogado")
	}
}

// Codigo traduz o erro para o status e o código do contrato.
func Codigo(err error) (int, string) {
	switch {
	case errors.Is(err, ErrNaoEncontrada):
		return 404, "nao_encontrada"
	case errors.Is(err, ErrSemAchados):
		return 422, "sem_achados"
	case errors.Is(err, ErrEmAndamento):
		return 422, "em_andamento"
	case errors.Is(err, ErrMascara):
		return 500, "mascara_falhou"
	case errors.Is(err, errOcupado):
		return 429, "ocupado"
	}
	return 500, "erro_interno"
}

func falhar(w http.ResponseWriter, st int, codigo, msg string) {
	responder(w, st, map[string]any{"erro": map[string]string{"codigo": codigo, "mensagem": msg}})
}

func responder(w http.ResponseWriter, st int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(st)
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.Encode(v)
}

// Escutas devolve os endereços configurados e a situação de cada um.
func (a *API) Escutas() []Escuta {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Escuta{}, a.escutas...)
}

// Escutar abre os endereços (separados por vírgula) e volta logo. O gateway de uma rede
// Docker só existe depois que a rede sobe, então um endereço que falha é tentado de novo.
func (a *API) Escutar(ctx context.Context, enderecos string) {
	h := a.Rotas()
	for _, e := range strings.Split(enderecos, ",") {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		a.mu.Lock()
		i := len(a.escutas)
		a.escutas = append(a.escutas, Escuta{Endereco: e, Erro: "abrindo"})
		a.mu.Unlock()
		if err := enderecoValido(e); err != nil {
			a.situacao(i, err)
			continue
		}
		go a.manter(ctx, i, e, h)
	}
}

// enderecoValido exige IP e porta. "Todas as interfaces" é recusado: numa VPN de teste,
// deixaria a porta à vista da rede do alvo.
func enderecoValido(e string) error {
	host, _, err := net.SplitHostPort(e)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return errors.New("use um IP específico, ex.: 172.31.90.1:8798 (nunca todas as interfaces)")
	}
	return nil
}

func (a *API) situacao(i int, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	a.mu.Lock()
	mudou := a.escutas[i].Erro != msg
	a.escutas[i].Erro = msg
	e := a.escutas[i].Endereco
	a.mu.Unlock()
	if !mudou {
		return
	}
	if err != nil {
		fmt.Fprintf(a.Log, "ponte: %s fora do ar: %s\n", e, msg)
	} else {
		fmt.Fprintf(a.Log, "ponte: leitura de missões em http://%s/v1\n", e)
	}
}

func (a *API) manter(ctx context.Context, i int, e string, h http.Handler) {
	for ctx.Err() == nil {
		ln, err := net.Listen("tcp", e)
		if err == nil {
			a.situacao(i, nil)
			srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute}
			parar := context.AfterFunc(ctx, func() { srv.Close() })
			err = srv.Serve(ln)
			parar()
			if ctx.Err() != nil {
				return
			}
		}
		a.situacao(i, err)
		select {
		case <-ctx.Done():
		case <-time.After(novaEscuta):
		}
	}
}
