// Package rag liga o cangaceiro à Gaiola, o serviço de RAG. O cadastro (o que existe,
// o que está ligado) continua nos stores locais; a Gaiola é o índice de busca.
//
//	conhecimento  → coleção cangaceiro, categoria "conhecimento"
//	experiência   → coleção cangaceiro, categoria "experiencia"
//	missão        → coleção cangaceiro, subcoleção isolada "missao:<task_id>"
package rag

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type documento struct {
	IDExterno  string         `json:"id_externo"`
	Titulo     string         `json:"titulo"`
	Texto      string         `json:"texto"`
	Subcolecao string         `json:"subcolecao"`
	Categorias []string       `json:"categorias"`
	FonteURL   *string        `json:"fonte_url"`
	Metadados  map[string]any `json:"metadados"`
}

type pedidoBusca struct {
	Consulta     string   `json:"consulta"`
	Colecoes     []string `json:"colecoes"`
	Subcolecao   string   `json:"subcolecao,omitempty"`
	IncluirComum bool     `json:"incluir_comum"`
	Categorias   []string `json:"categorias,omitempty"`
	Modo         string   `json:"modo,omitempty"`
	TopK         int      `json:"top_k,omitempty"`
}

type respostaBusca struct {
	Trechos []struct {
		Documento struct {
			IDExterno string `json:"id_externo"`
		} `json:"documento"`
		Similaridade *float64 `json:"similaridade"`
	} `json:"trechos"`
	Parametros struct {
		SimilaridadeMinima float64 `json:"similaridade_minima"`
	} `json:"parametros"`
}

type resultadoLote struct {
	Resultados []struct {
		IDExterno string `json:"id_externo"`
		Erro      string `json:"erro"`
	} `json:"resultados"`
}

type erroHTTP struct {
	Status int
	Msg    string
}

func (e *erroHTTP) Error() string { return fmt.Sprintf("gaiola respondeu %d: %s", e.Status, e.Msg) }

type cliente struct {
	base, token, colecao string
	http                 *http.Client
}

func novoCliente(base, token, colecao string) *cliente {
	// Sem proxy do ambiente: o texto das missões só pode ir direto para a Gaiola.
	tr := &http.Transport{MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second}
	return &cliente{
		base: strings.TrimRight(base, "/"), token: token, colecao: colecao,
		http: &http.Client{
			Transport:     tr,
			Timeout:       prazoLote,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (c *cliente) do(ctx context.Context, metodo, rota string, corpo, out any) error {
	var body io.Reader
	if corpo != nil {
		b, err := json.Marshal(corpo)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, c.base+rota, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if corpo != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Erro string `json:"erro"`
		}
		json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
		return &erroHTTP{resp.StatusCode, e.Erro}
	}
	if out == nil {
		io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}

func (c *cliente) rota(partes ...string) string {
	r := "/v1/colecoes/" + url.PathEscape(c.colecao)
	for _, p := range partes {
		r += "/" + url.PathEscape(p)
	}
	return r
}

func (c *cliente) gravarLote(ctx context.Context, docs []documento) (resultadoLote, error) {
	var r resultadoLote
	err := c.do(ctx, http.MethodPost, c.rota()+"/documentos:lote", map[string]any{"documentos": docs}, &r)
	return r, err
}

func (c *cliente) apagar(ctx context.Context, id string) error {
	return ignorar404(c.do(ctx, http.MethodDelete, c.rota("documentos", id), nil, nil))
}

func (c *cliente) apagarSub(ctx context.Context, sub string) error {
	return ignorar404(c.do(ctx, http.MethodDelete, c.rota("subcolecoes", sub), nil, nil))
}

func ignorar404(err error) error {
	if e, ok := err.(*erroHTTP); ok && e.Status == http.StatusNotFound {
		return nil
	}
	return err
}

type listado struct {
	IDExterno  string `json:"id_externo"`
	Subcolecao string `json:"subcolecao"`
	Metadados  struct {
		Hash     string          `json:"hash"`
		Registro json.RawMessage `json:"registro"`
	} `json:"metadados"`
}

// listar lê a coleção inteira, página a página. Erro no meio = nada: uma leitura
// parcial faria o resto parecer apagado.
func (c *cliente) listar(ctx context.Context) ([]listado, error) {
	var out []listado
	for apos := int64(0); ; {
		var r struct {
			Documentos []listado `json:"documentos"`
			Proximo    int64     `json:"proximo"`
		}
		if err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/documentos?limite=500&apos=%d", c.rota(), apos), nil, &r); err != nil {
			return nil, err
		}
		out = append(out, r.Documentos...)
		if r.Proximo == 0 {
			return out, nil
		}
		if r.Proximo <= apos {
			return nil, fmt.Errorf("a listagem da Gaiola não avança (cursor %d)", r.Proximo)
		}
		apos = r.Proximo
	}
}

func (c *cliente) buscar(ctx context.Context, p pedidoBusca) (respostaBusca, error) {
	var r respostaBusca
	err := c.do(ctx, http.MethodPost, "/v1/buscar", p, &r)
	return r, err
}
