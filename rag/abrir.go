package rag

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"cangaceiro/intel"
	"cangaceiro/store"
)

// marcador é o documento que diz "a base já mora aqui". Fica na própria Gaiola para que
// um cangaceiro reinstalado leia a base em vez de semear a dele por cima.
const (
	idMarcador  = "sistema:cerebro"
	subMarcador = "sistema"
)

var (
	esperaAbrir  = 2 * time.Minute
	pausaAbrir   = 2 * time.Second
	prefixosBase = []string{store.RagConhecimento, store.RagExperiencia, store.RagIntel}
)

// Abrir lê a base da Gaiola para a memória, reaplica as pendências e liga os stores nela.
// Na primeira vez (sem marcador), o que estava nos stores locais entra junto; o envio e a
// conferência acontecem na sincronização.
func (g *Gaiola) Abrir(ctx context.Context) error {
	g.syncMu.Lock()
	defer g.syncMu.Unlock()
	docs, err := g.listarComEspera(ctx)
	if err != nil {
		return err
	}
	livro := make(map[string]enviado, len(docs))
	regs := map[string]json.RawMessage{}
	for _, d := range docs {
		if d.IDExterno == idMarcador {
			g.migrada = true
			continue
		}
		livro[d.IDExterno] = enviado{d.Subcolecao, d.Metadados.Hash}
		if temPrefixo(d.IDExterno, prefixosBase) && len(d.Metadados.Registro) > 0 {
			regs[d.IDExterno] = d.Metadados.Registro
		}
	}
	if g.migrada {
		// Documento sem registro sumiria da memória e seria apagado na sincronização.
		for id := range livro {
			if temPrefixo(id, prefixosBase) && regs[id] == nil {
				return fmt.Errorf("o documento %s está na coleção sem o registro completo; nada foi alterado", id)
			}
		}
	} else {
		for id, r := range g.registrosLocais() {
			if regs[id] == nil {
				regs[id] = r
			}
		}
	}
	n, err := g.reaplicarPendente(regs)
	if err != nil {
		return err
	}
	if err := g.carregar(regs); err != nil {
		return err
	}
	g.livro = livro
	g.fontes.Conhecimento.UseRag(g)
	g.fontes.Experiencia.UseRag(g)
	g.fontes.Inteligencia.UseRag(g)
	g.fontes.Missoes.UseRag(g)
	g.anotarSync(livro, n, errors.New("sincronizando"))
	fmt.Fprintf(g.log, "gaiola: base aberta — %d conhecimentos, %d experiências, %d itens de inteligência",
		len(g.fontes.Conhecimento.List()), len(g.fontes.Experiencia.List()), len(g.fontes.Inteligencia.Items(0)))
	if n > 0 {
		fmt.Fprintf(g.log, "; %d mudança(s) pendente(s) reaplicada(s)", n)
	}
	if !g.migrada {
		fmt.Fprint(g.log, "; migrando a base local")
	}
	fmt.Fprintln(g.log)
	return nil
}

func (g *Gaiola) listarComEspera(ctx context.Context) ([]listado, error) {
	limite := time.Now().Add(esperaAbrir)
	for avisado := false; ; {
		docs, err := g.cli.listar(ctx)
		if err == nil {
			return docs, nil
		}
		var eh *erroHTTP
		if errors.As(err, &eh) && eh.Status < 500 || time.Now().After(limite) || ctx.Err() != nil {
			return nil, err
		}
		if !avisado {
			fmt.Fprintf(g.log, "gaiola: ainda não respondeu (%v); esperando até %s\n", err, esperaAbrir)
			avisado = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pausaAbrir):
		}
	}
}

func (g *Gaiola) registrosLocais() map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	por := func(id string, v any) {
		if b, err := json.Marshal(v); err == nil {
			out[id] = b
		}
	}
	for _, k := range g.fontes.Conhecimento.List() {
		por(store.RagConhecimento+":"+k.ID, k)
	}
	for _, e := range g.fontes.Experiencia.List() {
		por(store.RagExperiencia+":"+e.ID, e)
	}
	for _, it := range g.fontes.Inteligencia.Items(0) {
		por(intel.IDExterno(it), it)
	}
	return out
}

func (g *Gaiola) carregar(regs map[string]json.RawMessage) error {
	var ks []store.Knowledge
	var es []store.Experience
	var is []intel.Item
	for id, r := range regs {
		var err error
		switch {
		case temPrefixo(id, []string{store.RagConhecimento}):
			var k store.Knowledge
			err = json.Unmarshal(r, &k)
			ks = append(ks, k)
		case temPrefixo(id, []string{store.RagExperiencia}):
			var e store.Experience
			err = json.Unmarshal(r, &e)
			es = append(es, e)
		case temPrefixo(id, []string{store.RagIntel}):
			var it intel.Item
			err = json.Unmarshal(r, &it)
			is = append(is, it)
		}
		if err != nil {
			return fmt.Errorf("registro de %s ilegível: %w", id, err)
		}
	}
	g.fontes.Conhecimento.Carregar(ks)
	g.fontes.Experiencia.Carregar(es)
	g.fontes.Inteligencia.Carregar(is)
	return nil
}

// concluirMigracao relê a coleção, confere cada item, grava o marcador e só então
// arquiva a base local. Exige syncMu.
func (g *Gaiola) concluirMigracao(ctx context.Context) error {
	docs, err := g.cli.listar(ctx)
	if err != nil {
		return err
	}
	la := make(map[string]listado, len(docs))
	for _, d := range docs {
		la[d.IDExterno] = d
	}
	for id, e := range g.livro {
		d, ok := la[id]
		if !ok || d.Metadados.Hash != e.hash || temPrefixo(id, prefixosBase) && len(d.Metadados.Registro) == 0 {
			return fmt.Errorf("conferência da migração: %s não está na Gaiola como foi enviado", id)
		}
	}
	r, err := g.cli.gravarLote(ctx, []documento{{IDExterno: idMarcador, Titulo: "Base do cangaceiro",
		Texto: "Marcador interno: a base do cangaceiro mora nesta coleção.", Subcolecao: subMarcador,
		Categorias: []string{"sistema"}, Metadados: map[string]any{"desde": time.Now().Format(time.RFC3339)}}})
	if err != nil {
		return err
	}
	if len(r.Resultados) != 1 || r.Resultados[0].Erro != "" {
		return fmt.Errorf("a Gaiola recusou o marcador da migração")
	}
	g.migrada = true
	fmt.Fprintf(g.log, "\033[36m[gaiola]\033[0m migração conferida: %d documento(s)\n", len(g.livro))
	if g.AoMigrar != nil {
		if err := g.AoMigrar(); err != nil {
			// Inofensivo: com o marcador, a cópia local já não é lida.
			fmt.Fprintf(g.log, "\033[33m[gaiola]\033[0m não arquivei a base local: %v\n", err)
		}
	}
	return nil
}

type pendencia struct {
	ID string          `json:"id"`
	V  json.RawMessage `json:"v,omitempty"` // ausente = apagado
}

func (g *Gaiola) Anotar(idExterno string, v any) {
	p := pendencia{ID: idExterno}
	var err error
	if v != nil {
		p.V, err = json.Marshal(v)
	}
	if err == nil {
		err = g.gravarPendente(p)
	}
	if err != nil {
		fmt.Fprintf(g.log, "\033[33m[gaiola]\033[0m não anotei a pendência de %s: %v\n", idExterno, err)
	}
	g.Avisar()
}

func (g *Gaiola) gravarPendente(p pendencia) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	g.pendMu.Lock()
	defer g.pendMu.Unlock()
	g.pendSeq++
	f, err := os.OpenFile(g.pendArq, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	// Quebra também antes: se uma queda cortou a linha anterior, esta não gruda nela.
	_, err = f.Write([]byte("\n" + string(b) + "\n"))
	return errors.Join(err, f.Close())
}

func (g *Gaiola) seqPendente() int {
	g.pendMu.Lock()
	defer g.pendMu.Unlock()
	return g.pendSeq
}

// limparPendente esvazia o arquivo se nada mudou desde seq. O arquivo vazio fica: é o
// sinal local de que esta base mora na Gaiola.
func (g *Gaiola) limparPendente(seq int) error {
	g.pendMu.Lock()
	defer g.pendMu.Unlock()
	if g.pendSeq != seq {
		return nil
	}
	if st, err := os.Stat(g.pendArq); err == nil && st.Size() == 0 {
		return nil
	}
	return os.WriteFile(g.pendArq, nil, 0o600)
}

func (g *Gaiola) reaplicarPendente(regs map[string]json.RawMessage) (int, error) {
	f, err := os.Open(g.pendArq)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	r := bufio.NewReader(f)
	for {
		linha, err := r.ReadBytes('\n')
		var p pendencia
		// Linha cortada (queda no meio da escrita) é ignorada.
		if json.Unmarshal(linha, &p) == nil && p.ID != "" {
			if p.V == nil {
				delete(regs, p.ID)
			} else {
				regs[p.ID] = p.V
			}
			n++
		}
		if err != nil {
			return n, nil
		}
	}
}
