package rag

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"cangaceiro/intel"
	"cangaceiro/store"
)

const (
	tamLote      = 50
	prazoLote    = 3 * time.Minute
	prazoBusca   = 10 * time.Second
	pausaFalha   = 30 * time.Second
	esperaAviso  = 500 * time.Millisecond
	intervaloMax = time.Minute
)

// Fontes são os stores ligados à Gaiola.
type Fontes struct {
	Conhecimento *store.KnowledgeStore
	Experiencia  *store.ExperienceStore
	Inteligencia *intel.Store
	Missoes      *store.Store
	Tarefas      *store.TaskStore
}

// Estado é o retrato da sincronização, para o painel.
type Estado struct {
	Ligada        bool   `json:"ligada"`
	Conhecimento  int    `json:"conhecimento"`
	Experiencia   int    `json:"experiencia"`
	Inteligencia  int    `json:"inteligencia"`
	Missao        int    `json:"missao"`
	Pendentes     int    `json:"pendentes"`
	Sincronizacao string `json:"ultima_sincronizacao,omitempty"`
	Erro          string `json:"erro,omitempty"`
	ErroBusca     string `json:"erro_busca,omitempty"`
}

// Gaiola implementa store.Rag. Conhecimento, experiência e inteligência vivem SÓ nela: são
// lidos ao subir (Abrir) e mantidos em memória. Fatos e achados são da missão, ficam nos
// arquivos locais e aqui têm um espelho de busca, isolado por tarefa.
//
// Toda gravação RECONCILIA: compara o que deveria estar lá com o livro (o que está) e envia
// só a diferença. Até a Gaiola confirmar, a mudança fica no arquivo de pendências, que
// sobrevive a queda da Gaiola e do próprio cangaceiro; confirmada, o arquivo é esvaziado.
type Gaiola struct {
	// AoMigrar arquiva a base local; chamado uma vez, com tudo conferido na Gaiola.
	AoMigrar func() error

	cli    *cliente
	fontes Fontes
	log    io.Writer
	aviso  chan struct{}

	syncMu sync.Mutex // uma reconciliação por vez; protege livro e migrada
	livro  map[string]enviado
	// migrada: a Gaiola já é a base (o marcador está lá) e o que houver local é ignorado.
	migrada bool

	pendMu  sync.Mutex
	pendArq string
	pendSeq int

	mu          sync.Mutex
	estado      Estado
	foraAte     time.Time
	ultimaFalha string
}

func Nova(base, token, pendencias string, f Fontes, log io.Writer) *Gaiola {
	return &Gaiola{cli: novoCliente(base, token, "cangaceiro"), pendArq: pendencias, fontes: f, log: log,
		aviso: make(chan struct{}, 1), estado: Estado{Ligada: true}}
}

func (g *Gaiola) Avisar() {
	select {
	case g.aviso <- struct{}{}:
	default:
	}
}

func (g *Gaiola) Estado() Estado {
	if g == nil {
		return Estado{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.estado
}

func (g *Gaiola) Buscar(ctx context.Context, c store.RagConsulta) ([]string, error) {
	g.mu.Lock()
	fora := time.Now().Before(g.foraAte)
	g.mu.Unlock()
	if fora {
		return nil, fmt.Errorf("gaiola fora do ar")
	}
	p := pedidoBusca{Consulta: corta(c.Texto, 4000), Colecoes: []string{g.cli.colecao}, Categorias: c.Categorias, TopK: c.Limite}
	if p.TopK <= 0 {
		p.TopK = 8
	} else if p.TopK > 100 {
		p.TopK = 100
	}
	if c.Missao != "" {
		p.Subcolecao = prefixoMissao + c.Missao
	}
	if c.SoTextual {
		p.Modo = "textual"
	}
	bctx, cancel := context.WithTimeout(ctx, prazoBusca)
	defer cancel()
	r, err := g.cli.buscar(bctx, p)
	if ctx.Err() != nil { // quem chamou desistiu: não é falha da Gaiola
		return nil, ctx.Err()
	}
	g.anotarBusca(err)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(r.Trechos))
	for _, t := range r.Trechos {
		// Documento longo vira vários trechos: fica a melhor posição.
		if id := t.Documento.IDExterno; !seen[id] {
			if c.SoRelevante && (t.Similaridade == nil || *t.Similaridade < r.Parametros.SimilaridadeMinima) {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (g *Gaiola) anotarBusca(err error) {
	g.mu.Lock()
	antes := g.estado.ErroBusca
	if err == nil {
		g.estado.ErroBusca, g.foraAte = "", time.Time{}
	} else {
		g.estado.ErroBusca = err.Error()
		if e, ok := err.(*erroHTTP); !ok || e.Status >= 500 {
			g.foraAte = time.Now().Add(pausaFalha)
		}
	}
	g.mu.Unlock()
	if err != nil && antes == "" {
		fmt.Fprintf(g.log, "\033[33m[gaiola]\033[0m busca falhou (%v) — procurando no que está em memória\n", err)
	} else if err == nil && antes != "" {
		fmt.Fprintf(g.log, "\033[36m[gaiola]\033[0m busca restabelecida\n")
	}
}

// Rodar sincroniza ao subir, a cada mudança avisada e, por garantia, a cada minuto.
func (g *Gaiola) Rodar(ctx context.Context) {
	tk := time.NewTicker(intervaloMax)
	defer tk.Stop()
	for {
		err := g.Reconciliar(ctx)
		if ctx.Err() != nil {
			return
		}
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != g.ultimaFalha {
			fmt.Fprintf(g.log, "\033[33m[gaiola]\033[0m sincronização incompleta: %v (tento de novo em até 1 min)\n", err)
		}
		g.ultimaFalha = msg
		avisos := g.aviso
		if err != nil {
			avisos = nil // falhou: espera o relógio em vez de insistir a cada mudança
		}
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		case <-avisos:
			select { // junta rajadas de mudanças numa sincronização só
			case <-ctx.Done():
				return
			case <-time.After(esperaAviso):
			}
		}
	}
}

type fase struct {
	nome     string
	prefixos []string
	docs     func() []documento
}

func (g *Gaiola) fases() []fase {
	return []fase{
		{"conhecimento", []string{store.RagConhecimento}, func() (out []documento) {
			for _, k := range g.fontes.Conhecimento.List() {
				out = append(out, docConhecimento(k))
			}
			return
		}},
		{"experiência", []string{store.RagExperiencia}, func() (out []documento) {
			for _, e := range g.fontes.Experiencia.List() {
				out = append(out, docExperiencia(e))
			}
			return
		}},
		{"missões", []string{store.RagFato, store.RagAchado}, func() (out []documento) {
			// Só missões que ainda existem; excluir a tarefa apaga a subcoleção dela.
			viva := map[string]bool{}
			for _, t := range g.fontes.Tarefas.List() {
				viva[t.ID] = reTarefa.MatchString(t.ID)
			}
			for _, f := range g.fontes.Missoes.Facts() {
				if viva[f.TaskID] {
					out = append(out, docFato(f))
				}
			}
			for _, f := range g.fontes.Missoes.Findings() {
				if viva[f.TaskID] {
					out = append(out, docAchado(f))
				}
			}
			return
		}},
		{"inteligência", []string{store.RagIntel}, func() (out []documento) {
			for _, it := range g.fontes.Inteligencia.Items(0) {
				out = append(out, docIntel(it))
			}
			return
		}},
	}
}

type enviado struct{ sub, hash string }

func hashDoc(d documento) string {
	b, _ := json.Marshal(d)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Reconciliar deixa a coleção igual aos stores, na ordem conhecimento → experiência →
// missões → inteligência. É idempotente; numa falha, a próxima passada retoma de onde parou.
func (g *Gaiola) Reconciliar(ctx context.Context) error {
	g.syncMu.Lock()
	defer g.syncMu.Unlock()
	if g.livro == nil {
		return fmt.Errorf("gaiola não aberta")
	}
	seq := g.seqPendente()
	var erro error
	pendentes := 0
	for _, f := range g.fases() {
		p, err := g.reconciliarFase(ctx, f, g.livro)
		pendentes += p
		if err != nil && erro == nil {
			erro = fmt.Errorf("%s: %w", f.nome, err)
		}
	}
	if erro == nil && !g.migrada {
		erro = g.concluirMigracao(ctx)
	}
	if erro == nil {
		erro = g.limparPendente(seq)
	}
	g.anotarSync(g.livro, pendentes, erro)
	return erro
}

func (g *Gaiola) reconciliarFase(ctx context.Context, f fase, livro map[string]enviado) (pendentes int, erro error) {
	docs := f.docs()
	quero := make(map[string]bool, len(docs))
	subViva := map[string]bool{}
	var enviar []documento
	var hashes []string
	for _, d := range docs {
		quero[d.IDExterno] = true
		subViva[d.Subcolecao] = true
		if h := hashDoc(d); livro[d.IDExterno].hash != h {
			d.Metadados["hash"] = h
			enviar = append(enviar, d)
			hashes = append(hashes, h)
		}
	}

	apagados, err := g.apagarSobras(ctx, f, livro, quero, subViva)
	if err != nil {
		return len(enviar), err
	}

	enviados := 0
	for i := 0; i < len(enviar); i += tamLote {
		fim := min(i+tamLote, len(enviar))
		lctx, cancel := context.WithTimeout(ctx, prazoLote)
		r, err := g.cli.gravarLote(lctx, enviar[i:fim])
		cancel()
		if err != nil {
			return len(enviar) - enviados, err
		}
		falha := map[string]string{}
		confirmado := map[string]bool{}
		for _, x := range r.Resultados {
			confirmado[x.IDExterno] = x.Erro == ""
			if x.Erro != "" {
				falha[x.IDExterno] = x.Erro
			}
		}
		novos := map[string]enviado{}
		for j := i; j < fim; j++ {
			d := enviar[j]
			if confirmado[d.IDExterno] {
				novos[d.IDExterno] = enviado{d.Subcolecao, hashes[j]}
			} else if erro == nil {
				erro = fmt.Errorf("documento %s recusado: %s", d.IDExterno, falha[d.IDExterno])
			}
		}
		for id, e := range novos {
			livro[id] = e
		}
		enviados += len(novos)
		g.mu.Lock()
		g.contar(livro, len(enviar)-enviados)
		g.mu.Unlock()
	}
	if enviados+apagados > 0 {
		fmt.Fprintf(g.log, "\033[90m[gaiola] %s: %d enviado(s), %d apagado(s)\033[0m\n", f.nome, enviados, apagados)
	}
	return len(enviar) - enviados, erro
}

func (g *Gaiola) apagarSobras(ctx context.Context, f fase, livro map[string]enviado, quero, subViva map[string]bool) (int, error) {
	porSub := map[string][]string{}
	for id, e := range livro {
		if !quero[id] && temPrefixo(id, f.prefixos) {
			porSub[e.sub] = append(porSub[e.sub], id)
		}
	}
	n := 0
	for sub, ids := range porSub {
		grupos := [][]string{ids}
		apagar := func([]string) error { return g.cli.apagarSub(ctx, sub) }
		if !strings.HasPrefix(sub, prefixoMissao) || subViva[sub] {
			grupos = grupos[:0]
			for _, id := range ids {
				grupos = append(grupos, []string{id})
			}
			apagar = func(ids []string) error { return g.cli.apagar(ctx, ids[0]) }
		}
		for _, gr := range grupos {
			if err := apagar(gr); err != nil {
				return n, err
			}
			for _, id := range gr {
				delete(livro, id)
				n++
			}
		}
	}
	return n, nil
}

func temPrefixo(id string, prefixos []string) bool {
	for _, p := range prefixos {
		if len(id) > len(p) && id[:len(p)] == p && id[len(p)] == ':' {
			return true
		}
	}
	return false
}

func (g *Gaiola) anotarSync(livro map[string]enviado, pendentes int, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := &g.estado
	g.contar(livro, pendentes)
	if e.Erro = ""; err != nil {
		e.Erro = err.Error()
		return
	}
	e.Sincronizacao = time.Now().Format(time.RFC3339)
}

// contar atualiza os números do painel. Exige g.mu.
func (g *Gaiola) contar(livro map[string]enviado, pendentes int) {
	e := &g.estado
	e.Conhecimento, e.Experiencia, e.Inteligencia, e.Missao, e.Pendentes = 0, 0, 0, 0, pendentes
	for id := range livro {
		switch {
		case temPrefixo(id, []string{store.RagConhecimento}):
			e.Conhecimento++
		case temPrefixo(id, []string{store.RagExperiencia}):
			e.Experiencia++
		case temPrefixo(id, []string{store.RagIntel}):
			e.Inteligencia++
		default:
			e.Missao++
		}
	}
}
