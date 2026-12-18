package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type armazem struct {
	c     *cliente
	packs []*packFile
	saida string

	mu       sync.Mutex
	mem      map[string]objeto
	ordem    []string
	orcamen  int64
	usado    int64
	baixados int
	max      int

	soltosTentados int
	soltosObtidos  int
	packObtidos    int
	falhas         map[string]string
	provaZlib      bool
	provaHash      string
	tetoBatido     bool
}

func novoArmazem(c *cliente, saida string, max int) *armazem {
	return &armazem{c: c, saida: saida, max: max, mem: map[string]objeto{},
		falhas: map[string]string{}, orcamen: 128 << 20}
}

func (a *armazem) caminhoDisco(hash string) string {
	if a.saida == "" {
		return ""
	}
	return filepath.Join(a.saida, "objects", hash[:2], hash[2:])
}

func (a *armazem) obter(hash string) (string, []byte, string, error) {
	if !ehHash(hash) {
		return "", nil, "", fmt.Errorf("%q não é um SHA-1 de 40 hex", hash)
	}
	a.mu.Lock()
	if o, ok := a.mem[hash]; ok {
		a.mu.Unlock()
		return o.tipo, o.dados, o.fonte, nil
	}
	if m, ok := a.falhas[hash]; ok {
		a.mu.Unlock()
		return "", nil, "", fmt.Errorf("%s", m)
	}
	a.mu.Unlock()

	if p := a.caminhoDisco(hash); p != "" {
		if bruto, err := os.ReadFile(p); err == nil {
			if tipo, dados, err := inflarObjeto(bruto); err == nil && hashObjeto(tipo, dados) == hash {
				a.guardar(hash, tipo, dados, "disco")
				return tipo, dados, "disco", nil
			}
		}
	}

	for _, p := range a.packs {
		if !p.Tem(hash) {
			continue
		}
		if a.estourou() {
			return "", nil, "", errTeto
		}
		tipo, dados, err := p.Obter(hash)
		if err != nil {
			a.registrarFalha(hash, fmt.Sprintf("pack %s: %v", p.Nome, err))
			return "", nil, "", err
		}
		a.mu.Lock()
		a.packObtidos++
		a.baixados++
		a.mu.Unlock()
		a.gravar(hash, tipo, dados)
		a.guardar(hash, tipo, dados, "pack:"+p.Nome)
		return tipo, dados, "pack:" + p.Nome, nil
	}

	if a.estourou() {
		return "", nil, "", errTeto
	}
	rel := "objects/" + hash[:2] + "/" + hash[2:]
	a.mu.Lock()
	a.soltosTentados++
	a.mu.Unlock()
	r, err := a.c.get(rel)
	if err != nil {
		a.registrarFalha(hash, err.Error())
		return "", nil, "", err
	}
	if !r.ok() {
		m := fmt.Sprintf("HTTP %d em %s", r.status, rel)
		a.registrarFalha(hash, m)
		return "", nil, "", fmt.Errorf("%s", m)
	}
	tipo, dados, err := inflarObjeto(r.corpo)
	if err != nil {
		m := fmt.Sprintf("%s respondeu 200 mas o corpo não é objeto Git: %v", rel, err)
		a.registrarFalha(hash, m)
		return "", nil, "", fmt.Errorf("%s", m)
	}
	if h := hashObjeto(tipo, dados); h != hash {
		m := fmt.Sprintf("SHA-1 não confere em %s: o conteúdo é %s", rel, curto(h))
		a.registrarFalha(hash, m)
		return "", nil, "", fmt.Errorf("%s", m)
	}
	a.mu.Lock()
	a.soltosObtidos++
	a.baixados++
	if !a.provaZlib {
		a.provaZlib = true
		a.provaHash = hash
	}
	a.mu.Unlock()
	a.gravar(hash, tipo, dados)
	a.guardar(hash, tipo, dados, "solto")
	return tipo, dados, "solto", nil
}

func (a *armazem) estourou() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.max > 0 && a.baixados >= a.max {
		a.tetoBatido = true
		return true
	}
	return false
}

func (a *armazem) registrarFalha(hash, motivo string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.falhas[hash] = motivo
}

func (a *armazem) guardar(hash, tipo string, dados []byte, fonte string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.mem[hash]; ok {
		return
	}
	a.mem[hash] = objeto{hash: hash, tipo: tipo, dados: dados, fonte: fonte}
	a.ordem = append(a.ordem, hash)
	a.usado += int64(len(dados))
	for a.usado > a.orcamen && len(a.ordem) > 1 {
		v := a.ordem[0]
		a.ordem = a.ordem[1:]
		if o, ok := a.mem[v]; ok && o.tipo == "blob" {
			a.usado -= int64(len(o.dados))
			delete(a.mem, v)
		}
	}
}

func (a *armazem) gravar(hash, tipo string, dados []byte) {
	if a.saida == "" {
		return
	}
	p := a.caminhoDisco(hash)
	if _, err := os.Stat(p); err == nil {
		return
	}
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, comprimirObjeto(tipo, dados), 0o644)
}

func (a *armazem) resumo() (baixados, soltosTent, soltosObt, packObt int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.baixados, a.soltosTentados, a.soltosObtidos, a.packObtidos
}

func (a *armazem) faltantes() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]string, len(a.falhas))
	for k, v := range a.falhas {
		out[k] = v
	}
	return out
}
