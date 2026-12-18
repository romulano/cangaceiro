package main

import (
	"strings"
	"testing"
)

func ferramentaBoa() *Ferramenta {
	return &Ferramenta{
		Nome:       "memsonda",
		Codigo:     "package main\n\nfunc main() {}\n",
		Argv:       []string{"memsonda", "-json", "{{host}}"},
		TesteImg:   "memcached:alpine",
		TestePort:  11211,
		EsforcoMin: 6,
	}
}

func lacunaBoa() Lacuna {
	return Lacuna{
		Host: "1.2.3.4", Porta: 11211, Servico: "memcached",
		Classe: "memcached — dump de cache sem autenticação", TetoMin: 8,
		JaExistem: []string{"mysqlbrute", "portscan", "redisprobe"},
	}
}

func TestConferirFerramenta(t *testing.T) {
	casos := []struct {
		nome   string
		muda   func(*Ferramenta)
		espera string
	}{
		{"sem nome", func(f *Ferramenta) { f.Nome = "" }, "sem nome"},
		{"sem código", func(f *Ferramenta) { f.Codigo = " " }, "sem código"},
		{"sem argv", func(f *Ferramenta) { f.Argv = nil }, "sem argv"},
		{"sem imagem de teste", func(f *Ferramenta) { f.TesteImg = "" }, "alvo real"},
		{"sem porta de teste", func(f *Ferramenta) { f.TestePort = 0 }, "alvo real"},
		{"esforço acima do teto", func(f *Ferramenta) { f.EsforcoMin = 40 }, "acima do teto"},
		{"duplica o arsenal", func(f *Ferramenta) { f.Nome = "redisprobe" }, "já existe"},
	}
	for _, c := range casos {
		t.Run(c.nome, func(t *testing.T) {
			f := ferramentaBoa()
			c.muda(f)
			err := conferirFerramenta(f, lacunaBoa())
			if err == nil {
				t.Fatalf("devia recusar (%s)", c.nome)
			}
			if !strings.Contains(err.Error(), c.espera) {
				t.Errorf("motivo devia mencionar %q, veio %q", c.espera, err)
			}
		})
	}

	f := ferramentaBoa()
	if err := conferirFerramenta(f, lacunaBoa()); err != nil {
		t.Fatalf("ferramenta boa recusada: %v", err)
	}
	f = ferramentaBoa()
	f.Nome = "  MemSonda  "
	if err := conferirFerramenta(f, lacunaBoa()); err != nil {
		t.Fatal(err)
	}
	if f.Nome != "memsonda" {
		t.Errorf("nome devia ser normalizado para minúsculas sem espaço, veio %q", f.Nome)
	}
}

func TestPromptForjarDizOQueOMotorExige(t *testing.T) {
	a := &Analista{cfg: &Config{}, trilhos: &Trilhos{permitidas: map[string]bool{}}}
	p := a.promptForjar(lacunaBoa())
	pLower := strings.ToLower(p)

	exigencias := map[string]string{
		"stdlib":        "biblioteca padrão",
		"GOPROXY":       "GOPROXY=off",
		"os/exec":       "os/exec",
		"unsafe":        "unsafe",
		"NDJSON":        "NDJSON",
		"alvo falso":    "container",
		"marcadores":    "{{host}}",
		"ordem do argv": "flag.Parse",
		"sem wordlist":  "brute force",
	}
	for nome, trecho := range exigencias {
		if !strings.Contains(pLower, strings.ToLower(trecho)) {
			t.Errorf("o prompt não menciona %s (procurava %q) — o modelo só descobriria sendo recusado",
				nome, trecho)
		}
	}
	comPedida := lacunaBoa()
	comPedida.Pedida = "memcachedsonda"
	pp := a.promptForjar(comPedida)
	if !strings.Contains(pp, "memcachedsonda") {
		t.Error("o prompt perdeu o nome que a IA pediu")
	}
	if strings.Contains(p, "pedida ") {
		t.Error("sem pedido anterior, o bloco `pedida` não deve aparecer no prompt")
	}

	for _, esperado := range []string{"1.2.3.4", "11211", "memcached", "mysqlbrute"} {
		if !strings.Contains(p, esperado) {
			t.Errorf("o prompt perdeu %q da lacuna", esperado)
		}
	}
}

func TestPromptForjarEnsinaImagensEPreparo(t *testing.T) {
	a := &Analista{cfg: &Config{}, trilhos: &Trilhos{permitidas: map[string]bool{}}}
	l := lacunaBoa()
	l.ImagensAceitas = []string{"oficial (sem dono no nome)", "vulhub/", "minhaorg/"}
	p := a.promptForjar(l)
	for _, trecho := range []string{"minhaorg/", "teste_preparo", "debian:bookworm-slim", "privilegiado"} {
		if !strings.Contains(p, trecho) {
			t.Errorf("o prompt de forja devia dizer %q", trecho)
		}
	}
	if strings.Contains(p, "%!") {
		t.Errorf("verbo de formatação sobrando no prompt: %q", p[strings.Index(p, "%!"):][:40])
	}
	if p := a.promptForjar(lacunaBoa()); !strings.Contains(p, "bitnami/") {
		t.Error("sem lista no payload, o prompt devia trazer as origens padrão")
	}
	l.Reparo = &ReparoForja{Nome: "rpcmap", Erro: "imagem de teste fora da lista aceita", Etapa: "validacao", Tentativa: 2}
	if r := a.promptForjar(l); !strings.Contains(r, "NÃO são motivo para desistir") {
		t.Error("o bloco de reparo devia mandar trocar a imagem por preparo, não desistir")
	}
}

func TestSaidaForjaLevaPreparoEImagemCorrigida(t *testing.T) {
	var buf strings.Builder
	s := NovaSaida(true)
	s.w = &buf
	f := ferramentaBoa()
	f.TestePreparo = "exec rpcbind -f -w"
	f.TesteImgCorrigida = "vulhub/x:corrigida"
	s.Forja(f, nil)
	for _, trecho := range []string{`"teste_preparo":"exec rpcbind -f -w"`, `"teste_imagem_corrigida":"vulhub/x:corrigida"`} {
		if !strings.Contains(buf.String(), trecho) {
			t.Errorf("a linha da forja não leva %s: %s", trecho, buf.String())
		}
	}
}
