package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func corridaFalsa(t *testing.T, etapas []Etapa) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "motor-resultado.json")
	b, err := json.Marshal(map[string]any{
		"schema": 1, "tipo": "final", "modo": "enum",
		"inicio": "2026-11-17T09:00:00Z", "fim": "2026-11-17T10:30:00Z",
		"saida": dir, "etapas": etapas,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func gerarEmTeste(t *testing.T, etapas []Etapa, o *opcoes) (string, map[string]any) {
	t.Helper()
	res := corridaFalsa(t, etapas)
	if o == nil {
		o = &opcoes{}
	}
	o.resultado = res
	o.out = filepath.Join(filepath.Dir(res), "deteccao")
	if err := gerar(o); err != nil {
		t.Fatalf("gerar: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(o.out, "cobertura.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cob map[string]any
	if err := json.Unmarshal(b, &cob); err != nil {
		t.Fatal(err)
	}
	return o.out, cob
}

func leia(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("lendo %s: %v", p, err)
	}
	return string(b)
}

func TestPacoteCompletoDeUmaCorrida(t *testing.T) {
	out, cob := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://alvo.lab/ -w /l/raft.txt -json", Status: "ok", DuracaoMS: 61000, Eventos: 4},
		{N: 2, Regra: "rce-param", Comando: "rceprobe -u http://alvo.lab/x -inj query:id -json", Status: "ok", DuracaoMS: 9000},
		{N: 3, Regra: "http-login-brute", Comando: "httpbrute -u http://alvo.lab/login -json", Status: "vazio", DuracaoMS: 30000},
	}, &opcoes{cliente: "egSYS Orion", origem: "203.0.113.7", janela: "2026-11-17 09:00 a 18:00 BRT"})

	for _, f := range []string{
		"sigma/arsenal-user-agent.yml",
		"sigma/injecao-payload-de-prova.yml",
		"sigma/fuzz-volume-404.yml",
		"sigma/brute-force-autenticacao.yml",
		"suricata/arsenal.rules",
		"attack/navigator-layer.json",
		"ioc/indicadores.csv",
		"ioc/misp-event.json",
		"README.md",
	} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("faltou %s: %v", f, err)
		}
	}

	ua := leia(t, filepath.Join(out, "sigma/arsenal-user-agent.yml"))
	for _, esperado := range []string{"dirfuzz/", "rceprobe", "httpbrute/", "dirfuzz/main.go:649"} {
		if !strings.Contains(ua, esperado) {
			t.Errorf("a regra de UA não tem %q", esperado)
		}
	}
	if !strings.Contains(ua, "id: ") {
		t.Error("regra Sigma sem id")
	}

	inj := leia(t, filepath.Join(out, "sigma/injecao-payload-de-prova.yml"))
	if !strings.Contains(inj, "$((13*37))") {
		t.Error("a regra de injeção não tem o payload de prova do rceprobe")
	}

	sur := leia(t, filepath.Join(out, "suricata/arsenal.rules"))
	if !strings.Contains(sur, "sid:") || !strings.Contains(sur, "alert http") {
		t.Error("as regras Suricata não têm forma de regra")
	}
	if strings.Contains(sur, "drop ") {
		t.Error("REGRESSÃO: regra Suricata com `drop` — o pacote não pode bloquear por conta própria")
	}
	if strings.Contains(sur, "reference:url,dirfuzz/") {
		t.Error("a fonte saiu como reference:url — viraria um link quebrado no console do SOC")
	}
	if !strings.Contains(sur, "metadata:arsenal_fonte dirfuzz/main.go:649") {
		t.Errorf("a fonte não saiu em metadata: %s", sur)
	}
	for _, l := range strings.Split(sur, "\n") {
		if !strings.HasPrefix(l, "alert ") {
			continue
		}
		if !strings.Contains(l, "sid:") || !strings.Contains(l, "rev:") {
			t.Errorf("regra sem sid/rev: %s", l)
		}
		if !strings.HasSuffix(strings.TrimSpace(l), ")") {
			t.Errorf("regra sem fechar parêntese: %s", l)
		}
	}

	csv := leia(t, filepath.Join(out, "ioc/indicadores.csv"))
	if !strings.Contains(csv, "203.0.113.7") {
		t.Error("o -origem não entrou nos indicadores")
	}
	if !strings.Contains(csv, "pode_virar_bloqueio") {
		t.Error("o CSV não diz o que pode virar bloqueio")
	}

	if n, _ := cob["acoes"].(float64); int(n) != 3 {
		t.Errorf("cobertura conta %v ações, esperava 3", cob["acoes"])
	}
	if len(cob["cobertas"].([]any)) != 3 {
		t.Errorf("esperava 3 ferramentas cobertas: %v", cob["cobertas"])
	}
}

func TestNaoEntregaRegraDeFamiliaQueNaoRodou(t *testing.T) {
	out, _ := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "rce-param", Comando: "rceprobe -u http://alvo.lab/x -json", Status: "ok"},
	}, nil)
	if _, err := os.Stat(filepath.Join(out, "sigma/brute-force-autenticacao.yml")); err == nil {
		t.Error("entregou regra de brute force numa corrida que não fez brute force")
	}
	if _, err := os.Stat(filepath.Join(out, "sigma/fuzz-volume-404.yml")); err == nil {
		t.Error("entregou regra de fuzz numa corrida que não fez fuzz")
	}
}

func TestFerramentaSemAssinaturaEDeclarada(t *testing.T) {
	out, cob := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://alvo.lab/ -json", Status: "ok"},
		{N: 2, Regra: "nova", Comando: "ferramentaquenaoexiste -u http://alvo.lab -json", Status: "ok"},
	}, nil)
	nc, _ := cob["nao_cobertas"].([]any)
	if len(nc) != 1 || nc[0] != "ferramentaquenaoexiste" {
		t.Fatalf("a ferramenta sem assinatura não foi declarada: %v", cob["nao_cobertas"])
	}
	readme := leia(t, filepath.Join(out, "README.md"))
	if !strings.Contains(readme, "ferramentaquenaoexiste") {
		t.Error("o README entregue não diz qual ferramenta ficou sem regra")
	}
	if !strings.Contains(readme, "SEM assinatura") {
		t.Error("o README não tem a seção das não cobertas")
	}
}

func TestSondaEmbutidaContaComoCtfmotor(t *testing.T) {
	_, cob := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "http-probe", Comando: "(embutido) http-probe", Status: "ok"},
	}, nil)
	cobertas, _ := cob["cobertas"].([]any)
	if len(cobertas) != 1 || cobertas[0] != "ctfmotor" {
		t.Fatalf("a sonda embutida não foi atribuída ao ctfmotor: %v", cob["cobertas"])
	}
}

func TestEtapaQueNaoExecutouEContada(t *testing.T) {
	_, cob := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://alvo.lab/ -json", Status: "ok"},
		{N: 2, Regra: "waf-detect", Comando: "", Status: "ausente"},
		{N: 3, Regra: "seed-portscan", Comando: "", Status: "ausente"},
	}, nil)
	if n, _ := cob["etapas_sem_comando"].(float64); int(n) != 2 {
		t.Errorf("etapas que não rodaram: contou %v, esperava 2", cob["etapas_sem_comando"])
	}
}

func TestCorridaSemFerramentaConhecidaRecusa(t *testing.T) {
	res := corridaFalsa(t, []Etapa{
		{N: 1, Regra: "x", Comando: "coisaestranha -u http://a -json", Status: "ok"},
	})
	err := gerar(&opcoes{resultado: res, out: filepath.Join(filepath.Dir(res), "d")})
	if err == nil || !strings.Contains(err.Error(), "catalogo.go") {
		t.Fatalf("esperava recusa apontando para o catálogo, veio: %v", err)
	}
}

func TestCorridaVaziaRecusa(t *testing.T) {
	res := corridaFalsa(t, nil)
	if _, err := LerCorrida(res); err == nil {
		t.Fatal("corrida sem etapa nenhuma devia ser recusada")
	}
}

func TestIdentificadoresSaoEstaveisEntreGeracoes(t *testing.T) {
	etapas := []Etapa{{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://alvo.lab/ -json", Status: "ok"}}
	out1, _ := gerarEmTeste(t, etapas, nil)
	out2, _ := gerarEmTeste(t, etapas, nil)
	for _, f := range []string{"sigma/arsenal-user-agent.yml", "suricata/arsenal.rules"} {
		a, bb := leia(t, filepath.Join(out1, f)), leia(t, filepath.Join(out2, f))
		if idDe(a) == "" {
			t.Fatalf("%s: não achei identificador", f)
		}
		if idDe(a) != idDe(bb) {
			t.Errorf("%s: identificador mudou entre gerações (%q vs %q)", f, idDe(a), idDe(bb))
		}
	}
	ua := leia(t, filepath.Join(out1, "sigma/arsenal-user-agent.yml"))
	id := idDe(ua)
	if len(id) != 36 || strings.Count(id, "-") != 4 || id[14] != '5' {
		t.Errorf("id %q não é um UUID versão 5", id)
	}
}

func idDe(conteudo string) string {
	for _, l := range strings.Split(conteudo, "\n") {
		if strings.HasPrefix(l, "id: ") {
			return strings.TrimSpace(strings.TrimPrefix(l, "id: "))
		}
		if i := strings.Index(l, "sid:"); i >= 0 {
			return strings.TrimSuffix(strings.TrimSpace(l[i+4:]), ";")
		}
	}
	return ""
}

func TestLayerDoNavigatorTemAFormaQueOSiteCarrega(t *testing.T) {
	out, _ := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://a/ -json", Status: "ok"},
		{N: 2, Regra: "portscan", Comando: "portscan -t 10.0.0.1 -json", Status: "ok"},
	}, nil)
	var layer map[string]any
	if err := json.Unmarshal([]byte(leia(t, filepath.Join(out, "attack/navigator-layer.json"))), &layer); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"name", "versions", "domain", "techniques", "gradient"} {
		if _, ok := layer[c]; !ok {
			t.Errorf("a camada não tem %q", c)
		}
	}
	if layer["domain"] != "enterprise-attack" {
		t.Errorf("domain %v", layer["domain"])
	}
	tecs, _ := layer["techniques"].([]any)
	if len(tecs) < 2 {
		t.Fatalf("esperava pelo menos 2 técnicas, veio %d", len(tecs))
	}
	viuAlta, viuRevisar := false, false
	for _, x := range tecs {
		m := x.(map[string]any)
		if m["techniqueID"] == "" || m["comment"] == "" {
			t.Errorf("técnica sem id ou sem justificativa: %v", m)
		}
		switch m["score"].(float64) {
		case 100:
			viuAlta = true
		case 50:
			viuRevisar = true
		}
	}
	if !viuAlta {
		t.Error("nenhuma técnica de alta confiança — o score perdeu o sentido")
	}
	if !viuRevisar {
		t.Error("nenhuma técnica marcada para revisão, mas o catálogo tem mapeamento `media`")
	}
}

func TestEventoMISPNaoEscalaIncidente(t *testing.T) {
	out, _ := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "rce-param", Comando: "rceprobe -u http://a/x -json", Status: "ok"},
	}, &opcoes{janela: "janela combinada"})
	var ev map[string]any
	if err := json.Unmarshal([]byte(leia(t, filepath.Join(out, "ioc/misp-event.json"))), &ev); err != nil {
		t.Fatal(err)
	}
	e := ev["Event"].(map[string]any)
	if e["threat_level_id"] != "4" {
		t.Errorf("threat_level_id %v — o evento é de teste autorizado", e["threat_level_id"])
	}
	if !strings.Contains(e["Comment"].(string), "janela combinada") {
		t.Error("a janela autorizada não entrou no evento")
	}
	attrs := e["Attribute"].([]any)
	achouPayload := false
	for _, x := range attrs {
		m := x.(map[string]any)
		if m["type"] == "user-agent" && m["to_ids"] == true {
			t.Error("User-Agent de ferramenta de teste saiu como to_ids=true: a próxima janela quebraria sozinha")
		}
		if m["type"] == "pattern-in-traffic" && m["to_ids"] == true {
			achouPayload = true
		}
	}
	if !achouPayload {
		t.Error("nenhum payload de prova marcado como bloqueável")
	}
}

func TestSemOrigemOPacoteDizQueFalta(t *testing.T) {
	out, _ := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://a/ -json", Status: "ok"},
	}, nil)
	readme := leia(t, filepath.Join(out, "README.md"))
	if !strings.Contains(readme, "Falta o IP de origem") {
		t.Error("o README não avisa que o indicador mais útil ficou de fora")
	}
}

func TestReadmeAvisaAntesDeEnsinar(t *testing.T) {
	out, _ := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://a/ -json", Status: "ok"},
	}, nil)
	readme := leia(t, filepath.Join(out, "README.md"))
	iNao := strings.Index(readme, "NÃO é")
	iComo := strings.Index(readme, "O que carregar")
	if iNao < 0 || iComo < 0 {
		t.Fatal("o README não tem as duas seções")
	}
	if iNao > iComo {
		t.Error("a seção de instalação vem antes da de limites do pacote")
	}
	for _, esperado := range []string{"não são medições", "proposta", "Como validar"} {
		if !strings.Contains(readme, esperado) {
			t.Errorf("o README não menciona %q", esperado)
		}
	}
}

func TestVolumeMedidoSoQuandoAListaExiste(t *testing.T) {
	dir := t.TempDir()
	lista := filepath.Join(dir, "lista.txt")
	if err := os.WriteFile(lista, []byte("admin\nlogin\n# comentario\n\nbackup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := LinhasDaWordlist(lista); n != 3 {
		t.Errorf("contou %d entradas, esperava 3 (comentário e linha vazia não contam)", n)
	}
	if n := LinhasDaWordlist(filepath.Join(dir, "naoexiste.txt")); n != -1 {
		t.Errorf("lista ausente devia dar -1, veio %d", n)
	}

	out, cob := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://a/ -w " + lista + " -json", Status: "ok"},
		{N: 2, Regra: "dirfuzz", Comando: "dirfuzz -u http://a/b -w /nao/existe.txt -json", Status: "ok"},
	}, nil)
	if n, _ := cob["dicionarios_entradas"].(float64); int(n) != 3 {
		t.Errorf("dicionarios_entradas %v, esperava 3", cob["dicionarios_entradas"])
	}
	if ok, _ := cob["fuzz_terminou"].(bool); !ok {
		t.Error("as duas varreduras saíram `ok` e fuzz_terminou veio falso")
	}
	if n, _ := cob["listas_nao_lidas"].(float64); int(n) != 1 {
		t.Errorf("listas_nao_lidas %v, esperava 1", cob["listas_nao_lidas"])
	}
	readme := leia(t, filepath.Join(out, "README.md"))
	if !strings.Contains(readme, "não foi estimado") {
		t.Error("o README não diz que o volume de uma lista não pôde ser medido")
	}
}

func TestVarreduraCortadaDizQueONumeroEhTeto(t *testing.T) {
	dir := t.TempDir()
	lista := filepath.Join(dir, "grande.txt")
	if err := os.WriteFile(lista, []byte(strings.Repeat("x\n", 500)), 0o644); err != nil {
		t.Fatal(err)
	}
	out, cob := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://a/ -w " + lista + " -json", Status: "truncado"},
	}, nil)
	if ok, _ := cob["fuzz_terminou"].(bool); ok {
		t.Error("varredura `truncado` contada como terminada")
	}
	readme := leia(t, filepath.Join(out, "README.md"))
	if !strings.Contains(readme, "teto, não medição") {
		t.Error("o README apresentou o teto como medição")
	}
	regra := leia(t, filepath.Join(out, "sigma/fuzz-volume-404.yml"))
	if !strings.Contains(regra, "é o teto") {
		t.Error("a regra não avisa que o número é teto")
	}
}

func TestUAQueImitaNavegadorNaoViraRegra(t *testing.T) {
	out, cob := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "waf-detect", Comando: "wafw00f -u http://a/ -json", Status: "ok"},
		{N: 2, Regra: "dirfuzz", Comando: "dirfuzz -u http://a/ -json", Status: "ok"},
	}, nil)
	const firefox = "Gecko/20100101 Firefox/130.0"
	ua := leia(t, filepath.Join(out, "sigma/arsenal-user-agent.yml"))
	if strings.Contains(ua, firefox) {
		t.Fatal("REGRESSÃO: o UA de Firefox legítimo entrou na regra — alertaria em todo usuário de Mac com Firefox")
	}
	if !strings.Contains(ua, "dirfuzz/") {
		t.Error("o UA próprio do dirfuzz saiu da regra junto")
	}
	readme := leia(t, filepath.Join(out, "README.md"))
	if !strings.Contains(readme, firefox) || !strings.Contains(readme, "NÃO virou regra") {
		t.Error("o README não declara o UA que ficou de fora nem o motivo")
	}
	lista, _ := cob["ua_que_imita_navegador"].([]any)
	if len(lista) != 1 {
		t.Errorf("cobertura.json não declarou o UA imitador: %v", cob["ua_que_imita_navegador"])
	}
	csv := leia(t, filepath.Join(out, "ioc/indicadores.csv"))
	if strings.Contains(csv, firefox) {
		t.Error("o UA de navegador legítimo entrou na lista de indicadores")
	}
}

func TestTituloSigmaEhCitado(t *testing.T) {
	out, _ := gerarEmTeste(t, []Etapa{
		{N: 1, Regra: "dirfuzz", Comando: "dirfuzz -u http://a/ -json", Status: "ok"},
	}, nil)
	for _, f := range []string{"sigma/arsenal-user-agent.yml", "sigma/fuzz-volume-404.yml"} {
		conteudo := leia(t, filepath.Join(out, f))
		for _, l := range strings.Split(conteudo, "\n") {
			if !strings.HasPrefix(l, "title: ") {
				continue
			}
			v := strings.TrimPrefix(l, "title: ")
			if !strings.HasPrefix(v, "'") || !strings.HasSuffix(v, "'") {
				t.Errorf("%s: título não citado (%s) — com \": \" dentro, o YAML não parseia", f, l)
			}
		}
	}
}

func TestConferenciaExigeLiteralNoFonte(t *testing.T) {
	casos := []struct {
		linha, esperado string
		casa            bool
	}{
		{`	agentePadrao = "authzprobe"`, "authzprobe", true},
		{`// authzprobe — sonda de autorização`, "authzprobe", false},
		{`package main // authzprobe`, "authzprobe", false},
		{`	req.Header.Set("User-Agent", "dirfuzz/"+version)`, "dirfuzz/", true},
		{`	cmd := "echo " + p.Marcador + "$((13*37))"`, "$((13*37))", true},
		{"	m.Molde = `{{%s}}`", "{{%s}}", true},
		{`	carga := "() { :; }; echo"`, "() { :; };", true},
		{`	// manda "() { :; };" no User-Agent`, "() { :; };", true},
	}
	for _, c := range casos {
		if got := emLiteral(c.linha, c.esperado); got != c.casa {
			t.Errorf("emLiteral(%q, %q) = %v, esperava %v", c.linha, c.esperado, got, c.casa)
		}
	}
}

func TestCatalogoCasaComOArsenal(t *testing.T) {
	raiz := ".."
	if _, err := os.Stat(filepath.Join(raiz, "dirfuzz", "main.go")); err != nil {
		t.Skip("o arsenal não está em .. (rode a partir de programas/deteccao)")
	}
	var saida bytes.Buffer
	if code := conferirCatalogo(raiz, &saida); code != 0 {
		t.Fatalf("o catálogo divergiu do fonte do arsenal:\n%s", saida.String())
	}
	if !strings.Contains(saida.String(), "tudo casa") {
		t.Errorf("saída inesperada da conferência: %s", saida.String())
	}
}
