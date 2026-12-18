package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cenarioOK = `{
  "id": "exemplo",
  "titulo": "Exemplo",
  "porque": "para o teste",
  "quando": {"intrusivo": false, "muda_estado_local": false, "requer_fato": []},
  "passos": [
    {"acao": "abrir", "url": "{alvo}", "nome": "u"},
    {"acao": "avaliar", "nome": "achou", "js": "() => true"}
  ],
  "confirma": {"se": "achou", "ftype": "exemplo-ftype", "sev": "high",
               "titulo": "Achou", "detalhe": "em {u}", "cmds": []}
}`

func escrever(t *testing.T, dir, nome, conteudo string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, nome), []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCarregaCenarioValido(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "a.json", cenarioOK)
	cs, err := CarregarCenarios(dir)
	if err != nil {
		t.Fatalf("cenário válido recusado: %v", err)
	}
	if len(cs) != 1 || cs[0].ID != "exemplo" {
		t.Fatalf("carregou %d cenário(s): %+v", len(cs), cs)
	}
	if cs[0].Arquivo == "" {
		t.Error("cenário sem o arquivo de origem: erro de cenário viraria caça ao JSON quebrado")
	}
}

func TestConfirmaSeApontandoParaNadaEhErro(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "a.json", strings.Replace(cenarioOK, `"se": "achou"`, `"se": "achoo"`, 1))
	_, err := CarregarCenarios(dir)
	if err == nil {
		t.Fatal("aceitou confirma.se apontando para variável inexistente")
	}
	if !strings.Contains(err.Error(), "achoo") {
		t.Errorf("erro não diz qual é o nome errado: %v", err)
	}
}

func TestDetalheCitandoVariavelInexistenteEhErro(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "a.json", strings.Replace(cenarioOK, `"detalhe": "em {u}"`, `"detalhe": "em {naoexiste}"`, 1))
	if _, err := CarregarCenarios(dir); err == nil {
		t.Fatal("aceitou detalhe citando variável que nenhum passo produz")
	}
}

func TestPararSeOlhandoParaFrenteEhErro(t *testing.T) {
	dir := t.TempDir()
	ruim := `{"id":"x","titulo":"X","quando":{},"passos":[
	  {"acao":"avaliar","nome":"a","js":"() => true","parar_se":"b"},
	  {"acao":"avaliar","nome":"b","js":"() => true"}],
	  "confirma":{"se":"b","ftype":"x","sev":"info","titulo":"X","detalhe":""}}`
	escrever(t, dir, "a.json", ruim)
	if _, err := CarregarCenarios(dir); err == nil {
		t.Fatal("aceitou parar_se apontando para passo posterior")
	}
}

func TestCamposDesconhecidosSaoErro(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "a.json", strings.Replace(cenarioOK, `"id": "exemplo",`, `"id": "exemplo", "titluo": "typo",`, 1))
	if _, err := CarregarCenarios(dir); err == nil {
		t.Fatal("aceitou campo com nome errado; o typo viraria cenário sem título em silêncio")
	}
}

func TestAcaoDesconhecidaEhErro(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "a.json", strings.Replace(cenarioOK, `"acao": "avaliar"`, `"acao": "avaliarr"`, 1))
	if _, err := CarregarCenarios(dir); err == nil {
		t.Fatal("aceitou ação desconhecida")
	}
}

func TestSeveridadeInvalidaEhErro(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "a.json", strings.Replace(cenarioOK, `"sev": "high"`, `"sev": "gravissimo"`, 1))
	if _, err := CarregarCenarios(dir); err == nil {
		t.Fatal("aceitou severidade fora do vocabulário do motor")
	}
}

func TestPassoAvaliarSemJSEhErro(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "a.json", strings.Replace(cenarioOK, `"js": "() => true"`, `"js": ""`, 1))
	if _, err := CarregarCenarios(dir); err == nil {
		t.Fatal("aceitou passo avaliar sem js")
	}
}

func TestOrdemEstavel(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "z.json", strings.Replace(cenarioOK, `"id": "exemplo"`, `"id": "zzz"`, 1))
	escrever(t, dir, "a.json", strings.Replace(cenarioOK, `"id": "exemplo"`, `"id": "aaa"`, 1))
	cs, err := CarregarCenarios(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cs[0].ID != "aaa" || cs[1].ID != "zzz" {
		t.Errorf("ordem instável entre corridas: %s, %s", cs[0].ID, cs[1].ID)
	}
}

func TestCenariosPublicadosCarregam(t *testing.T) {
	dir := "../ctfmotor/cenarios"
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("pasta de cenários ausente: %v", err)
	}
	cs, err := CarregarCenarios(dir)
	if err != nil {
		t.Fatalf("cenário publicado não carrega: %v", err)
	}
	if len(cs) < 5 {
		t.Errorf("só %d cenário(s) publicados; o repertório encolheu", len(cs))
	}
	vistos := map[string]string{}
	for _, c := range cs {
		if antes, dup := vistos[c.ID]; dup {
			t.Errorf("id repetido %q em %s e %s — o motor indexa por id", c.ID, antes, c.Arquivo)
		}
		vistos[c.ID] = c.Arquivo
		if c.Porque == "" {
			t.Errorf("%s: sem `porque` — cenário sem motivo escrito não sobrevive a quem não o escreveu", c.ID)
		}
		if c.Quando.MudaEstadoLocal {
			temLimpeza := false
			for _, p := range c.Passos {
				if p.Acao == "limpar_sessao" || strings.Contains(p.JS, "__navprobeBackup") {
					temLimpeza = true
				}
			}
			if !temLimpeza {
				t.Errorf("%s: declara muda_estado_local e não restaura o armazenamento", c.ID)
			}
		}
		destrava := false
		for _, p := range c.Passos {
			if p.Acao == "destravar" {
				destrava = true
			}
		}
		if destrava {
			limpa := false
			for _, p := range c.Passos {
				if p.Acao == "limpar_sessao" {
					limpa = true
				}
			}
			if !limpa {
				t.Errorf("%s: destrava o login e não chama limpar_sessao", c.ID)
			}
		}
	}
}
