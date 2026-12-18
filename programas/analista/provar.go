package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type ProvaPedido struct {
	CVE       string `json:"cve"`
	Descricao string `json:"descricao"`
	Base      string `json:"base"`
}

func (a *Analista) Provar(ctx context.Context, entrada string) (string, error) {
	a.tarefaCfg = a.cfg.Tarefas["provar"]
	if a.tarefaCfg.Desligada {
		return "", fmt.Errorf("tarefa `provar` desligada no config")
	}
	var p ProvaPedido
	if err := json.Unmarshal([]byte(entrada), &p); err != nil {
		return "", fmt.Errorf("pedido de prova ilegível: %w", err)
	}
	if strings.TrimSpace(p.CVE) == "" {
		return "", fmt.Errorf("pedido de prova sem CVE")
	}
	res, err := a.cli.Perguntar(ctx, "provar", a.personalidade(), a.promptProvar(p))
	if err != nil {
		return "", err
	}
	texto := extrairObjeto(res.Texto)
	var conf map[string]any
	if err := json.Unmarshal([]byte(texto), &conf); err != nil {
		return "", fmt.Errorf("a prova devolvida não é JSON válido: %w", err)
	}
	if _, ok := conf["passos"]; !ok {
		return "", fmt.Errorf("a prova não tem `passos`")
	}
	a.saida.linha(map[string]any{"kind": "prova", "cve": p.CVE, "json": texto})
	return texto, nil
}

func (a *Analista) promptProvar(p ProvaPedido) string {
	return fmt.Sprintf(`TAREFA: escrever a PROVA de uma CVE como JSON, para uma ferramenta interpretar.

A CVE foi apontada pelo banner do alvo e o arsenal não tem checagem para ela. Em
vez de escrever código, descreva a prova em JSON: uma ou poucas requisições HTTP
que PROVAM a falha pela RESPOSTA do alvo, mais um controle negativo.

CVE        %s
o que é    %s
base       %s (os caminhos abaixo são relativos a ela; comecem com /)

REGRAS
 - Só HTTP(S), contra a base. Nada de comando, de leitura de arquivo local, de
   outro host. A prova é LEITURA ou eco controlado, nunca dano.
 - "confirma_se" precisa de uma condição que só a versão VULNERÁVEL satisfaz
   (status e/ou corpo_regex/corpo_contem). Sem isso não é prova.
 - "controle_negativo" é obrigatório para confirmar: a MESMA ideia sem o
   gatilho (um caminho que não existe, um payload benigno), com o que se espera
   dela. É ele que separa "confirmado" de coincidência.
 - Se a prova exige escrita no alvo, marque "destrutivo": true.

Responda com este JSON, e nada além dele:
{
  "cve": "%s",
  "produto": "o produto afetado",
  "efeito": "o que estas requisições fazem, em uma linha",
  "destrutivo": false,
  "passos": [
    {"metodo": "GET", "caminho": "/caminho?param=payload", "headers": {}, "corpo": ""}
  ],
  "confirma_se": {"status": 200, "corpo_regex": "regex que só casa quando vulnerável"},
  "controle_negativo": {"caminho": "/caminho-sem-o-gatilho", "espera": {"status_diferente_de": 200}},
  "extrai": [{"nome": "passwd", "regex": "(?s).*"}]
}`, p.CVE, ouDesconhecido(p.Descricao), ouDesconhecido(p.Base), p.CVE)
}

func extrairObjeto(texto string) string {
	t := strings.TrimSpace(texto)
	if i := strings.Index(t, "```"); i >= 0 {
		resto := t[i+3:]
		if j := strings.IndexByte(resto, '\n'); j >= 0 {
			resto = resto[j+1:]
		}
		if k := strings.Index(resto, "```"); k >= 0 {
			resto = resto[:k]
		}
		t = strings.TrimSpace(resto)
	}
	if i := strings.IndexByte(t, '{'); i > 0 {
		t = t[i:]
	}
	if j := strings.LastIndexByte(t, '}'); j >= 0 && j < len(t)-1 {
		t = t[:j+1]
	}
	return t
}
